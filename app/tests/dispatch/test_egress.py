"""Deterministic egress whitelist / SSRF tests (injected resolver, no network)."""

from __future__ import annotations

import ipaddress

import pytest

from app.dispatch.catalog.egress import (
    normalize_egress_policy,
    validate_egress_redirect,
    validate_egress_url,
)
from app.dispatch.catalog.errors import CatalogError
from app.tests.dispatch.helpers import (
    DOC_IP,
    DOC_NETWORK,
    DRONE_DET_ADDRESS,
    GLOBAL_IP,
    IPV4_COMPATIBLE_LOOPBACK,
    LINK_LOCAL_IP,
    LINK_LOCAL_V6,
    LOOPBACK_IP,
    MAPPED_LOOPBACK,
    MAPPED_PRIVATE,
    MULTICAST_IP,
    NAT64_LOOPBACK,
    NAT64_METADATA,
    NAT64_PRIVATE,
    ORCHID_V2_ADDRESS,
    PRIVATE_IP,
    PRIVATE_NETWORK,
    RESERVED_IP,
    SIX_TO_FOUR_LOOPBACK,
    TEREDO_LOOPBACK,
    ULA_IP,
    UNSPECIFIED_IP,
    FakeResolver,
)


def _policy(**overrides):
    raw = {
        "allowed_schemes": ["https"],
        "allowed_ports": [],
        "allowed_hosts": ["api.example.com", "*.example.org", "docs.example.com"],
        "allowed_networks": [],
        "allow_redirects": False,
    }
    raw.update(overrides)
    return normalize_egress_policy(raw)


def _url_with_host(host: str, path: str = "/v1") -> str:
    rendered = f"[{host}]" if ":" in host else host
    return f"https://{rendered}{path}"


# ---------------------------------------------------------------------------
# Positive cases
# ---------------------------------------------------------------------------


def test_exact_host_allowed() -> None:
    validate_egress_url(
        "https://api.example.com/v1", _policy(), resolver=FakeResolver()
    )


def test_single_level_wildcard_subdomain_allowed() -> None:
    policy = _policy(allowed_hosts=["*.example.org"])
    validate_egress_url(
        "https://a.example.org/v1", policy, resolver=FakeResolver()
    )


def test_explicit_allowed_port_allowed() -> None:
    policy = _policy(allowed_ports=[8443])
    validate_egress_url(
        "https://api.example.com:8443/v1", policy, resolver=FakeResolver()
    )
    validate_egress_url(
        "https://api.example.com/v1", policy, resolver=FakeResolver()
    )


def test_explicit_allowed_network_allows_internal_resolution() -> None:
    policy = _policy(
        allowed_hosts=["internal.example.com"],
        allowed_networks=[DOC_NETWORK],
    )
    resolver = FakeResolver(
        mapping={"internal.example.com": [ipaddress.ip_address(DOC_IP)]}
    )
    validate_egress_url(
        "https://internal.example.com/v1", policy, resolver=resolver
    )


def test_documentation_network_ip_literal_allowed_by_explicit_network() -> None:
    policy = _policy(
        allowed_hosts=[DOC_IP],
        allowed_networks=[DOC_NETWORK],
    )
    validate_egress_url(_url_with_host(DOC_IP), policy)


def test_documented_network_literal_is_not_global_thus_needs_policy_network() -> None:
    policy = _policy(allowed_hosts=[DOC_IP])
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(_url_with_host(DOC_IP), policy)
    assert excinfo.value.code == "egress_address_denied"


def test_globally_routable_ip_literal_allowed() -> None:
    policy = _policy(allowed_hosts=[str(GLOBAL_IP)])
    validate_egress_url(_url_with_host(str(GLOBAL_IP)), policy)


def test_http_allowed_only_when_explicitly_listed() -> None:
    policy = _policy(allowed_schemes=["http", "https"])
    validate_egress_url(
        "http://api.example.com/v1", policy, resolver=FakeResolver()
    )
    validate_egress_url(
        "https://api.example.com/v1", policy, resolver=FakeResolver()
    )


def test_ipv4_mapped_address_is_unwrapped_before_network_check() -> None:
    mapped_private = MAPPED_PRIVATE
    policy = _policy(
        allowed_hosts=[str(mapped_private)],
        allowed_networks=[PRIVATE_NETWORK],
    )
    validate_egress_url(_url_with_host(str(mapped_private)), policy)


def test_allow_redirects_true_validates_target() -> None:
    policy = _policy(allow_redirects=True)
    validate_egress_redirect(
        "https://api.example.com/next",
        url="https://api.example.com/start",
        policy=policy,
        resolver=FakeResolver(),
    )


# ---------------------------------------------------------------------------
# Negative cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "ftp://api.example.com/v1",
        "file:///etc/passwd",
        "gopher://api.example.com/v1",
    ],
)
def test_non_whitelisted_scheme_denied(url) -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(url, _policy(), resolver=FakeResolver())
    assert excinfo.value.code == "egress_scheme_denied"


def test_http_downgrade_denied_by_default() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "http://api.example.com/v1", _policy(), resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_scheme_denied"


def test_non_whitelisted_host_denied() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://forbidden.example.net/v1", _policy(), resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_host_denied"


def test_non_whitelisted_port_denied() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com:9443/v1", _policy(), resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_port_denied"


def test_http_non_default_port_requires_explicit_allowance() -> None:
    policy = _policy(allowed_schemes=["http"])
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "http://api.example.com:8080/v1", policy, resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_port_denied"
    explicit = _policy(allowed_schemes=["http"], allowed_ports=[8080])
    validate_egress_url(
        "http://api.example.com:8080/v1", explicit, resolver=FakeResolver()
    )


def test_wildcard_does_not_match_bare_domain_or_cross_labels() -> None:
    policy = _policy(allowed_hosts=["*.example.org"])
    for url in (
        "https://example.org/v1",
        "https://a.b.example.org/v1",
    ):
        with pytest.raises(CatalogError) as excinfo:
            validate_egress_url(url, policy, resolver=FakeResolver())
        assert excinfo.value.code == "egress_host_denied"


def test_userinfo_denied() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://agent@localhost/v1",
            _policy(),
            resolver=FakeResolver(),
        )
    assert excinfo.value.code == "egress_userinfo_denied"


def test_fragment_denied() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1#section",
            _policy(),
            resolver=FakeResolver(),
        )
    assert excinfo.value.code == "egress_fragment_denied"


@pytest.mark.parametrize(
    "address",
    [
        LOOPBACK_IP,
        PRIVATE_IP,
        LINK_LOCAL_IP,
        MULTICAST_IP,
        RESERVED_IP,
        UNSPECIFIED_IP,
        ULA_IP,
        MAPPED_LOOPBACK,
        MAPPED_PRIVATE,
        NAT64_LOOPBACK,
        NAT64_PRIVATE,
        NAT64_METADATA,
        SIX_TO_FOUR_LOOPBACK,
        TEREDO_LOOPBACK,
        IPV4_COMPATIBLE_LOOPBACK,
        ORCHID_V2_ADDRESS,
        DRONE_DET_ADDRESS,
    ],
    ids=[
        "loopback",
        "private",
        "link_local",
        "multicast",
        "reserved",
        "unspecified",
        "ipv6_ula",
        "ipv4_mapped_loopback",
        "ipv4_mapped_private",
        "nat64_loopback",
        "nat64_private",
        "nat64_metadata",
        "6to4_loopback",
        "teredo_loopback",
        "ipv4_compatible_loopback",
        "orchid_v2",
        "drone_det",
    ],
)
def test_forbidden_ip_literals_denied(address) -> None:
    policy = _policy(allowed_hosts=[str(address)])
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(_url_with_host(str(address)), policy)
    assert excinfo.value.code == "egress_address_denied"


@pytest.mark.parametrize(
    "host",
    ["2130706433", "127.1", "0x7f.1", "0x7f000001", "0177.0.0.1"],
)
def test_non_standard_ip_forms_blocked_by_resolver_result(host) -> None:
    policy = _policy(allowed_hosts=[host])
    resolver = FakeResolver(mapping={host: [LOOPBACK_IP]})
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(f"https://{host}/v1", policy, resolver=resolver)
    assert excinfo.value.code == "egress_address_denied"
    assert resolver.calls == [host]


def test_resolution_to_forbidden_address_denied() -> None:
    resolver = FakeResolver(mapping={"api.example.com": [PRIVATE_IP]})
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1", _policy(), resolver=resolver
        )
    assert excinfo.value.code == "egress_address_denied"


def test_resolution_with_one_bad_address_denied() -> None:
    resolver = FakeResolver(
        mapping={"api.example.com": [GLOBAL_IP, LINK_LOCAL_IP]}
    )
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1", _policy(), resolver=resolver
        )
    assert excinfo.value.code == "egress_address_denied"


def test_resolver_exception_fails_closed() -> None:
    resolver = FakeResolver(
        mapping={"api.example.com": RuntimeError("dns failed")}
    )
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1", _policy(), resolver=resolver
        )
    assert excinfo.value.code == "egress_resolution_failed"


def test_resolver_empty_result_fails_closed() -> None:
    resolver = FakeResolver(mapping={"api.example.com": []})
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1", _policy(), resolver=resolver
        )
    assert excinfo.value.code == "egress_resolution_failed"


def test_resolver_invalid_result_fails_closed() -> None:
    resolver = FakeResolver(mapping={"api.example.com": ["not-an-ip"]})
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1", _policy(), resolver=resolver
        )
    assert excinfo.value.code == "egress_resolution_failed"


def test_redirect_denied_by_default() -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_redirect(
            "https://api.example.com/next",
            url="https://api.example.com/start",
            policy=_policy(),
            resolver=FakeResolver(),
        )
    assert excinfo.value.code == "egress_redirect_denied"


def test_redirect_target_must_also_pass_whitelist_when_allowed() -> None:
    policy = _policy(allow_redirects=True)
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_redirect(
            "https://forbidden.example.net/next",
            url="https://api.example.com/start",
            policy=policy,
            resolver=FakeResolver(),
        )
    assert excinfo.value.code == "egress_host_denied"


# ---------------------------------------------------------------------------
# Policy normalization
# ---------------------------------------------------------------------------


def test_policy_defaults_fail_closed_to_https_and_no_redirects() -> None:
    policy = normalize_egress_policy({"allowed_hosts": ["api.example.com"]})
    assert policy == {
        "allow_redirects": False,
        "allowed_hosts": ["api.example.com"],
        "allowed_networks": [],
        "allowed_ports": [],
        "allowed_schemes": ["https"],
    }


@pytest.mark.parametrize(
    "raw",
    [
        "not-a-mapping",
        {},
        {"allowed_hosts": []},
        {"allowed_hosts": ["api.example.com"], "unknown": 1},
        {"allowed_hosts": ["*"]},
        {"allowed_hosts": ["*.*.example.com"]},
        {"allowed_hosts": ["api.example.com:443"]},
        {"allowed_hosts": ["https://api.example.com"]},
        {"allowed_hosts": ["*.192.0.2.10"]},
        {"allowed_hosts": ["api.example.com"], "allowed_schemes": []},
        {"allowed_hosts": ["api.example.com"], "allowed_schemes": ["ftp"]},
        {"allowed_hosts": ["api.example.com"], "allowed_ports": [0]},
        {"allowed_hosts": ["api.example.com"], "allowed_ports": [70000]},
        {"allowed_hosts": ["api.example.com"], "allowed_ports": [True]},
        {"allowed_hosts": ["api.example.com"], "allowed_networks": ["bad"]},
        {"allowed_hosts": ["api.example.com"], "allow_redirects": "yes"},
    ],
)
def test_invalid_egress_policy_rejected(raw) -> None:
    with pytest.raises(CatalogError) as excinfo:
        normalize_egress_policy(raw)
    assert excinfo.value.code == "egress_policy_invalid"


def test_resolver_generator_raising_during_iteration_fails_closed() -> None:
    def broken_generator(host: str):
        yield GLOBAL_IP
        raise RuntimeError("iteration failed")

    class GeneratorResolver:
        def __call__(self, host: str):
            return broken_generator(host)

    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://api.example.com/v1",
            _policy(),
            resolver=GeneratorResolver(),
        )
    assert excinfo.value.code == "egress_resolution_failed"


def test_ipv6_zone_id_rejected_in_url_and_policy() -> None:
    loopback_v6 = ipaddress.IPv6Address(1)
    for zone_host in (
        f"{LINK_LOCAL_V6}%25eth0",
        f"{loopback_v6}%25eth0",
        f"{MAPPED_LOOPBACK}%25eth0",
    ):
        zone_url = f"https://[{zone_host}]/v1"
        with pytest.raises(CatalogError) as excinfo:
            validate_egress_url(zone_url, _policy())
        assert excinfo.value.code == "egress_url_invalid"

    zone_host = f"{LINK_LOCAL_V6}%eth0"
    with pytest.raises(CatalogError) as excinfo:
        _policy(allowed_hosts=[zone_host])
    assert excinfo.value.code == "egress_policy_invalid"

    zone_mapped = f"{MAPPED_LOOPBACK}%eth0"
    with pytest.raises(CatalogError) as excinfo:
        _policy(allowed_hosts=[zone_mapped])
    assert excinfo.value.code == "egress_policy_invalid"


def test_punycode_allowed_but_non_ascii_host_rejected() -> None:
    policy = _policy(allowed_hosts=["xn--exmple-cua.com"])
    validate_egress_url(
        "https://xn--exmple-cua.com/v1", policy, resolver=FakeResolver()
    )
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(
            "https://exämple.com/v1", policy, resolver=FakeResolver()
        )
    assert excinfo.value.code == "egress_url_invalid"
    with pytest.raises(CatalogError) as excinfo:
        _policy(allowed_hosts=["exämple.com"])
    assert excinfo.value.code == "egress_policy_invalid"


def test_trailing_dot_rules() -> None:
    validate_egress_url(
        "https://api.example.com./v1", _policy(), resolver=FakeResolver()
    )
    for url in (
        "https://api.example.com../v1",
        "https://api.example.com.../v1",
    ):
        with pytest.raises(CatalogError) as excinfo:
            validate_egress_url(url, _policy(), resolver=FakeResolver())
        assert excinfo.value.code == "egress_url_invalid"
    with pytest.raises(CatalogError) as excinfo:
        _policy(allowed_hosts=["api.example.com.."])
    assert excinfo.value.code == "egress_policy_invalid"


@pytest.mark.parametrize(
    "bad_host_url",
    [
        "https://api..example.com/v1",
        "https://api.example.com%40evil.example.net/v1",
        "https://api.example.com%2e/v1",
    ],
)
def test_malformed_url_hosts_map_to_url_invalid(bad_host_url) -> None:
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_url(bad_host_url, _policy(), resolver=FakeResolver())
    assert excinfo.value.code == "egress_url_invalid"


def test_public_validators_reject_bad_policy_shape_with_catalog_error() -> None:
    for policy in ({}, "not-a-mapping", {"allowed_hosts": []}):
        with pytest.raises(CatalogError) as excinfo:
            validate_egress_url("https://api.example.com/v1", policy)
        assert excinfo.value.code == "egress_policy_invalid"
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_redirect(
            "https://api.example.com/next",
            url="https://api.example.com/start",
            policy="not-a-mapping",
        )
    assert excinfo.value.code == "egress_policy_invalid"
    with pytest.raises(CatalogError) as excinfo:
        validate_egress_redirect(
            "https://api.example.com/next",
            url="https://api.example.com/start",
            policy={},
        )
    assert excinfo.value.code == "egress_policy_invalid"


def test_special_non_routable_ranges_denied_unless_explicitly_allowed_as_network() -> None:
    for address in (ORCHID_V2_ADDRESS, DRONE_DET_ADDRESS):
        policy = _policy(allowed_hosts=[str(address)])
        with pytest.raises(CatalogError) as excinfo:
            validate_egress_url(_url_with_host(str(address)), policy)
        assert excinfo.value.code == "egress_address_denied"

    orchid_network = str(
        ipaddress.ip_network(f"{ORCHID_V2_ADDRESS}/28", strict=False)
    )
    policy = _policy(
        allowed_hosts=[str(ORCHID_V2_ADDRESS)],
        allowed_networks=[orchid_network],
    )
    validate_egress_url(_url_with_host(str(ORCHID_V2_ADDRESS)), policy)
