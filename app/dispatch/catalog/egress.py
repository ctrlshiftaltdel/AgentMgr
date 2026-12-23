"""Deterministic egress whitelist and SSRF validation.

All checks fail closed.  The resolver is injectable so unit tests never touch
the network; :func:`default_resolver` is the only production entry point that
performs DNS resolution.

Documented behavior / boundaries:

* **Hostnames are A-label only**: labels must be ASCII ``[a-z0-9-]`` (so
  punycode ``xn--...`` works by exact/whitelisted match).  No UTS#46 / IDNA
  conversion is performed; non-ASCII labels are rejected outright.  Hosts
  containing ``%`` (including IPv6 zone-ids such as ``fe80::1%25eth0``) are
  rejected in both policy normalization and URL validation.
* **Hostname normalization**: lowercasing and at most one trailing dot are
  accepted; multiple trailing dots are rejected.
* **``allowed_networks`` precedence**: an explicitly declared allowed network
  is checked *before* the default global-routable rules, so a service can
  deliberately allow private / loopback / cloud-metadata ranges.  Such a
  declaration is part of the declaration hashed into ``tool_contract_hash``
  and therefore requires the approval binding.
* **IANA special-purpose non-routable ranges**: ORCHIDv2 (``2001:20::/28``)
  and Drone Remote ID DET (``2001:30::/28``) are denied by default even though
  CPython's ``ipaddress`` currently classifies them as ``is_global``; the
  explicit ``allowed_networks`` precedence still applies if an approved
  declaration allows such a network on purpose.
* **DNS rebinding**: address resolution here is a validation-time check only;
  it cannot prevent DNS rebinding at connect time.  The connector (``P2-1``)
  must re-resolve and pin the checked addresses when it actually connects.
* **Redirects**: denied by default.  If a policy explicitly sets
  ``allow_redirects``, the connector must first resolve a relative
  ``Location`` header to an absolute URL and then pass every hop to
  :func:`validate_egress_redirect` / :func:`validate_egress_url`.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import urlsplit

from app.dispatch.catalog.errors import CatalogError

__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "EgressResolver",
    "SPECIAL_NON_ROUTABLE_NETWORKS",
    "default_resolver",
    "normalize_egress_policy",
    "validate_egress_redirect",
    "validate_egress_url",
]

#: Schemes that may ever appear in an egress policy.  ``http`` must be
#: explicitly listed; omitting ``allowed_schemes`` defaults to ``https`` only.
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
DEFAULT_ALLOWED_SCHEMES: tuple[str, ...] = ("https",)

#: IANA special-purpose identifier ranges that CPython currently reports with
#: ``is_global=True`` but which are not routed on the public Internet.  They
#: are denied by default (an explicit ``allowed_networks`` entry still wins).
SPECIAL_NON_ROUTABLE_NETWORKS: tuple[
    ipaddress.IPv4Network | ipaddress.IPv6Network, ...
] = (
    ipaddress.ip_network(
        f"{ipaddress.IPv6Address(bytes.fromhex('20010020000000000000000000000000'))}/28"
    ),
    ipaddress.ip_network(
        f"{ipaddress.IPv6Address(bytes.fromhex('20010030000000000000000000000000'))}/28"
    ),
)

_IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
EgressResolver = Callable[[str], Iterable[_IPAddress | str]]

_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HOST_FORBIDDEN = re.compile(r"[\s/\\@:?#\[\]%]")


def default_resolver(host: str) -> list[_IPAddress]:
    """Resolve ``host`` through the OS resolver (production default only)."""

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:  # pragma: no cover - network dependent
        raise CatalogError(
            "egress_resolution_failed", context={"host": host}
        ) from exc
    addresses: list[_IPAddress] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw = sockaddr[0]
        if raw in seen:
            continue
        seen.add(raw)
        try:
            addresses.append(ipaddress.ip_address(raw))
        except ValueError:
            continue
    return addresses


def _normalize_domain(
    value: str, *, field: str, code: str = "egress_policy_invalid"
) -> str:
    lowered = value.lower()
    if lowered.endswith("."):
        lowered = lowered[:-1]
    if not lowered or lowered.endswith(".") or len(lowered) > 253:
        raise CatalogError(code, context={"field": field})
    labels = lowered.split(".")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise CatalogError(code, context={"field": field})
    return lowered


def _normalize_host_entry(entry: Any, *, field: str) -> str:
    if not isinstance(entry, str):
        raise CatalogError("egress_policy_invalid", context={"field": field})
    value = entry.strip()
    if not value or value != entry or "%" in value:
        raise CatalogError("egress_policy_invalid", context={"field": field})
    if value.startswith("*."):
        suffix = value[2:]
        if "*" in suffix:
            raise CatalogError("egress_policy_invalid", context={"field": field})
        try:
            ipaddress.ip_address(suffix)
        except ValueError:
            pass
        else:
            raise CatalogError("egress_policy_invalid", context={"field": field})
        return "*." + _normalize_domain(suffix, field=field)
    if "*" in value:
        raise CatalogError("egress_policy_invalid", context={"field": field})
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return _normalize_domain(value, field=field)


def _normalize_network(entry: Any, *, field: str) -> str:
    if not isinstance(entry, str):
        raise CatalogError("egress_policy_invalid", context={"field": field})
    try:
        network = ipaddress.ip_network(entry, strict=True)
    except ValueError as exc:
        raise CatalogError(
            "egress_policy_invalid", context={"field": field}
        ) from exc
    return str(network)


def normalize_egress_policy(raw: Any) -> dict[str, Any]:
    """Validate and normalize an egress policy declaration (fail closed)."""

    if not isinstance(raw, Mapping):
        raise CatalogError("egress_policy_invalid", context={"field": "egress_policy"})
    allowed_keys = {
        "allowed_schemes",
        "allowed_ports",
        "allowed_hosts",
        "allowed_networks",
        "allow_redirects",
    }
    unknown = set(raw) - allowed_keys
    if unknown:
        raise CatalogError(
            "egress_policy_invalid",
            context={"field": "egress_policy", "unknown": sorted(unknown)},
        )

    raw_schemes = raw.get("allowed_schemes", list(DEFAULT_ALLOWED_SCHEMES))
    if not isinstance(raw_schemes, (list, tuple)) or not raw_schemes:
        raise CatalogError(
            "egress_policy_invalid", context={"field": "allowed_schemes"}
        )
    schemes: set[str] = set()
    for scheme in raw_schemes:
        if not isinstance(scheme, str) or scheme.lower() not in ALLOWED_SCHEMES:
            raise CatalogError(
                "egress_policy_invalid", context={"field": "allowed_schemes"}
            )
        schemes.add(scheme.lower())

    raw_ports = raw.get("allowed_ports", [])
    if not isinstance(raw_ports, (list, tuple)):
        raise CatalogError("egress_policy_invalid", context={"field": "allowed_ports"})
    ports: set[int] = set()
    for port in raw_ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise CatalogError(
                "egress_policy_invalid", context={"field": "allowed_ports"}
            )
        if port < 1 or port > 65535:
            raise CatalogError(
                "egress_policy_invalid", context={"field": "allowed_ports"}
            )
        ports.add(port)

    raw_hosts = raw.get("allowed_hosts")
    if not isinstance(raw_hosts, (list, tuple)) or not raw_hosts:
        raise CatalogError("egress_policy_invalid", context={"field": "allowed_hosts"})
    hosts = sorted(
        {_normalize_host_entry(entry, field="allowed_hosts") for entry in raw_hosts}
    )

    raw_networks = raw.get("allowed_networks", [])
    if not isinstance(raw_networks, (list, tuple)):
        raise CatalogError(
            "egress_policy_invalid", context={"field": "allowed_networks"}
        )
    networks = sorted(
        {
            _normalize_network(entry, field="allowed_networks")
            for entry in raw_networks
        }
    )

    allow_redirects = raw.get("allow_redirects", False)
    if not isinstance(allow_redirects, bool):
        raise CatalogError(
            "egress_policy_invalid", context={"field": "allow_redirects"}
        )

    return {
        "allow_redirects": allow_redirects,
        "allowed_hosts": hosts,
        "allowed_networks": networks,
        "allowed_ports": sorted(ports),
        "allowed_schemes": sorted(schemes),
    }


def _normalize_url_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return _normalize_domain(host, field="host", code="egress_url_invalid")


def _host_whitelisted(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    normalized = _normalize_url_host(host)
    for entry in allowed_hosts:
        if entry.startswith("*."):
            suffix = entry[2:]
            if normalized.endswith("." + suffix):
                label = normalized[: -(len(suffix) + 1)]
                if label and "." not in label:
                    return True
        elif normalized == entry:
            return True
    return False


def _unwrap_address(address: _IPAddress) -> _IPAddress:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _address_allowed(
    address: _IPAddress, allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
) -> bool:
    candidate = _unwrap_address(address)
    for network in allowed_networks:
        if candidate.version == network.version and candidate in network:
            return True
    for special_network in SPECIAL_NON_ROUTABLE_NETWORKS:
        if (
            candidate.version == special_network.version
            and candidate in special_network
        ):
            return False
    if (
        candidate.is_loopback
        or candidate.is_private
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
        or getattr(candidate, "is_site_local", False)
        or not candidate.is_global
    ):
        return False
    return True


def _resolve_host(host: str, resolver: EgressResolver | None) -> list[_IPAddress]:
    resolve = resolver or default_resolver
    try:
        raw_addresses = resolve(host)
    except CatalogError:
        raise
    except Exception as exc:
        raise CatalogError(
            "egress_resolution_failed", context={"host": host}
        ) from exc
    if raw_addresses is None:
        raise CatalogError("egress_resolution_failed", context={"host": host})
    addresses: list[_IPAddress] = []
    try:
        iterator = iter(raw_addresses)
        for raw in iterator:
            if isinstance(raw, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
                addresses.append(raw)
            elif isinstance(raw, str):
                addresses.append(ipaddress.ip_address(raw))
            else:
                raise CatalogError(
                    "egress_resolution_failed", context={"host": host}
                )
    except CatalogError:
        raise
    except Exception as exc:
        raise CatalogError(
            "egress_resolution_failed", context={"host": host}
        ) from exc
    if not addresses:
        raise CatalogError("egress_resolution_failed", context={"host": host})
    return addresses


def _parse_and_validate(
    url: Any, policy: Mapping[str, Any], resolver: EgressResolver | None
) -> None:
    if not isinstance(url, str) or not url:
        raise CatalogError("egress_url_invalid", context={"field": "url"})
    if url != url.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise CatalogError("egress_url_invalid", context={"field": "url"})
    if "\\" in url:
        raise CatalogError("egress_url_invalid", context={"field": "url"})
    if "#" in url:
        raise CatalogError("egress_fragment_denied", context={})
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise CatalogError("egress_url_invalid", context={"field": "url"}) from exc

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise CatalogError("egress_userinfo_denied", context={})

    # Reject percent-encoding in the authority outright (IPv6 zone-ids such as
    # ``%25eth0`` are stripped by urllib before ``hostname`` is exposed).
    if "%" in parsed.netloc:
        raise CatalogError("egress_url_invalid", context={"field": "host"})

    scheme = parsed.scheme.lower()
    if not scheme or scheme not in policy["allowed_schemes"]:
        raise CatalogError("egress_scheme_denied", context={"scheme": scheme})

    if not parsed.netloc or parsed.hostname is None:
        raise CatalogError("egress_url_invalid", context={"field": "host"})

    try:
        port = parsed.port
    except ValueError as exc:
        raise CatalogError("egress_port_denied", context={}) from exc
    default_port = DEFAULT_PORTS.get(scheme)
    allowed_ports = set(policy["allowed_ports"])
    if default_port is not None:
        allowed_ports.add(default_port)
    if port is None:
        if default_port is None:
            raise CatalogError("egress_port_denied", context={})
    elif port not in allowed_ports:
        raise CatalogError("egress_port_denied", context={"port": port})

    host = parsed.hostname
    if host is None or host == "":
        raise CatalogError("egress_url_invalid", context={"field": "host"})
    if host != host.strip():
        raise CatalogError("egress_url_invalid", context={"field": "host"})
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
        if _HOST_FORBIDDEN.search(host):
            raise CatalogError("egress_url_invalid", context={"field": "host"})
        normalized_host = _normalize_domain(
            host, field="host", code="egress_url_invalid"
        )
    else:
        normalized_host = str(literal)

    if not _host_whitelisted(normalized_host, tuple(policy["allowed_hosts"])):
        raise CatalogError("egress_host_denied", context={"host": normalized_host})

    if literal is not None:
        candidates: list[_IPAddress] = [literal]
    else:
        candidates = _resolve_host(normalized_host, resolver)

    networks = tuple(
        ipaddress.ip_network(entry) for entry in policy["allowed_networks"]
    )
    for candidate in candidates:
        if not _address_allowed(candidate, networks):
            raise CatalogError(
                "egress_address_denied",
                context={"host": normalized_host, "address": str(candidate)},
            )


def validate_egress_url(
    url: str,
    policy: Mapping[str, Any],
    *,
    resolver: EgressResolver | None = None,
) -> None:
    """Validate one absolute URL against an egress policy (normalized here)."""

    normalized_policy = normalize_egress_policy(policy)
    _parse_and_validate(url, normalized_policy, resolver)


def validate_egress_redirect(
    location: str,
    *,
    url: str,
    policy: Mapping[str, Any],
    resolver: EgressResolver | None = None,
) -> None:
    """Validate an absolute redirect target; denied unless explicitly allowed.

    A relative ``Location`` target must first be resolved to an absolute URL by
    the connector (``P2-1``) before calling this function.
    """

    normalized_policy = normalize_egress_policy(policy)
    if not normalized_policy["allow_redirects"]:
        raise CatalogError("egress_redirect_denied", context={"from": url})
    _parse_and_validate(location, normalized_policy, resolver)
