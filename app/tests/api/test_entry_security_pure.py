"""Pure unit tests for per-surface EntrySecurityConfig and middleware (Issue #166)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.entry_security import (
    B1_LEGACY_ALLOWED_HOSTS_ENV,
    B2_ALLOWED_HOSTS_ENV,
    HUB_ALLOWED_HOSTS_ENV,
    EntrySecurityMiddleware,
    load_entry_security_config,
    resolve_client_ip_from_trusted_proxy,
)


def test_disjoint_surface_defaults_and_no_cross_surface_env_fallback() -> None:
    hub = load_entry_security_config("hub", env={})
    b1 = load_entry_security_config("b1", env={})
    b2 = load_entry_security_config("b2", env={})

    assert set(hub.allowed_hosts).isdisjoint(b1.allowed_hosts)
    assert set(hub.allowed_hosts).isdisjoint(b2.allowed_hosts)
    assert set(b1.allowed_hosts).isdisjoint(b2.allowed_hosts)

    # Setting B1 legacy env affects ONLY B1, never Hub or B2.
    env = {B1_LEGACY_ALLOWED_HOSTS_ENV: "b1.internal.example:8443"}
    assert load_entry_security_config("b1", env=env).allowed_hosts == (
        "b1.internal.example:8443",
    )
    assert load_entry_security_config("hub", env=env).allowed_hosts == hub.allowed_hosts
    assert load_entry_security_config("b2", env=env).allowed_hosts == b2.allowed_hosts

    # Non-loopback host derives HTTPS-only Origin by default.
    hub_prod = load_entry_security_config(
        "hub", env={HUB_ALLOWED_HOSTS_ENV: "hub.example.com"}
    )
    assert hub_prod.allowed_origins == ("https://hub.example.com",)

    b2_prod = load_entry_security_config(
        "b2", env={B2_ALLOWED_HOSTS_ENV: "b2.example.com"}
    )
    assert b2_prod.allowed_origins == ("https://b2.example.com",)


def _echo_app(config) -> FastAPI:
    app = FastAPI()

    @app.post("/mcp")
    @app.post("/mcp/")
    def mcp_echo() -> dict[str, bool]:
        return {"ok": True}

    app.add_middleware(EntrySecurityMiddleware, config=config)
    return app


def test_entry_security_middleware_host_origin_proxy_and_path_checks() -> None:
    cfg = load_entry_security_config(
        "hub",
        env={
            HUB_ALLOWED_HOSTS_ENV: "hub.example.com",
            "AJAIMGR_HUB_TRUSTED_PROXIES": "198.51.100.10/32",
        },
    )
    app = _echo_app(cfg)

    with TestClient(app, base_url="https://hub.example.com", follow_redirects=False) as client:
        # Allowed host, absent Origin (non-browser client).
        ok = client.post("/mcp")
        assert ok.status_code == 200

        # Allowed host + matching HTTPS Origin.
        ok_origin = client.post("/mcp/", headers={"Origin": "https://hub.example.com"})
        assert ok_origin.status_code == 200

        # Forbidden HTTP / foreign / null Origin.
        for bad_origin in ("http://hub.example.com", "https://evil.example.net", "null"):
            res = client.post("/mcp", headers={"Origin": bad_origin})
            assert res.status_code == 403, bad_origin

        # Always-forbidden proxy rewrite headers.
        for hdr in ("X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix"):
            res = client.post("/mcp", headers={hdr: "/admin"})
            assert res.status_code == 400, hdr

        # Untrusted peer sending forwarded headers fails closed (403).
        forged_fwd = client.post("/mcp", headers={"X-Forwarded-For": "203.0.113.1"})
        assert forged_fwd.status_code == 403

        # Wrong Host -> 421.
        wrong_host = client.post("/mcp", headers={"Host": "b1.example.com"})
        assert wrong_host.status_code == 421

        # Confusing paths -> 400.
        for bad_path in ("/mcp//", "/mcp/%2e%2e/admin", "/%2f/mcp"):
            res = client.post(bad_path)
            assert res.status_code == 400, bad_path


@pytest.mark.anyio
async def test_trusted_proxy_headers_validated_and_wrong_xfh_rejected() -> None:
    import httpx2

    cfg = load_entry_security_config(
        "hub",
        env={
            HUB_ALLOWED_HOSTS_ENV: "hub.example.com",
            "AJAIMGR_HUB_TRUSTED_PROXIES": "198.51.100.10/32",
        },
    )
    app = _echo_app(cfg)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("198.51.100.10", 54321)),
        base_url="https://hub.example.com",
    ) as trusted:
        res_ok = await trusted.post(
            "/mcp",
            headers={
                "X-Forwarded-For": "203.0.113.7",
                "X-Forwarded-Host": "hub.example.com",
            },
        )
        assert res_ok.status_code == 200

        res_bad_xfh = await trusted.post(
            "/mcp",
            headers={
                "X-Forwarded-For": "203.0.113.7",
                "X-Forwarded-Host": "evil.example.net",
            },
        )
        assert res_bad_xfh.status_code == 421

    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app, client=("198.51.100.99", 54321)),
        base_url="https://hub.example.com",
    ) as untrusted:
        res_denied = await untrusted.post(
            "/mcp", headers={"X-Forwarded-For": "203.0.113.7"}
        )
        assert res_denied.status_code == 403


def test_resolve_client_ip_from_trusted_proxy_peels_right_to_left() -> None:
    cfg = load_entry_security_config(
        "b2",
        env={
            B2_ALLOWED_HOSTS_ENV: "b2.example.com",
            "AJAIMGR_B2_TRUSTED_PROXIES": "198.51.100.10/32,198.51.100.11/32",
        },
    )

    # Untrusted peer ignores X-Forwarded-For completely.
    assert (
        resolve_client_ip_from_trusted_proxy(
            "203.0.113.99",
            [(b"x-forwarded-for", b"203.0.113.10")],
            cfg,
        )
        == "203.0.113.99"
    )

    # Spoofed leftmost IP is skipped by right-to-left peeling.
    assert (
        resolve_client_ip_from_trusted_proxy(
            "198.51.100.10",
            [(b"x-forwarded-for", b"192.0.2.1, 203.0.113.10")],
            cfg,
        )
        == "203.0.113.10"
    )

    # Multi-hop trusted proxy chain stops at the first untrusted hop.
    assert (
        resolve_client_ip_from_trusted_proxy(
            "198.51.100.10",
            [(b"x-forwarded-for", b"192.0.2.99, 203.0.113.20, 198.51.100.11")],
            cfg,
        )
        == "203.0.113.20"
    )

    # RFC 7239 Forwarded header with quoted IPv6+port.
    assert (
        resolve_client_ip_from_trusted_proxy(
            "198.51.100.10",
            [(b"forwarded", b'for="192.0.2.1", for="[2001:db8::5]:443"')],
            cfg,
        )
        == "2001:db8::5"
    )

    # X-Real-IP fallback when neither XFF nor Forwarded is present.
    assert (
        resolve_client_ip_from_trusted_proxy(
            "198.51.100.10",
            [(b"x-real-ip", b"203.0.113.30:5555")],
            cfg,
        )
        == "203.0.113.30"
    )
