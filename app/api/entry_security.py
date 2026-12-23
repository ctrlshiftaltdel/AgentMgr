"""Surface-isolated Host, Origin, proxy-header and path security (ADR-012 / TH-38).

Hub, B1 and B2 MUST each construct their own :class:`EntrySecurityConfig` with
disjoint default allowlists.  No surface falls back to another surface's
environment variables or default host list.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.api.errors import error_body

__all__ = [
    "B1_ALLOWED_HOSTS_ENV",
    "B1_ALLOWED_ORIGINS_ENV",
    "B1_LEGACY_ALLOWED_HOSTS_ENV",
    "B1_TRUSTED_PROXIES_ENV",
    "B2_ALLOWED_HOSTS_ENV",
    "B2_ALLOWED_ORIGINS_ENV",
    "B2_TRUSTED_PROXIES_ENV",
    "HUB_ALLOWED_HOSTS_ENV",
    "HUB_ALLOWED_ORIGINS_ENV",
    "HUB_TRUSTED_PROXIES_ENV",
    "EntrySecurityConfig",
    "EntrySecurityMiddleware",
    "SurfaceName",
    "load_entry_security_config",
    "resolve_client_ip_from_trusted_proxy",
]

SurfaceName = Literal["hub", "b1", "b2"]

HUB_ALLOWED_HOSTS_ENV = "AJAIMGR_HUB_ALLOWED_HOSTS"
HUB_ALLOWED_ORIGINS_ENV = "AJAIMGR_HUB_ALLOWED_ORIGINS"
HUB_TRUSTED_PROXIES_ENV = "AJAIMGR_HUB_TRUSTED_PROXIES"

B1_ALLOWED_HOSTS_ENV = "AJAIMGR_B1_ALLOWED_HOSTS"
B1_LEGACY_ALLOWED_HOSTS_ENV = "AJAIMGR_MCP_ALLOWED_HOSTS"
B1_ALLOWED_ORIGINS_ENV = "AJAIMGR_B1_ALLOWED_ORIGINS"
B1_TRUSTED_PROXIES_ENV = "AJAIMGR_B1_TRUSTED_PROXIES"

B2_ALLOWED_HOSTS_ENV = "AJAIMGR_B2_ALLOWED_HOSTS"
B2_ALLOWED_ORIGINS_ENV = "AJAIMGR_B2_ALLOWED_ORIGINS"
B2_TRUSTED_PROXIES_ENV = "AJAIMGR_B2_TRUSTED_PROXIES"

#: Strictly disjoint per-surface loopback defaults (ADR-012).
_DEFAULT_ALLOWED_HOSTS: dict[SurfaceName, tuple[str, ...]] = {
    "hub": ("127.0.0.1:8100", "localhost:8100", "[::1]:8100"),
    "b1": ("127.0.0.1:8000", "localhost:8000", "[::1]:8000"),
    "b2": ("127.0.0.1:8200", "localhost:8200", "[::1]:8200"),
}

_ALWAYS_FORBIDDEN_PROXY_HEADERS: frozenset[bytes] = frozenset(
    {b"x-original-url", b"x-rewrite-url", b"x-forwarded-prefix"}
)

_CONDITIONAL_PROXY_HEADERS: frozenset[bytes] = frozenset(
    {
        b"forwarded",
        b"x-forwarded-for",
        b"x-forwarded-host",
        b"x-forwarded-proto",
        b"x-forwarded-port",
        b"x-real-ip",
    }
)

_CONFUSING_PATH_MARKERS: tuple[str, ...] = (
    "//",
    "/.",
    "..",
    "%2e",
    "%2f",
    "%5c",
    "\\",
    "%00",
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _is_loopback_host(host_pattern: str) -> bool:
    candidate = host_pattern.strip().lower()
    if candidate.startswith("["):
        host = candidate.split("]", 1)[0] + "]"
        return host == "[::1]"
    host = candidate.rsplit(":", 1)[0] if candidate.count(":") == 1 else candidate
    return host in {"127.0.0.1", "localhost"}


def _derive_origins(allowed_hosts: Sequence[str]) -> tuple[str, ...]:
    origins: list[str] = []
    for host in allowed_hosts:
        normalized = host.strip().lower()
        if not normalized:
            continue
        schemes = ("http", "https") if _is_loopback_host(normalized) else ("https",)
        for scheme in schemes:
            origin = f"{scheme}://{normalized}"
            if origin not in origins:
                origins.append(origin)
    return tuple(origins)


def _parse_networks(entries: Sequence[str]) -> tuple[IPNetwork, ...]:
    networks: list[IPNetwork] = []
    for entry in entries:
        text = entry.strip()
        if not text:
            continue
        networks.append(ipaddress.ip_network(text, strict=False))
    return tuple(networks)


def _host_matches(value: str, pattern: str) -> bool:
    candidate = value.strip().lower()
    pat = pattern.strip().lower()
    if not candidate or not pat:
        return False
    if pat.endswith(":*"):
        prefix = pat[:-2]
        if candidate == prefix:
            return True
        if prefix.startswith("["):
            if not candidate.startswith(prefix + ":"):
                return False
            port = candidate[len(prefix) + 1 :]
            return port.isdigit()
        if not candidate.startswith(prefix + ":"):
            return False
        port = candidate[len(prefix) + 1 :]
        return port.isdigit()
    return candidate == pat


def _origin_matches(origin: str, pattern: str) -> bool:
    candidate = origin.strip().lower()
    pat = pattern.strip().lower()
    if not candidate or candidate == "null" or not pat:
        return False
    parsed_cand = urlsplit(candidate)
    if (
        parsed_cand.scheme not in {"http", "https"}
        or not parsed_cand.netloc
        or parsed_cand.path not in {"", "/"}
        or parsed_cand.query
        or parsed_cand.fragment
    ):
        return False
    parsed_pat = urlsplit(pat)
    if parsed_cand.scheme != parsed_pat.scheme or not parsed_pat.netloc:
        return False
    return _host_matches(parsed_cand.netloc, parsed_pat.netloc)


@dataclass(frozen=True)
class EntrySecurityConfig:
    """Immutable per-surface transport & proxy security configuration."""

    surface: SurfaceName
    allowed_hosts: tuple[str, ...]
    allowed_origins: tuple[str, ...]
    trusted_proxies: tuple[IPNetwork, ...] = ()

    def host_allowed(self, host: str) -> bool:
        return any(_host_matches(host, pattern) for pattern in self.allowed_hosts)

    def origin_allowed(self, origin: str) -> bool:
        return any(_origin_matches(origin, pattern) for pattern in self.allowed_origins)

    def peer_is_trusted_proxy(self, client_host: str | None) -> bool:
        if not client_host or not self.trusted_proxies:
            return False
        try:
            peer_ip = ipaddress.ip_address(client_host)
        except ValueError:
            return False
        return any(peer_ip in net for net in self.trusted_proxies)

    def to_mcp_transport_security(self) -> TransportSecuritySettings:
        """Build matching MCP SDK ``TransportSecuritySettings`` for this surface."""
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(self.allowed_hosts),
            allowed_origins=list(self.allowed_origins),
        )


def load_entry_security_config(
    surface: SurfaceName,
    *,
    env: dict[str, str] | None = None,
) -> EntrySecurityConfig:
    """Load strictly surface-scoped security settings from the environment."""

    source = os.environ if env is None else env
    if surface == "hub":
        hosts = _parse_csv(source.get(HUB_ALLOWED_HOSTS_ENV)) or _DEFAULT_ALLOWED_HOSTS["hub"]
        origins = _parse_csv(source.get(HUB_ALLOWED_ORIGINS_ENV)) or _derive_origins(hosts)
        proxies = _parse_networks(_parse_csv(source.get(HUB_TRUSTED_PROXIES_ENV)))
        return EntrySecurityConfig(
            surface="hub",
            allowed_hosts=hosts,
            allowed_origins=origins,
            trusted_proxies=proxies,
        )
    if surface == "b1":
        hosts = (
            _parse_csv(source.get(B1_ALLOWED_HOSTS_ENV))
            or _parse_csv(source.get(B1_LEGACY_ALLOWED_HOSTS_ENV))
            or _DEFAULT_ALLOWED_HOSTS["b1"]
        )
        origins = _parse_csv(source.get(B1_ALLOWED_ORIGINS_ENV)) or _derive_origins(hosts)
        proxies = _parse_networks(_parse_csv(source.get(B1_TRUSTED_PROXIES_ENV)))
        return EntrySecurityConfig(
            surface="b1",
            allowed_hosts=hosts,
            allowed_origins=origins,
            trusted_proxies=proxies,
        )
    if surface == "b2":
        # B2 NEVER inherits B1's AJAIMGR_MCP_ALLOWED_HOSTS or Hub settings.
        hosts = _parse_csv(source.get(B2_ALLOWED_HOSTS_ENV)) or _DEFAULT_ALLOWED_HOSTS["b2"]
        origins = _parse_csv(source.get(B2_ALLOWED_ORIGINS_ENV)) or _derive_origins(hosts)
        proxies = _parse_networks(_parse_csv(source.get(B2_TRUSTED_PROXIES_ENV)))
        return EntrySecurityConfig(
            surface="b2",
            allowed_hosts=hosts,
            allowed_origins=origins,
            trusted_proxies=proxies,
        )
    raise ValueError(f"unknown entry surface: {surface!r}")


def _header_values(raw_headers: Sequence[tuple[bytes, bytes]], name: bytes) -> list[str]:
    values: list[str] = []
    for k, v in raw_headers:
        if k.lower() == name:
            values.append(v.decode("latin-1"))
    return values


def _parse_ip_candidate(raw: str) -> str | None:
    candidate = raw.strip().strip('"').strip()
    if not candidate or candidate.lower() == "unknown" or candidate.startswith("_"):
        return None
    if candidate.startswith("["):
        end = candidate.find("]")
        if end <= 1:
            return None
        rest = candidate[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return None
        candidate = candidate[1:end]
    elif candidate.count(":") == 1:
        host_part, port_part = candidate.split(":", 1)
        if port_part.isdigit():
            candidate = host_part
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _extract_forwarded_chain(raw_headers: Sequence[tuple[bytes, bytes]]) -> list[str]:
    xff_ips: list[str] = []
    for value in _header_values(raw_headers, b"x-forwarded-for"):
        for part in value.split(","):
            parsed = _parse_ip_candidate(part)
            if parsed is not None:
                xff_ips.append(parsed)
    if xff_ips:
        return xff_ips

    forwarded_ips: list[str] = []
    for value in _header_values(raw_headers, b"forwarded"):
        for entry in value.split(","):
            for param in entry.split(";"):
                key, sep, val = param.partition("=")
                if sep and key.strip().lower() == "for":
                    parsed = _parse_ip_candidate(val)
                    if parsed is not None:
                        forwarded_ips.append(parsed)
    if forwarded_ips:
        return forwarded_ips

    real_ips: list[str] = []
    for value in _header_values(raw_headers, b"x-real-ip"):
        for part in value.split(","):
            parsed = _parse_ip_candidate(part)
            if parsed is not None:
                real_ips.append(parsed)
    return real_ips


def resolve_client_ip_from_trusted_proxy(
    peer_host: str | None,
    raw_headers: Sequence[tuple[bytes, bytes]],
    config: EntrySecurityConfig,
) -> str | None:
    """Resolve the effective client IP from forwarded headers behind a trusted proxy.

    When ``peer_host`` is not in ``config.trusted_proxies``, forwarded headers
    are ignored and ``peer_host`` is returned unchanged.  When ``peer_host`` is
    trusted, entries are peeled right-to-left (closest hop first) so spoofed
    leftmost entries cannot override the client address observed by the trusted
    proxy tier.  If every valid hop is itself trusted, the leftmost valid IP is
    returned; if no valid IP is present, ``peer_host`` is returned.
    """
    if not config.peer_is_trusted_proxy(peer_host):
        return peer_host
    chain = _extract_forwarded_chain(raw_headers)
    if not chain:
        return peer_host
    for ip_str in reversed(chain):
        if not config.peer_is_trusted_proxy(ip_str):
            return ip_str
    return chain[0]


def _path_is_confusing(path: str, raw_path: bytes | None) -> bool:
    for candidate in (path, raw_path.decode("latin-1", errors="replace") if raw_path is not None else ""):
        if not candidate:
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
            return True
        lowered = candidate.lower()
        if any(marker in lowered for marker in _CONFUSING_PATH_MARKERS):
            return True
    return False


class EntrySecurityMiddleware:
    """ASGI gate enforcing path hygiene, Host/Origin allowlists and proxy trust."""

    def __init__(self, app: ASGIApp, *, config: EntrySecurityConfig) -> None:
        self.app = app
        self._config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        raw_path = scope.get("raw_path")
        if _path_is_confusing(path, raw_path if isinstance(raw_path, bytes) else None):
            response = JSONResponse(
                status_code=400,
                content=error_body("invalid_path", "invalid request path"),
            )
            await response(scope, receive, send)
            return

        raw_headers = list(scope.get("headers") or ())
        header_names = {k.lower() for k, _v in raw_headers}

        # 1. Host header: require exactly one, matching this surface's allowlist.
        host_values = _header_values(raw_headers, b"host")
        if len(host_values) != 1 or not host_values[0].strip():
            response = JSONResponse(
                status_code=400,
                content=error_body("invalid_host", "missing or duplicate host header"),
            )
            await response(scope, receive, send)
            return
        if not self._config.host_allowed(host_values[0]):
            response = JSONResponse(
                status_code=421,
                content=error_body("misdirected_request", "host not allowed"),
            )
            await response(scope, receive, send)
            return

        # 2. Proxy / forwarded headers: fail closed unless sent by a trusted proxy.
        if header_names & _ALWAYS_FORBIDDEN_PROXY_HEADERS:
            response = JSONResponse(
                status_code=400,
                content=error_body("forbidden_proxy_header", "forbidden proxy header"),
            )
            await response(scope, receive, send)
            return
        if header_names & _CONDITIONAL_PROXY_HEADERS:
            client = scope.get("client")
            peer_host = client[0] if isinstance(client, tuple) and client else None
            if not self._config.peer_is_trusted_proxy(peer_host):
                response = JSONResponse(
                    status_code=403,
                    content=error_body("untrusted_proxy_header", "untrusted proxy header"),
                )
                await response(scope, receive, send)
                return
            xfh_values = _header_values(raw_headers, b"x-forwarded-host")
            if xfh_values:
                if len(xfh_values) != 1 or not self._config.host_allowed(xfh_values[0]):
                    response = JSONResponse(
                        status_code=421,
                        content=error_body("misdirected_request", "forwarded host not allowed"),
                    )
                    await response(scope, receive, send)
                    return

        # 3. Origin check: absent Origin allowed for non-browser clients; present
        #    Origin must be single and in this surface's exact allowlist.
        origin_values = _header_values(raw_headers, b"origin")
        if origin_values:
            if len(origin_values) != 1 or not self._config.origin_allowed(origin_values[0]):
                response = JSONResponse(
                    status_code=403,
                    content=error_body("forbidden_origin", "origin not allowed"),
                )
                await response(scope, receive, send)
                return

        client = scope.get("client")
        peer_host = client[0] if isinstance(client, tuple) and client else None
        state = scope.setdefault("state", {})
        if isinstance(state, dict):
            state["entry_direct_peer"] = peer_host
            state["entry_client_ip"] = resolve_client_ip_from_trusted_proxy(
                peer_host, raw_headers, self._config
            )

        await self.app(scope, receive, send)
