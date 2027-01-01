"""Contract document construction, normalization and SHA-256 hashing.

The hash is computed over the canonical JSON bytes of a *built contract
document* (never over JSONB read-back text).  Keys are sorted, separators are
compact, encoding is UTF-8 with ``ensure_ascii=False`` and the payload is
domain-separated by the canonicalization version:

    sha256(b"dispatch-contract-v1\\n" + canonical_json(document))

The canonicalizer deliberately rejects **every floating-point value**
(including finite decimals such as ``1.5``, plus ``NaN``/``Infinity``):
numeric contract fields (budgets, timeouts, JSON Schema bounds) must be
expressed as integers so JSONB read-back and hashing are bit-for-bit
deterministic.  Only JSON-native values are accepted (``None``, ``bool``,
``int``, ``str``, ``list``, ``dict`` with string keys); bytes, sets,
non-string keys and arbitrary objects fail closed with
``invalid_declaration``.

Transport scope for phase 1 follows design §4.1: only controlled network
connections are accepted (``https``, ``http`` and ``mcp_streamable_http``
transports, ``http_template`` / ``mcp_streamable_http`` drivers).  Subprocess
MCP services (``mcp_stdio`` as transport or driver) are rejected with the
stable ``unsupported_transport_protocol`` / ``unsupported_driver_kind`` error
codes until their isolation requirements are evaluated separately.

MCP streamable HTTP (whether selected as ``transport_protocol`` or
``driver_kind``) requires an ``https`` endpoint: the streamable HTTP driver
carries OAuth tokens and tool invocations, so plaintext ``http`` endpoints are
rejected for it.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from app.dispatch.catalog.egress import (
    EgressResolver,
    normalize_egress_policy,
    validate_egress_url,
)
from app.dispatch.catalog.errors import CatalogError
from app.dispatch.contracts import validate_internal_identifier
from app.dispatch.registry import ConnectorRegistry, default_connector_registry
from app.governance.nextcloud_arguments import SAFE_PATTERNS, schema_types
from app.governance.policies import RISK_LEVELS

__all__ = [
    "CANONICALIZATION_VERSION",
    "CONFIRMATION_POLICIES",
    "CONTRACT_HASH_ALGORITHM",
    "DRIVER_KINDS",
    "HEALTH_STATUSES",
    "RESERVED_HUB_TOOL_PREFIXES",
    "SERVICE_KEY_PATTERN",
    "SUPPORTED_AUTH_MODES",
    "SUPPORTED_DRIVER_KINDS",
    "SUPPORTED_TRANSPORT_PROTOCOLS",
    "TOOL_CONTRACT_ID_PATTERN",
    "TRANSPORT_DRIVER_COMPATIBILITY",
    "TRANSPORT_ENDPOINT_SCHEMES",
    "build_capability_contract_document",
    "build_service_contract_document",
    "canonical_json_bytes",
    "contract_hash",
    "hash_capability_contract",
    "hash_service_contract",
    "normalize_capability_declaration",
    "normalize_service_declaration",
]

CONTRACT_HASH_ALGORITHM = "sha256"
CANONICALIZATION_VERSION = "dispatch-contract-v1"
_DOMAIN_PREFIX = (CANONICALIZATION_VERSION + "\n").encode("utf-8")

SERVICE_KEY_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
TOOL_CONTRACT_ID_PATTERN = SERVICE_KEY_PATTERN
SEMVER_PATTERN = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_HEX_PATTERN = re.compile(r"^[a-f0-9]{64}$")
_PERMISSION_PATTERN = re.compile(r"^[a-z][a-z0-9_./-]{0,127}$")

SUPPORTED_TRANSPORT_PROTOCOLS: frozenset[str] = frozenset(
    {"https", "http", "mcp_streamable_http", "internal_in_process"}
)
SUPPORTED_AUTH_MODES: frozenset[str] = frozenset(
    {
        "none",
        "oauth2_client_credentials",
        "oauth2_authorization_code",
        "api_key_header",
        "signed_request",
    }
)
SUPPORTED_DRIVER_KINDS: frozenset[str] = frozenset(
    {"http_template", "mcp_streamable_http", "internal_in_process"}
)
#: Backwards-friendly alias used in docs/tests.
DRIVER_KINDS = SUPPORTED_DRIVER_KINDS

HEALTH_STATUSES: frozenset[str] = frozenset(
    {"healthy", "degraded", "unhealthy", "unknown"}
)
RESERVED_HUB_TOOL_PREFIXES: tuple[str, ...] = ("hub.", "governance.")

#: Cross-field compatibility matrix for service declarations (also documented
#: on :func:`normalize_service_declaration`):
#: ``transport_protocol`` determines which endpoint URL schemes are coherent,
#: and ``driver_kind`` must be compatible with the transport protocol.
TRANSPORT_ENDPOINT_SCHEMES: dict[str, frozenset[str]] = {
    "https": frozenset({"https"}),
    "http": frozenset({"http"}),
    # MCP streamable HTTP carries OAuth tokens and tool calls: TLS is required.
    "mcp_streamable_http": frozenset({"https"}),
    # In-process adapters never perform network URL dispatch.
    "internal_in_process": frozenset(),
}
TRANSPORT_DRIVER_COMPATIBILITY: dict[str, frozenset[str]] = {
    "https": frozenset({"http_template", "mcp_streamable_http"}),
    "http": frozenset({"http_template"}),
    "mcp_streamable_http": frozenset(
        {"http_template", "mcp_streamable_http"}
    ),
    "internal_in_process": frozenset({"internal_in_process"}),
}
RISK_LEVELS_SET: frozenset[str] = frozenset(RISK_LEVELS)
CONFIRMATION_POLICIES: frozenset[str] = frozenset(
    {"none", "confirm", "approve", "confirm_and_approve"}
)

_SCHEMA_KEYS = frozenset(
    {
        "type",
        "properties",
        "required",
        "items",
        "additionalProperties",
        "description",
        "enum",
        "format",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
    }
)
#: Accepted only where every value is checked against them: the input schema of
#: an online Nextcloud contract (#233).
_RELAY_SCHEMA_KEYS = frozenset(
    {"minItems", "maxItems", "uniqueItems", "pattern", "minProperties"}
)
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_REQUEST_TEMPLATE_KEYS = frozenset({"method", "path", "headers", "body_template"})
_HOOK_KEYS = ("idempotency", "reconciliation", "verification")


# ---------------------------------------------------------------------------
# Canonicalization / hashing
# ---------------------------------------------------------------------------


def _ensure_json_value(value: Any, *, field: str) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CatalogError("invalid_declaration", context={"field": field})
        raise CatalogError("invalid_declaration", context={"field": field})
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CatalogError(
                    "invalid_declaration", context={"field": field, "reason": "key"}
                )
            normalized[key] = _ensure_json_value(item, field=f"{field}.{key}")
        return normalized
    if isinstance(value, (list, tuple)):
        return [
            _ensure_json_value(item, field=f"{field}[]") for item in value
        ]
    raise CatalogError("invalid_declaration", context={"field": field})


def canonical_json_bytes(document: Any) -> bytes:
    """Serialize a JSON document deterministically (sorted keys, UTF-8)."""

    normalized = _ensure_json_value(document, field="contract_document")
    try:
        text = json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CatalogError("invalid_declaration", context={"field": "contract"}) from exc
    return text.encode("utf-8")


def contract_hash(document: Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 hex digest of a contract document."""

    digest = hashlib.new(CONTRACT_HASH_ALGORITHM)
    digest.update(_DOMAIN_PREFIX)
    digest.update(canonical_json_bytes(document))
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------


def _require_mapping(value: Any, *, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CatalogError("invalid_declaration", context={"field": field})
    return value


def _require_str(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise CatalogError("invalid_declaration", context={"field": field})
    return value


def _require_bool(value: Any, *, field: str) -> bool:
    if not isinstance(value, bool):
        raise CatalogError("invalid_declaration", context={"field": field})
    return value


def _require_int(
    value: Any, *, field: str, minimum: int | None = None, maximum: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CatalogError("invalid_declaration", context={"field": field})
    if minimum is not None and value < minimum:
        raise CatalogError("invalid_declaration", context={"field": field})
    if maximum is not None and value > maximum:
        raise CatalogError("invalid_declaration", context={"field": field})
    return value


def _reject_unknown(
    mapping: Mapping[str, Any], allowed: set[str], *, field: str
) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise CatalogError(
            "invalid_declaration",
            context={"field": field, "unknown": sorted(unknown)},
        )


def _require_field(mapping: Mapping[str, Any], key: str, *, field: str) -> Any:
    if key not in mapping:
        raise CatalogError("invalid_declaration", context={"field": f"{field}.{key}"})
    return mapping[key]


# ---------------------------------------------------------------------------
# Service declaration
# ---------------------------------------------------------------------------

_SERVICE_KEYS = {
    "service_key",
    "name",
    "transport_protocol",
    "endpoint_url",
    "oauth_discovery_url",
    "callback_url",
    "webhook_url",
    "auth_mode",
    "driver_kind",
    "egress_policy",
    "internal_adapter_id",
    "internal_adapter_version",
}

_NETWORK_SERVICE_FIELDS = (
    "endpoint_url",
    "oauth_discovery_url",
    "callback_url",
    "webhook_url",
    "egress_policy",
)


def normalize_service_declaration(
    raw: Any,
    *,
    resolver: EgressResolver | None = None,
    registry: ConnectorRegistry | None = None,
) -> dict[str, Any]:
    """Validate and normalize a service-module declaration.

    Cross-field consistency uses the module-level compatibility matrix:

    * ``TRANSPORT_ENDPOINT_SCHEMES``: the endpoint URL scheme must be listed
      for the declared ``transport_protocol`` (``https`` transport requires an
      ``https`` endpoint; ``http`` transport requires an ``http`` endpoint;
      the ``mcp_streamable_http`` transport requires an ``https`` endpoint
      because MCP streamable HTTP carries OAuth tokens and tool invocations
      and therefore needs TLS).
    * ``TRANSPORT_DRIVER_COMPATIBILITY``: ``driver_kind`` must be compatible
      with ``transport_protocol`` (e.g. the ``mcp_streamable_http`` driver is
      not compatible with plain ``http`` transport, and ``internal_in_process``
      may only pair with ``internal_in_process``).
    * ``internal_in_process`` requires ``auth_mode="none"``, a pre-registered
      ``(internal_adapter_id, internal_adapter_version)`` in the connector
      registry, and forbids all network/egress fields.  Network drivers forbid
      internal adapter fields.
    * Subprocess MCP (``mcp_stdio``) remains rejected as
      ``unsupported_transport_protocol`` / ``unsupported_driver_kind``.
    """

    declaration = _require_mapping(raw, field="service")
    _reject_unknown(declaration, _SERVICE_KEYS, field="service")

    service_key = _require_str(
        _require_field(declaration, "service_key", field="service"),
        field="service.service_key",
    )
    if not SERVICE_KEY_PATTERN.fullmatch(service_key):
        raise CatalogError(
            "invalid_declaration", context={"field": "service.service_key"}
        )
    name = _require_str(
        _require_field(declaration, "name", field="service"), field="service.name"
    )

    transport_protocol = _require_str(
        _require_field(declaration, "transport_protocol", field="service"),
        field="service.transport_protocol",
    )
    if transport_protocol not in SUPPORTED_TRANSPORT_PROTOCOLS:
        raise CatalogError(
            "unsupported_transport_protocol",
            context={"transport_protocol": transport_protocol},
        )

    auth_mode = _require_str(
        _require_field(declaration, "auth_mode", field="service"),
        field="service.auth_mode",
    )
    if auth_mode not in SUPPORTED_AUTH_MODES:
        raise CatalogError(
            "unsupported_auth_mode", context={"auth_mode": auth_mode}
        )

    driver_kind = _require_str(
        _require_field(declaration, "driver_kind", field="service"),
        field="service.driver_kind",
    )
    if driver_kind not in SUPPORTED_DRIVER_KINDS:
        raise CatalogError(
            "unsupported_driver_kind", context={"driver_kind": driver_kind}
        )

    if driver_kind not in TRANSPORT_DRIVER_COMPATIBILITY[transport_protocol]:
        raise CatalogError(
            "invalid_declaration",
            context={
                "field": "service.driver_kind",
                "reason": "transport_protocol_mismatch",
            },
        )

    if driver_kind == "internal_in_process":
        if auth_mode != "none":
            raise CatalogError(
                "invalid_declaration",
                context={
                    "field": "service.auth_mode",
                    "reason": "internal_in_process_requires_none_auth",
                },
            )
        for net_key in _NETWORK_SERVICE_FIELDS:
            if declaration.get(net_key) is not None:
                raise CatalogError(
                    "driver_field_conflict",
                    context={
                        "field": f"service.{net_key}",
                        "driver_kind": driver_kind,
                    },
                )
        raw_adapter_id = _require_field(
            declaration, "internal_adapter_id", field="service"
        )
        raw_adapter_version = _require_field(
            declaration, "internal_adapter_version", field="service"
        )
        try:
            adapter_id = validate_internal_identifier(
                raw_adapter_id, field="service.internal_adapter_id"
            )
        except ValueError as exc:
            raise CatalogError(
                "invalid_declaration",
                context={"field": "service.internal_adapter_id"},
            ) from exc
        adapter_version = _require_str(
            raw_adapter_version, field="service.internal_adapter_version"
        )
        if not SEMVER_PATTERN.fullmatch(adapter_version):
            raise CatalogError(
                "invalid_declaration",
                context={"field": "service.internal_adapter_version"},
            )
        active_registry = (
            registry if registry is not None else default_connector_registry()
        )
        if not active_registry.has_adapter(adapter_id, adapter_version):
            raise CatalogError(
                "internal_adapter_unregistered",
                context={
                    "internal_adapter_id": adapter_id,
                    "internal_adapter_version": adapter_version,
                },
            )
        return {
            "auth_mode": auth_mode,
            "callback_url": None,
            "driver_kind": driver_kind,
            "egress_policy": None,
            "endpoint_url": None,
            "internal_adapter_id": adapter_id,
            "internal_adapter_version": adapter_version,
            "name": name,
            "oauth_discovery_url": None,
            "service_key": service_key,
            "transport_protocol": transport_protocol,
            "webhook_url": None,
        }

    for internal_key in ("internal_adapter_id", "internal_adapter_version"):
        if declaration.get(internal_key) is not None:
            raise CatalogError(
                "driver_field_conflict",
                context={
                    "field": f"service.{internal_key}",
                    "driver_kind": driver_kind,
                },
            )

    egress_policy = normalize_egress_policy(
        _require_field(declaration, "egress_policy", field="service")
    )

    endpoint_url = _require_str(
        _require_field(declaration, "endpoint_url", field="service"),
        field="service.endpoint_url",
    )
    optional_urls: dict[str, str | None] = {}
    for url_key in ("oauth_discovery_url", "callback_url", "webhook_url"):
        value = declaration.get(url_key)
        if value is not None:
            value = _require_str(value, field=f"service.{url_key}")
        optional_urls[url_key] = value

    # Every URL field in the declaration is validated against the same egress
    # policy (all fail closed).
    validate_egress_url(endpoint_url, egress_policy, resolver=resolver)
    for url_key, value in optional_urls.items():
        if value is not None:
            validate_egress_url(value, egress_policy, resolver=resolver)

    endpoint_scheme = urlsplit(endpoint_url).scheme.lower()
    if endpoint_scheme not in TRANSPORT_ENDPOINT_SCHEMES[transport_protocol]:
        raise CatalogError(
            "invalid_declaration",
            context={
                "field": "service.endpoint_url",
                "reason": "transport_protocol_mismatch",
            },
        )
    # Defense in depth: the scheme check above already rejects plaintext
    # endpoints for the current matrix, so this guard is only reachable if
    # TRANSPORT_ENDPOINT_SCHEMES is ever relaxed for MCP transport.
    if driver_kind == "mcp_streamable_http" and endpoint_scheme != "https":
        raise CatalogError(
            "invalid_declaration",
            context={
                "field": "service.endpoint_url",
                "reason": "mcp_streamable_http_requires_https",
            },
        )

    return {
        "auth_mode": auth_mode,
        "callback_url": optional_urls["callback_url"],
        "driver_kind": driver_kind,
        "egress_policy": egress_policy,
        "endpoint_url": endpoint_url,
        "name": name,
        "oauth_discovery_url": optional_urls["oauth_discovery_url"],
        "service_key": service_key,
        "transport_protocol": transport_protocol,
        "webhook_url": optional_urls["webhook_url"],
    }


def build_service_contract_document(normalized: Mapping[str, Any]) -> dict[str, Any]:
    """Return the hash document for a normalized service declaration."""

    document: dict[str, Any] = {
        "contract_version": CANONICALIZATION_VERSION,
        "kind": "service_module",
        "service_key": normalized["service_key"],
        "name": normalized["name"],
        "transport_protocol": normalized["transport_protocol"],
        "endpoints": {
            "endpoint_url": normalized.get("endpoint_url"),
            "oauth_discovery_url": normalized.get("oauth_discovery_url"),
            "callback_url": normalized.get("callback_url"),
            "webhook_url": normalized.get("webhook_url"),
        },
        "auth": {
            "auth_mode": normalized["auth_mode"],
            "driver_kind": normalized["driver_kind"],
        },
        "egress_policy": normalized.get("egress_policy"),
    }
    if normalized.get("driver_kind") == "internal_in_process":
        document["internal_adapter"] = {
            "adapter_id": normalized.get("internal_adapter_id"),
            "version": normalized.get("internal_adapter_version"),
        }
    return document


def hash_service_contract(normalized: Mapping[str, Any]) -> str:
    return contract_hash(build_service_contract_document(normalized))


# ---------------------------------------------------------------------------
# Capability declaration
# ---------------------------------------------------------------------------


def _validate_schema(
    value: Any, *, field: str, depth: int = 0, relay: bool = False
) -> Any:
    if depth > 8:
        raise CatalogError("invalid_declaration", context={"field": field})
    schema = _require_mapping(value, field=field)
    allowed_keys = _SCHEMA_KEYS | _RELAY_SCHEMA_KEYS if relay else _SCHEMA_KEYS
    _reject_unknown(schema, set(allowed_keys), field=field)
    _require_field(schema, "type", field=field)
    types = schema_types(schema)
    if types is None or (not relay and not isinstance(schema["type"], str)):
        raise CatalogError("invalid_declaration", context={"field": f"{field}.type"})
    # A union stays a list, and never matches the container checks below.
    schema_type = types[0] if isinstance(schema["type"], str) else list(types)

    normalized: dict[str, Any] = {"type": schema_type}
    for optional_key in (
        "description",
        "format",
    ):
        if optional_key in schema:
            normalized[optional_key] = _require_str(
                schema[optional_key], field=f"{field}.{optional_key}"
            )
    for bound_key in ("minimum", "maximum"):
        if bound_key in schema:
            normalized[bound_key] = _require_int(
                schema[bound_key], field=f"{field}.{bound_key}"
            )
    for length_key in ("minLength", "maxLength"):
        if length_key in schema:
            normalized[length_key] = _require_int(
                schema[length_key], field=f"{field}.{length_key}", minimum=0
            )
    for count_key, owner in (
        ("minItems", "array"),
        ("maxItems", "array"),
        ("minProperties", "object"),
    ):
        if count_key in schema:
            if schema_type != owner:
                raise CatalogError(
                    "invalid_declaration", context={"field": f"{field}.{count_key}"}
                )
            normalized[count_key] = _require_int(
                schema[count_key], field=f"{field}.{count_key}", minimum=0
            )
    if normalized.get("minItems", 0) > normalized.get("maxItems", math.inf):
        raise CatalogError("invalid_declaration", context={"field": f"{field}.minItems"})
    if "uniqueItems" in schema:
        if schema_type != "array":
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.uniqueItems"}
            )
        normalized["uniqueItems"] = _require_bool(
            schema["uniqueItems"], field=f"{field}.uniqueItems"
        )
    if "pattern" in schema:
        pattern = schema["pattern"]
        if (
            "string" not in types
            or not isinstance(pattern, str)
            or pattern not in SAFE_PATTERNS
        ):
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.pattern"}
            )
        normalized["pattern"] = pattern
    if "enum" in schema:
        enum_values = schema["enum"]
        if not isinstance(enum_values, (list, tuple)) or not enum_values:
            raise CatalogError("invalid_declaration", context={"field": f"{field}.enum"})
        normalized["enum"] = [
            _ensure_json_value(item, field=f"{field}.enum[]") for item in enum_values
        ]

    if "properties" in schema:
        if schema_type != "object":
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.properties"}
            )
        properties = _require_mapping(
            schema["properties"], field=f"{field}.properties"
        )
        normalized_properties: dict[str, Any] = {}
        for key, item in properties.items():
            if not isinstance(key, str) or not key:
                raise CatalogError(
                    "invalid_declaration", context={"field": f"{field}.properties"}
                )
            normalized_properties[key] = _validate_schema(
                item, field=f"{field}.properties.{key}", depth=depth + 1, relay=relay
            )
        normalized["properties"] = normalized_properties
    else:
        properties = {}

    if "required" in schema:
        if schema_type != "object":
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.required"}
            )
        required = schema["required"]
        if not isinstance(required, (list, tuple)) or not all(
            isinstance(item, str) and item for item in required
        ):
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.required"}
            )
        if len(set(required)) != len(required):
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.required"}
            )
        if not set(required) <= set(properties):
            raise CatalogError(
                "invalid_declaration", context={"field": f"{field}.required"}
            )
        normalized["required"] = list(required)

    if "items" in schema:
        if schema_type != "array":
            raise CatalogError("invalid_declaration", context={"field": f"{field}.items"})
        normalized["items"] = _validate_schema(
            schema["items"], field=f"{field}.items", depth=depth + 1, relay=relay
        )

    if "additionalProperties" in schema:
        additional = schema["additionalProperties"]
        if isinstance(additional, bool):
            normalized["additionalProperties"] = additional
        else:
            normalized["additionalProperties"] = _validate_schema(
                additional,
                field=f"{field}.additionalProperties",
                depth=depth + 1,
                relay=relay,
            )

    if schema_type == "object" and "properties" not in schema and "required" in schema:
        raise CatalogError("invalid_declaration", context={"field": f"{field}.properties"})
    return normalized


def _validate_request_template(value: Any) -> dict[str, Any]:
    template = _require_mapping(value, field="request_template")
    _reject_unknown(template, set(_REQUEST_TEMPLATE_KEYS), field="request_template")
    method = _require_str(
        _require_field(template, "method", field="request_template"),
        field="request_template.method",
    )
    if method not in _HTTP_METHODS:
        raise CatalogError(
            "invalid_declaration", context={"field": "request_template.method"}
        )
    path = _require_str(
        _require_field(template, "path", field="request_template"),
        field="request_template.path",
    )
    if (
        not path.startswith("/")
        or path.startswith("//")
        or "://" in path
        or ".." in path.split("/")
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path)
    ):
        raise CatalogError(
            "invalid_declaration", context={"field": "request_template.path"}
        )
    normalized: dict[str, Any] = {"method": method, "path": path}
    if "headers" in template:
        headers = _require_mapping(
            template["headers"], field="request_template.headers"
        )
        normalized_headers: dict[str, str] = {}
        seen_header_names: set[str] = set()
        for key, item in headers.items():
            if not isinstance(key, str) or not key or any(
                ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in key
            ):
                raise CatalogError(
                    "invalid_declaration",
                    context={"field": "request_template.headers"},
                )
            lowered = key.lower()
            if lowered in seen_header_names:
                raise CatalogError(
                    "invalid_declaration",
                    context={"field": "request_template.headers"},
                )
            seen_header_names.add(lowered)
            if not isinstance(item, str) or any(
                ord(ch) < 0x20 or ord(ch) == 0x7F for ch in item
            ):
                raise CatalogError(
                    "invalid_declaration",
                    context={"field": "request_template.headers"},
                )
            normalized_headers[lowered] = item
        normalized["headers"] = normalized_headers
    if "body_template" in template:
        normalized["body_template"] = _ensure_json_value(
            template["body_template"], field="request_template.body_template"
        )
    return normalized


def _validate_hook(value: Any, *, field: str) -> dict[str, Any]:
    hook = _require_mapping(value, field=field)
    if not hook:
        raise CatalogError("invalid_declaration", context={"field": field})
    return _ensure_json_value(hook, field=field)


def _validate_tool_mapping(value: Any, *, driver_kind: str) -> dict[str, str]:
    mapping = _require_mapping(value, field="tool_mapping")
    _reject_unknown(
        mapping,
        {"hub_tool_name", "upstream_tool_name", "mapping_version"},
        field="tool_mapping",
    )
    hub_tool_name = _require_str(
        _require_field(mapping, "hub_tool_name", field="tool_mapping"),
        field="tool_mapping.hub_tool_name",
    )
    if not TOOL_CONTRACT_ID_PATTERN.fullmatch(hub_tool_name):
        raise CatalogError(
            "tool_mapping_invalid",
            context={"field": "tool_mapping.hub_tool_name"},
        )
    if hub_tool_name.startswith(RESERVED_HUB_TOOL_PREFIXES):
        raise CatalogError(
            "tool_mapping_invalid",
            context={
                "field": "tool_mapping.hub_tool_name",
                "reason": "reserved_namespace",
            },
        )
    has_upstream = mapping.get("upstream_tool_name") is not None
    has_version = mapping.get("mapping_version") is not None
    if driver_kind == "mcp_streamable_http" and not (has_upstream and has_version):
        raise CatalogError(
            "tool_mapping_invalid",
            context={
                "field": "tool_mapping",
                "reason": "mcp_requires_explicit_mapping",
            },
        )
    if has_upstream != has_version:
        raise CatalogError(
            "tool_mapping_invalid",
            context={
                "field": "tool_mapping",
                "reason": "upstream_and_version_must_be_paired",
            },
        )
    normalized: dict[str, str] = {"hub_tool_name": hub_tool_name}
    if has_upstream:
        upstream = _require_str(
            mapping["upstream_tool_name"], field="tool_mapping.upstream_tool_name"
        )
        if len(upstream) > 128 or any(
            ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in upstream
        ):
            raise CatalogError(
                "tool_mapping_invalid",
                context={"field": "tool_mapping.upstream_tool_name"},
            )
        version = _require_str(
            mapping["mapping_version"], field="tool_mapping.mapping_version"
        )
        if not SEMVER_PATTERN.fullmatch(version):
            raise CatalogError(
                "tool_mapping_invalid",
                context={"field": "tool_mapping.mapping_version"},
            )
        normalized["upstream_tool_name"] = upstream
        normalized["mapping_version"] = version
    return normalized


def normalize_capability_declaration(
    raw: Any,
    *,
    driver_kind: str | None = None,
    internal_adapter_id: str | None = None,
    internal_adapter_version: str | None = None,
    tool_contract_id: str | None = None,
    registry: ConnectorRegistry | None = None,
) -> dict[str, Any]:
    """Validate and normalize a capability declaration."""

    effective_driver = driver_kind or "http_template"
    if effective_driver not in SUPPORTED_DRIVER_KINDS:
        raise CatalogError(
            "unsupported_driver_kind", context={"driver_kind": effective_driver}
        )

    declaration = _require_mapping(raw, field="capability")
    allowed_keys = {
        "input_schema",
        "output_schema",
        "request_template",
        "internal_operation",
        "tool_mapping",
        "response_size_limit",
        "risk",
        "required_permissions",
        "confirmation_policy",
        "timeout",
        "budget",
        "hooks",
        "compensation",
        "direct_bypass_risk",
    }
    _reject_unknown(declaration, allowed_keys, field="capability")

    input_schema = _validate_schema(
        _require_field(declaration, "input_schema", field="capability"),
        field="input_schema",
        relay=effective_driver == "mcp_streamable_http"
        and str(tool_contract_id or "").startswith("nextcloud."),
    )
    output_schema = _validate_schema(
        _require_field(declaration, "output_schema", field="capability"),
        field="output_schema",
    )

    request_template: dict[str, Any] | None = None
    internal_operation: str | None = None
    if effective_driver == "internal_in_process":
        if declaration.get("request_template") is not None:
            raise CatalogError(
                "driver_field_conflict",
                context={
                    "field": "request_template",
                    "driver_kind": effective_driver,
                },
            )
        raw_op = _require_field(
            declaration, "internal_operation", field="capability"
        )
        try:
            internal_operation = validate_internal_identifier(
                raw_op, field="internal_operation"
            )
        except ValueError as exc:
            raise CatalogError(
                "invalid_declaration", context={"field": "internal_operation"}
            ) from exc
        if not internal_adapter_id or not internal_adapter_version:
            raise CatalogError(
                "internal_adapter_unregistered",
                context={"reason": "adapter_identity_incomplete"},
            )
        active_registry = (
            registry if registry is not None else default_connector_registry()
        )
        if not active_registry.has_operation(
            internal_adapter_id, internal_adapter_version, internal_operation
        ):
            raise CatalogError(
                "internal_adapter_unregistered",
                context={
                    "internal_adapter_id": internal_adapter_id,
                    "internal_adapter_version": internal_adapter_version,
                    "internal_operation": internal_operation,
                },
            )
    else:
        if declaration.get("internal_operation") is not None:
            raise CatalogError(
                "driver_field_conflict",
                context={
                    "field": "internal_operation",
                    "driver_kind": effective_driver,
                },
            )
        request_template = _validate_request_template(
            _require_field(declaration, "request_template", field="capability")
        )

    tool_mapping: dict[str, str] | None = None
    if declaration.get("tool_mapping") is not None:
        tool_mapping = _validate_tool_mapping(
            declaration["tool_mapping"], driver_kind=effective_driver
        )
    elif effective_driver == "mcp_streamable_http":
        raise CatalogError(
            "tool_mapping_invalid",
            context={
                "field": "tool_mapping",
                "reason": "mcp_requires_explicit_mapping",
            },
        )
    elif (
        isinstance(tool_contract_id, str)
        and tool_contract_id.startswith(RESERVED_HUB_TOOL_PREFIXES)
    ):
        raise CatalogError(
            "tool_mapping_invalid",
            context={
                "field": "tool_contract_id",
                "reason": "reserved_namespace",
            },
        )

    size_limit = _require_mapping(
        _require_field(declaration, "response_size_limit", field="capability"),
        field="response_size_limit",
    )
    _reject_unknown(size_limit, {"max_bytes"}, field="response_size_limit")
    max_bytes = _require_int(
        _require_field(size_limit, "max_bytes", field="response_size_limit"),
        field="response_size_limit.max_bytes",
        minimum=1,
    )

    risk_raw = _require_mapping(
        _require_field(declaration, "risk", field="capability"), field="risk"
    )
    _reject_unknown(risk_raw, {"level", "side_effects"}, field="risk")
    risk_level = _require_str(
        _require_field(risk_raw, "level", field="risk"), field="risk.level"
    )
    if risk_level not in RISK_LEVELS_SET:
        raise CatalogError("invalid_declaration", context={"field": "risk.level"})
    side_effects_raw = _require_field(risk_raw, "side_effects", field="risk")
    if not isinstance(side_effects_raw, (list, tuple)):
        raise CatalogError(
            "invalid_declaration", context={"field": "risk.side_effects"}
        )
    side_effects: list[str] = []
    for item in side_effects_raw:
        side_effects.append(_require_str(item, field="risk.side_effects[]"))

    permissions_raw = _require_field(
        declaration, "required_permissions", field="capability"
    )
    if not isinstance(permissions_raw, (list, tuple)):
        raise CatalogError(
            "invalid_declaration", context={"field": "required_permissions"}
        )
    permissions: list[str] = []
    for item in permissions_raw:
        permission = _require_str(item, field="required_permissions[]")
        if not _PERMISSION_PATTERN.fullmatch(permission):
            raise CatalogError(
                "invalid_declaration", context={"field": "required_permissions[]"}
            )
        permissions.append(permission)
    if len(set(permissions)) != len(permissions):
        raise CatalogError(
            "invalid_declaration", context={"field": "required_permissions"}
        )
    permissions.sort()

    confirmation_policy = _require_str(
        _require_field(declaration, "confirmation_policy", field="capability"),
        field="confirmation_policy",
    )
    if confirmation_policy not in CONFIRMATION_POLICIES:
        raise CatalogError(
            "invalid_declaration", context={"field": "confirmation_policy"}
        )

    timeout_raw = _require_mapping(
        _require_field(declaration, "timeout", field="capability"), field="timeout"
    )
    _reject_unknown(timeout_raw, {"seconds"}, field="timeout")
    timeout_seconds = _require_int(
        _require_field(timeout_raw, "seconds", field="timeout"),
        field="timeout.seconds",
        minimum=1,
        maximum=86400,
    )

    budget_raw = _require_mapping(
        _require_field(declaration, "budget", field="capability"), field="budget"
    )
    _reject_unknown(
        budget_raw,
        {"max_calls", "max_cost_units", "max_runtime_seconds"},
        field="budget",
    )
    budget: dict[str, int] = {
        "max_calls": _require_int(
            _require_field(budget_raw, "max_calls", field="budget"),
            field="budget.max_calls",
            minimum=1,
        )
    }
    for budget_key in ("max_cost_units", "max_runtime_seconds"):
        if budget_key in budget_raw:
            budget[budget_key] = _require_int(
                budget_raw[budget_key],
                field=f"budget.{budget_key}",
                minimum=1,
            )

    hooks_raw = _require_mapping(
        _require_field(declaration, "hooks", field="capability"), field="hooks"
    )
    _reject_unknown(hooks_raw, set(_HOOK_KEYS), field="hooks")
    hooks = {
        hook_key: _validate_hook(
            _require_field(hooks_raw, hook_key, field="hooks"),
            field=f"hooks.{hook_key}",
        )
        for hook_key in _HOOK_KEYS
    }

    compensation_raw = declaration.get("compensation")
    compensation: dict[str, str] | None
    if compensation_raw is None:
        compensation = None
    else:
        compensation_map = _require_mapping(compensation_raw, field="compensation")
        _reject_unknown(
            compensation_map,
            {"tool_contract_id", "tool_contract_version"},
            field="compensation",
        )
        compensation_id = _require_str(
            _require_field(
                compensation_map, "tool_contract_id", field="compensation"
            ),
            field="compensation.tool_contract_id",
        )
        if not TOOL_CONTRACT_ID_PATTERN.fullmatch(compensation_id):
            raise CatalogError(
                "invalid_declaration",
                context={"field": "compensation.tool_contract_id"},
            )
        compensation_version = _require_str(
            _require_field(
                compensation_map, "tool_contract_version", field="compensation"
            ),
            field="compensation.tool_contract_version",
        )
        if not SEMVER_PATTERN.fullmatch(compensation_version):
            raise CatalogError(
                "invalid_declaration",
                context={"field": "compensation.tool_contract_version"},
            )
        compensation = {
            "tool_contract_id": compensation_id,
            "tool_contract_version": compensation_version,
        }

    bypass_raw = _require_mapping(
        _require_field(declaration, "direct_bypass_risk", field="capability"),
        field="direct_bypass_risk",
    )
    _reject_unknown(
        bypass_raw, {"declared", "description", "mitigation"}, field="direct_bypass_risk"
    )
    bypass_declared = _require_bool(
        _require_field(bypass_raw, "declared", field="direct_bypass_risk"),
        field="direct_bypass_risk.declared",
    )
    bypass_description = _require_str(
        _require_field(bypass_raw, "description", field="direct_bypass_risk"),
        field="direct_bypass_risk.description",
    )
    bypass_mitigation = bypass_raw.get("mitigation")
    if bypass_mitigation is not None:
        bypass_mitigation = _require_str(
            bypass_mitigation, field="direct_bypass_risk.mitigation"
        )

    result: dict[str, Any] = {
        "budget": budget,
        "compensation": compensation,
        "confirmation_policy": confirmation_policy,
        "direct_bypass_risk": {
            "declared": bypass_declared,
            "description": bypass_description,
            "mitigation": bypass_mitigation,
        },
        "hooks": hooks,
        "input_schema": input_schema,
        "output_schema": output_schema,
        "required_permissions": permissions,
        "response_size_limit": {"max_bytes": max_bytes},
        "risk": {"level": risk_level, "side_effects": side_effects},
        "timeout": {"seconds": timeout_seconds},
    }
    if request_template is not None:
        result["request_template"] = request_template
    if internal_operation is not None:
        result["internal_operation"] = internal_operation
    if tool_mapping is not None:
        result["tool_mapping"] = tool_mapping
    return result


def build_capability_contract_document(
    *,
    service_contract: Mapping[str, Any],
    tool_contract_id: str,
    tool_contract_version: str,
    declaration: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the hash document for a capability.

    The service-layer contract (service key, transport protocol, approved
    endpoints or internal adapter identity, auth/driver form and egress
    policy) is embedded in full so any endpoint, adapter or mapping change
    necessarily changes ``tool_contract_hash``.
    """

    service_doc: dict[str, Any] = {
        "service_key": service_contract["service_key"],
        "name": service_contract["name"],
        "transport_protocol": service_contract["transport_protocol"],
        "endpoints": {
            "endpoint_url": service_contract.get("endpoint_url"),
            "oauth_discovery_url": service_contract.get("oauth_discovery_url"),
            "callback_url": service_contract.get("callback_url"),
            "webhook_url": service_contract.get("webhook_url"),
        },
        "auth": {
            "auth_mode": service_contract["auth_mode"],
            "driver_kind": service_contract["driver_kind"],
        },
        "egress_policy": service_contract.get("egress_policy"),
    }
    if service_contract.get("driver_kind") == "internal_in_process":
        service_doc["internal_adapter"] = {
            "adapter_id": service_contract.get("internal_adapter_id"),
            "version": service_contract.get("internal_adapter_version"),
        }

    return {
        "contract_version": CANONICALIZATION_VERSION,
        "kind": "capability",
        "service": service_doc,
        "tool_contract_id": tool_contract_id,
        "tool_contract_version": tool_contract_version,
        "capability": _ensure_json_value(declaration, field="capability"),
    }


def hash_capability_contract(
    *,
    service_contract: Mapping[str, Any],
    tool_contract_id: str,
    tool_contract_version: str,
    declaration: Mapping[str, Any],
) -> str:
    return contract_hash(
        build_capability_contract_document(
            service_contract=service_contract,
            tool_contract_id=tool_contract_id,
            tool_contract_version=tool_contract_version,
            declaration=declaration,
        )
    )
