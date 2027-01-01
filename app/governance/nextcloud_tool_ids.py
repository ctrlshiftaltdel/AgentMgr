"""Nextcloud per-tool contract identifiers (Issue #230).

Many upstream tools share one ``nextcloud.<module>.<operation>`` capability.
Each tool also gets its own identifier under ``nextcloud.tool.``.  The shared
capability remains the policy ceiling for that tool.  Rules written for the
per-tool identifier can only narrow it (see ``PolicyDocument.rule_for``).

This module imports only the static tool map, so policy code can use it.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from app.governance.nextcloud_tool_map import TOOL_MAPPINGS

__all__ = [
    "PER_TOOL_PREFIX",
    "NextcloudToolSpec",
    "is_per_tool_capability",
    "per_tool_capability",
    "per_tool_spec",
    "per_tool_spec_for_contract",
    "per_tool_spec_for_tool",
    "per_tool_specs",
]

PER_TOOL_PREFIX = "nextcloud.tool."


@dataclass(frozen=True)
class NextcloudToolSpec:
    """Fixed identity of one per-tool contract.  It grants nothing."""

    contract_id: str
    version: str
    hub_tool_name: str
    upstream_tool_name: str
    mapping_version: str
    is_preview: bool
    base_capability: str
    gate_class: str

    @property
    def capability(self) -> str:
        return f"{self.contract_id}@{self.version}"


def _build_specs() -> tuple[NextcloudToolSpec, ...]:
    specs: list[NextcloudToolSpec] = []
    for entry in TOOL_MAPPINGS:
        variants = [(False, entry.capability)]
        if entry.preview_capability is not None:
            variants.append((True, entry.preview_capability))
        for is_preview, base in variants:
            suffix = ".preview" if is_preview else ""
            specs.append(
                NextcloudToolSpec(
                    contract_id=PER_TOOL_PREFIX + entry.upstream_tool_name + suffix,
                    version=entry.upstream_version,
                    hub_tool_name=entry.hub_tool_name + suffix,
                    upstream_tool_name=entry.upstream_tool_name,
                    mapping_version=entry.mapping_version,
                    is_preview=is_preview,
                    base_capability=base,
                    gate_class="read" if is_preview else entry.gate_class,
                )
            )
    return tuple(specs)


_SPECS = _build_specs()
_BY_CAPABILITY = MappingProxyType({spec.capability: spec for spec in _SPECS})
_BY_CONTRACT = MappingProxyType({spec.contract_id: spec for spec in _SPECS})
_BY_TOOL = MappingProxyType(
    {(spec.upstream_tool_name, spec.is_preview): spec for spec in _SPECS}
)


def per_tool_specs() -> tuple[NextcloudToolSpec, ...]:
    """Every per-tool identity in the pinned map.

    A preview entry exists for every non-read tool.  Register it only when the
    upstream tool really publishes a ``confirm`` argument.
    """

    return _SPECS


def is_per_tool_capability(capability: object) -> bool:
    """True for anything in the reserved namespace, including unknown tools."""

    return isinstance(capability, str) and capability.startswith(PER_TOOL_PREFIX)


def per_tool_spec(capability: str) -> NextcloudToolSpec | None:
    """Exact lookup.  An unknown tool, version or preview returns ``None``."""

    return _BY_CAPABILITY.get(capability)


def per_tool_spec_for_contract(contract_id: str) -> NextcloudToolSpec | None:
    """Look up by contract id, for callers that check the version separately."""

    return _BY_CONTRACT.get(contract_id)


def per_tool_spec_for_tool(
    upstream_tool_name: str, *, preview: bool = False
) -> NextcloudToolSpec | None:
    return _BY_TOOL.get((upstream_tool_name, preview))


def per_tool_capability(
    upstream_tool_name: str, *, upstream_version: str, preview: bool = False
) -> str:
    """Return the per-tool capability, or raise ``ValueError`` if unknown."""

    spec = per_tool_spec_for_tool(upstream_tool_name, preview=preview)
    if spec is None or spec.version != upstream_version:
        raise ValueError("nextcloud_mapping_unknown")
    return spec.capability
