"""Static AST dependency boundary checks for core AgentMgr layers (Issue #177).

Prevents core packages from adding new direct imports of concrete connectors
or external integration adapters, while explicitly registering legacy imports
that are scheduled for removal in follow-up issues. The allowlist is strictly
monotone decreasing: removing a legacy import without updating
``LEGACY_ALLOWLIST`` also fails the test.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

CORE_SCAN_DIRS: tuple[str, ...] = (
    "app/api",
    "app/tasks",
    "app/governance",
    "app/dispatch",
    "app/identity",
    "app/workflow",
    "app/audit",
    "app/security",
    "app/core",
    "app/db",
    "app/plans",
)

FORBIDDEN_EXACT_OR_SUBMODULE: tuple[str, ...] = (
    "app.tasks.connectors",
    "app.integrations.nextcloud",
    "app.integrations.wechat",
    "app.api.mcp.nextcloud_gateway",
    "app.governance.nextcloud_catalog",
    "app.governance.nextcloud_policy",
    "app.governance.nextcloud_tool_map",
)

FORBIDDEN_PREFIXES: tuple[str, ...] = (
    "app.integrations.baidu_",
    "app.integrations.tencent_",
)

#: Legacy imports allowed temporarily until their scheduled removal issue lands.
#: Entries may only be removed, never added for new dependencies.
LEGACY_ALLOWLIST: dict[tuple[str, str], str] = {
    ("app/api/app.py", "app.api.mcp.nextcloud_gateway"): (
        "Planned removal in #166 (P1H-1)"
    ),
    ("app/api/rest/principal.py", "app.integrations.nextcloud"): (
        "Planned removal in Q2 / P1H"
    ),
    ("app/security/approval/service.py", "app.integrations.nextcloud"): (
        "Planned removal in #174 / Q2"
    ),
}


@dataclass(frozen=True, order=True)
class ImportFinding:
    """One forbidden import discovered in a Python source file."""

    path: str
    lineno: int
    module: str

    def format(self) -> str:
        """Render the finding in the stable ``file:lineno -> module`` form."""
        return f"{self.path}:{self.lineno} -> {self.module}"


def is_excluded_path(rel_path: str) -> bool:
    """Return True when ``rel_path`` is excluded from core boundary scanning."""
    normalized = rel_path.replace("\\", "/")
    path = Path(normalized)
    parts = path.parts
    if "__pycache__" in parts or "tests" in parts or path.name.startswith("test_"):
        return True
    if normalized == "app/api/mcp/nextcloud_gateway.py":
        return True
    if normalized.startswith("app/tasks/connectors/"):
        return True
    if (
        path.parent.as_posix() == "app/governance"
        and path.name.startswith("nextcloud_")
        and path.suffix == ".py"
    ):
        return True
    return False


def is_forbidden_module(module: str) -> bool:
    """Return True when ``module`` matches any forbidden import target."""
    if any(
        module == target or module.startswith(f"{target}.")
        for target in FORBIDDEN_EXACT_OR_SUBMODULE
    ):
        return True
    return any(
        module.startswith(prefix) and len(module) > len(prefix)
        for prefix in FORBIDDEN_PREFIXES
    )


def _resolve_from_module(rel_path: str, node: ast.ImportFrom) -> str:
    """Resolve an ``ImportFrom`` node's base module name to dotted form."""
    if node.level == 0:
        return node.module or ""
    package_parts = Path(rel_path.replace("\\", "/")).with_suffix("").parts[:-1]
    drop = node.level - 1
    if drop >= len(package_parts):
        base_parts: tuple[str, ...] = ()
    else:
        base_parts = package_parts[: len(package_parts) - drop]
    if node.module:
        return ".".join((*base_parts, node.module))
    return ".".join(base_parts)


def scan_source_imports(source: str, rel_path: str) -> list[ImportFinding]:
    """Scan Python source code via AST and return forbidden import findings."""
    normalized_path = rel_path.replace("\\", "/")
    tree = ast.parse(source, filename=normalized_path)
    findings: list[ImportFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if is_forbidden_module(alias.name):
                    findings.append(
                        ImportFinding(normalized_path, node.lineno, alias.name)
                    )
        elif isinstance(node, ast.ImportFrom):
            base_mod = _resolve_from_module(normalized_path, node)
            if base_mod and is_forbidden_module(base_mod):
                findings.append(
                    ImportFinding(normalized_path, node.lineno, base_mod)
                )
            else:
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    candidate = f"{base_mod}.{alias.name}" if base_mod else alias.name
                    if is_forbidden_module(candidate):
                        findings.append(
                            ImportFinding(normalized_path, node.lineno, candidate)
                        )
    return sorted(findings)


def iter_core_python_files(root: Path) -> list[Path]:
    """Return sorted core-layer non-test Python files under ``root``."""
    files: list[Path] = []
    for rel_dir in CORE_SCAN_DIRS:
        base = root / rel_dir
        if not base.exists():
            continue
        for file_path in base.rglob("*.py"):
            if not file_path.is_file():
                continue
            rel_path = file_path.relative_to(root).as_posix()
            if is_excluded_path(rel_path):
                continue
            files.append(file_path)
    return sorted(files)


def evaluate_boundaries(
    root: Path,
    allowlist: Mapping[tuple[str, str], str],
) -> tuple[list[ImportFinding], list[tuple[str, str]]]:
    """Return ``(disallowed_findings, stale_allowlist_entries)`` for ``root``."""
    findings: list[ImportFinding] = []
    for file_path in iter_core_python_files(root):
        rel_path = file_path.relative_to(root).as_posix()
        source = file_path.read_text(encoding="utf-8")
        findings.extend(scan_source_imports(source, rel_path))
    disallowed = [
        finding for finding in findings if (finding.path, finding.module) not in allowlist
    ]
    observed_keys = {(finding.path, finding.module) for finding in findings}
    stale = sorted(key for key in allowlist if key not in observed_keys)
    return sorted(disallowed), stale


def assert_boundaries(
    root: Path,
    allowlist: Mapping[tuple[str, str], str],
) -> None:
    """Raise ``AssertionError`` if any disallowed import or stale entry exists."""
    disallowed, stale = evaluate_boundaries(root, allowlist)
    if not disallowed and not stale:
        return
    lines: list[str] = ["Core dependency boundary check failed:"]
    if disallowed:
        lines.append("Disallowed imports (not in allowlist):")
        for finding in disallowed:
            lines.append(f"  - {finding.format()}")
    if stale:
        lines.append(
            "Stale allowlist entries (import removed; delete these entries so "
            "the allowlist only shrinks):"
        )
        for path, module in stale:
            note = allowlist[(path, module)]
            lines.append(f"  - ({path!r}, {module!r}) [{note}]")
    raise AssertionError("\n".join(lines))


def _write_file(root: Path, rel_path: str, content: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# Repository gate
# ---------------------------------------------------------------------------


def test_core_layers_respect_dependency_boundaries() -> None:
    """Current repository core layers must match the exact legacy allowlist."""
    scanned = {path.relative_to(REPO_ROOT).as_posix() for path in iter_core_python_files(REPO_ROOT)}
    assert scanned, "Expected non-empty core-layer Python file scan"
    for expected in (
        "app/api/app.py",
        "app/tasks/service.py",
        "app/governance/pdp.py",
        "app/dispatch/catalog/service.py",
        "app/identity/hub_tokens.py",
        "app/security/approval/service.py",
    ):
        assert expected in scanned, f"Expected core file to be scanned: {expected}"
    assert_boundaries(REPO_ROOT, LEGACY_ALLOWLIST)


# ---------------------------------------------------------------------------
# Synthetic AST tests
# ---------------------------------------------------------------------------


def test_synthetic_top_level_imports_are_detected() -> None:
    source = "\n".join(
        [
            "import app.tasks.connectors",
            "import app.tasks.connectors.nextcloud",
            "import app.integrations.nextcloud",
            "import app.integrations.nextcloud.client",
            "import app.integrations.wechat",
            "import app.integrations.wechat.bridge",
            "import app.api.mcp.nextcloud_gateway",
            "import app.governance.nextcloud_catalog",
            "import app.governance.nextcloud_policy",
            "import app.governance.nextcloud_tool_map",
            "import app.integrations.baidu_invoice_ocr",
            "import app.integrations.tencent_vat_verify",
        ]
    )
    findings = scan_source_imports(source, "app/api/sample.py")
    assert [f.format() for f in findings] == [
        "app/api/sample.py:1 -> app.tasks.connectors",
        "app/api/sample.py:2 -> app.tasks.connectors.nextcloud",
        "app/api/sample.py:3 -> app.integrations.nextcloud",
        "app/api/sample.py:4 -> app.integrations.nextcloud.client",
        "app/api/sample.py:5 -> app.integrations.wechat",
        "app/api/sample.py:6 -> app.integrations.wechat.bridge",
        "app/api/sample.py:7 -> app.api.mcp.nextcloud_gateway",
        "app/api/sample.py:8 -> app.governance.nextcloud_catalog",
        "app/api/sample.py:9 -> app.governance.nextcloud_policy",
        "app/api/sample.py:10 -> app.governance.nextcloud_tool_map",
        "app/api/sample.py:11 -> app.integrations.baidu_invoice_ocr",
        "app/api/sample.py:12 -> app.integrations.tencent_vat_verify",
    ]


def test_synthetic_from_imports_are_detected() -> None:
    source = "\n".join(
        [
            "from app.integrations.nextcloud import Client, Error",
            "from app.integrations import nextcloud, wechat, baidu_dedicated_ocr, tencent_vat_verify",
            "from app.tasks import connectors",
            "from app.api.mcp import nextcloud_gateway",
            "from app.governance import nextcloud_catalog",
        ]
    )
    findings = scan_source_imports(source, "app/tasks/sample.py")
    assert [f.format() for f in findings] == [
        "app/tasks/sample.py:1 -> app.integrations.nextcloud",
        "app/tasks/sample.py:2 -> app.integrations.baidu_dedicated_ocr",
        "app/tasks/sample.py:2 -> app.integrations.nextcloud",
        "app/tasks/sample.py:2 -> app.integrations.tencent_vat_verify",
        "app/tasks/sample.py:2 -> app.integrations.wechat",
        "app/tasks/sample.py:3 -> app.tasks.connectors",
        "app/tasks/sample.py:4 -> app.api.mcp.nextcloud_gateway",
        "app/tasks/sample.py:5 -> app.governance.nextcloud_catalog",
    ]


def test_synthetic_deferred_imports_are_detected() -> None:
    source = """\
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.integrations.nextcloud import Client

def helper():
    import app.integrations.wechat

async def async_helper():
    from app.tasks.connectors.nextcloud import Connector

class Service:
    def method(self):
        try:
            import app.integrations.baidu_vat_verify
        except ImportError:
            from app.governance import nextcloud_policy
"""
    findings = scan_source_imports(source, "app/dispatch/sample.py")
    assert [f.format() for f in findings] == [
        "app/dispatch/sample.py:4 -> app.integrations.nextcloud",
        "app/dispatch/sample.py:7 -> app.integrations.wechat",
        "app/dispatch/sample.py:10 -> app.tasks.connectors.nextcloud",
        "app/dispatch/sample.py:15 -> app.integrations.baidu_vat_verify",
        "app/dispatch/sample.py:17 -> app.governance.nextcloud_policy",
    ]


def test_synthetic_relative_imports_are_detected() -> None:
    case_tasks = scan_source_imports(
        "from .connectors import nextcloud\nfrom . import connectors\n",
        "app/tasks/service.py",
    )
    assert [f.format() for f in case_tasks] == [
        "app/tasks/service.py:1 -> app.tasks.connectors",
        "app/tasks/service.py:2 -> app.tasks.connectors",
    ]

    case_init = scan_source_imports(
        "from . import connectors\n",
        "app/tasks/__init__.py",
    )
    assert [f.format() for f in case_init] == [
        "app/tasks/__init__.py:1 -> app.tasks.connectors",
    ]

    case_mcp = scan_source_imports(
        "from . import nextcloud_gateway\n",
        "app/api/mcp/server.py",
    )
    assert [f.format() for f in case_mcp] == [
        "app/api/mcp/server.py:1 -> app.api.mcp.nextcloud_gateway",
    ]

    case_parent = scan_source_imports(
        "from ..integrations import nextcloud\n",
        "app/tasks/service.py",
    )
    assert [f.format() for f in case_parent] == [
        "app/tasks/service.py:1 -> app.integrations.nextcloud",
    ]

    case_too_deep = scan_source_imports(
        "from .......foo import bar\n",
        "app/tasks/service.py",
    )
    assert case_too_deep == []


def test_synthetic_non_forbidden_imports_are_allowed() -> None:
    source = "\n".join(
        [
            "from app.integrations.invoice_verification import InvoiceFields",
            "from app.integrations.invoice_service import record_manual_verification",
            "from app.integrations.models import InvoiceVerification",
            "from app.integrations.ocr_routing import route_ocr",
            "from app.identity.authorization import Principal",
            "import app.tasks.connectors_fake",
            "import app.integrations.nextcloud_other",
            "import app.integrations.baidu_",
            "import app.integrations.tencent_",
        ]
    )
    assert scan_source_imports(source, "app/api/sample.py") == []


def test_synthetic_excluded_paths_are_skipped(tmp_path: Path) -> None:
    forbidden = "import app.integrations.nextcloud\n"
    _write_file(tmp_path, "app/api/mcp/nextcloud_gateway.py", forbidden)
    _write_file(tmp_path, "app/tasks/connectors/nextcloud.py", forbidden)
    _write_file(tmp_path, "app/governance/nextcloud_catalog.py", forbidden)
    _write_file(tmp_path, "app/governance/nextcloud_policy.py", forbidden)
    _write_file(tmp_path, "app/governance/nextcloud_tool_map.py", forbidden)
    _write_file(tmp_path, "app/integrations/nextcloud/client.py", forbidden)
    _write_file(tmp_path, "app/api/test_helper.py", forbidden)
    _write_file(tmp_path, "app/api/tests/helper.py", forbidden)
    assert iter_core_python_files(tmp_path) == []
    assert_boundaries(tmp_path, {})


def test_synthetic_future_app_plans_is_scanned(tmp_path: Path) -> None:
    _write_file(
        tmp_path,
        "app/plans/coordinator.py",
        "from app.integrations.nextcloud import NextcloudMcpAdapter\n",
    )
    with pytest.raises(AssertionError) as exc_info:
        assert_boundaries(tmp_path, {})
    assert "app/plans/coordinator.py:1 -> app.integrations.nextcloud" in str(exc_info.value)


def test_synthetic_allowlist_exact_match_and_submodule_rejection(tmp_path: Path) -> None:
    allowlist = {("app/api/sample.py", "app.integrations.nextcloud"): "legacy"}
    _write_file(tmp_path, "app/api/sample.py", "import app.integrations.nextcloud\n")
    assert_boundaries(tmp_path, allowlist)

    _write_file(
        tmp_path,
        "app/api/sample.py",
        "import app.integrations.nextcloud\nimport app.integrations.nextcloud.client\n",
    )
    with pytest.raises(AssertionError) as exc_info:
        assert_boundaries(tmp_path, allowlist)
    message = str(exc_info.value)
    assert "app/api/sample.py:2 -> app.integrations.nextcloud.client" in message
    assert "app/api/sample.py:1 -> app.integrations.nextcloud" not in message


def test_synthetic_stale_allowlist_entry_fails(tmp_path: Path) -> None:
    allowlist = {("app/api/sample.py", "app.integrations.nextcloud"): "Planned removal"}
    _write_file(tmp_path, "app/api/sample.py", "import os\n")
    with pytest.raises(AssertionError) as exc_info:
        assert_boundaries(tmp_path, allowlist)
    message = str(exc_info.value)
    assert "Stale allowlist entries" in message
    assert "('app/api/sample.py', 'app.integrations.nextcloud')" in message
    assert "Planned removal" in message


def test_assert_boundaries_failure_message_format(tmp_path: Path) -> None:
    _write_file(
        tmp_path,
        "app/workflow/service.py",
        "def run():\n    import app.integrations.wechat\n",
    )
    with pytest.raises(AssertionError) as exc_info:
        assert_boundaries(tmp_path, {})
    assert "app/workflow/service.py:2 -> app.integrations.wechat" in str(exc_info.value)
