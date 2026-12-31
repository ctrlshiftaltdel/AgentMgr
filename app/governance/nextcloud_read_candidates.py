"""Nextcloud 文件只读能力的离线目录核对与候选映射（Issue #223）。

纯离线预检：读取维护者整理的 JSON，复用 B2 静态映射、目录生成与
``mcp_guide`` 核对，输出三项只读工具的候选清单。不访问网络与数据库，
不读取凭据，不注册、授权、调用或发布任何能力。任一检查失败即整体拒绝。

输出只含固定名称、版本、摘要与计数；原始描述、Schema、Guide 文本与文件
路径一律不进入输出或错误信息。边界与输入格式见
``docs/operations/nextcloud-read-candidates.md``。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, NoReturn

from app.governance.nextcloud_catalog import (
    NextcloudCatalogError,
    build_catalog,
    check_guide_text,
)
from app.governance.nextcloud_tool_map import UPSTREAM_VERSION, tool_map
from app.governance.policies import canonical_json
from app.integrations.nextcloud.normalize import NormalizedTool, parse_tool_entry

__all__ = [
    "MAPPING_VERSION",
    "READ_CANDIDATE_NAMES",
    "NextcloudReadCandidateError",
    "ReadCandidate",
    "ReadCandidateReport",
    "build_read_candidates",
    "main",
]

MAPPING_VERSION = "1.0.0"

#: Hub 名 → 上游名。只有显式列出的三项可以成为候选。
READ_CANDIDATE_NAMES: tuple[tuple[str, str], ...] = (
    ("nextcloud.files.list", "files_list"),
    ("nextcloud.files.tree", "files_tree"),
    ("nextcloud.files.search", "files_search"),
)

_SCHEMA_VERSION = 1
_STATUS = "candidate_only"
_DIGEST_ALGORITHM = "sha256-jcs"
_DIGEST_DOMAIN = "agentmgr.nextcloud.read-candidate.v1"
_MAX_INPUT_BYTES = 4 * 1024 * 1024
_INPUT_KEYS = frozenset(
    {"schema_version", "upstream_version", "tools", "guides", "mappings"}
)
_TOOL_KEYS = frozenset(
    {"name", "title", "description", "inputSchema", "annotations"}
)
_MAPPING_KEYS = frozenset(
    {"hub_tool_name", "upstream_tool_name", "mapping_version"}
)
_MODULE_LINE_PATTERN = re.compile(r"^Module:", re.MULTILINE)


class NextcloudReadCandidateError(Exception):
    """核对拒绝。只携带稳定错误码，不携带任何输入内容。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class ReadCandidate:
    hub_tool_name: str
    upstream_tool_name: str
    capability: str
    contract_digest: str


@dataclass(frozen=True)
class ReadCandidateReport:
    upstream_version: str
    mapping_version: str
    digest_algorithm: str
    candidates: tuple[ReadCandidate, ...]
    excluded_files_read_tools: tuple[str, ...]
    excluded_tool_count: int
    baseline_status: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": _SCHEMA_VERSION,
            "status": _STATUS,
            "upstream_version": self.upstream_version,
            "mapping_version": self.mapping_version,
            "digest_algorithm": self.digest_algorithm,
            "baseline_status": self.baseline_status,
            "candidates": [asdict(candidate) for candidate in self.candidates],
            "excluded_files_read_tools": list(self.excluded_files_read_tools),
            "excluded_tool_count": self.excluded_tool_count,
        }


def _reject(code: str) -> NoReturn:
    raise NextcloudReadCandidateError("nextcloud_read_" + code)


def _is_schema_version(value: Any) -> bool:
    return type(value) is int and value == _SCHEMA_VERSION


def _parse_tools(entries: Any) -> dict[str, NormalizedTool]:
    if not isinstance(entries, list):
        _reject("input_invalid")
    tools: dict[str, NormalizedTool] = {}
    for entry in entries:
        # 归一化会丢弃未知键和类型不符的可选字段；这里先拒绝，避免变更
        # 绕过摘要。
        if (
            not isinstance(entry, dict)
            or not set(entry) <= _TOOL_KEYS
            or not isinstance(entry.get("title", ""), str)
            or not isinstance(entry.get("description", ""), str)
            or not isinstance(entry.get("annotations", {}), dict)
        ):
            _reject("input_invalid")
        try:
            tool = parse_tool_entry(entry)
        except ValueError:
            _reject("input_invalid")
        # 归一化把非对象的 properties 当作空对象，会漏掉 confirm。
        if not isinstance(tool.input_schema.get("properties", {}), dict):
            _reject("input_invalid")
        if tool.name in tools:
            _reject("tool_duplicate")
        tools[tool.name] = tool
    return tools


def _check_mappings(mappings: Any) -> None:
    if not isinstance(mappings, list):
        _reject("input_invalid")
    pairs: list[tuple[str, str]] = []
    for mapping in mappings:
        if (
            not isinstance(mapping, dict)
            or set(mapping) != _MAPPING_KEYS
            or not all(isinstance(value, str) for value in mapping.values())
        ):
            _reject("input_invalid")
        if mapping["mapping_version"] != MAPPING_VERSION:
            _reject("mapping_version_mismatch")
        pairs.append((mapping["hub_tool_name"], mapping["upstream_tool_name"]))
    hub_names = {hub for hub, _ in pairs}
    upstream_names = {upstream for _, upstream in pairs}
    if len(hub_names) != len(pairs) or len(upstream_names) != len(pairs):
        _reject("mapping_ambiguous")
    if set(pairs) != set(READ_CANDIDATE_NAMES):
        _reject("mapping_invalid")


def _check_guide(name: str, guides: Mapping[str, Any]) -> str:
    text = guides.get(name)
    if not isinstance(text, str) or not text.strip():
        _reject("guide_unverified")
    if len(_MODULE_LINE_PATTERN.findall(text)) > 1:
        _reject("guide_ambiguous")
    if not check_guide_text(name, text).consistent:
        _reject("guide_mismatch")
    return text


def _build(document: Any) -> ReadCandidateReport:
    if (
        not isinstance(document, Mapping)
        or set(document) != _INPUT_KEYS
        or not _is_schema_version(document["schema_version"])
        or not isinstance(document["upstream_version"], str)
        or not isinstance(document["guides"], Mapping)
    ):
        _reject("input_invalid")
    upstream_version = document["upstream_version"]
    if upstream_version != UPSTREAM_VERSION:
        _reject("upstream_version_mismatch")
    tools = _parse_tools(document["tools"])
    # observed_at 只是目录条目的时间字段，不进入摘要和输出。
    catalog = build_catalog(
        tuple(tools.values()), upstream_version, observed_at=""
    )
    _check_mappings(document["mappings"])

    candidates: list[ReadCandidate] = []
    for hub_name, upstream_name in READ_CANDIDATE_NAMES:
        tool = tools.get(upstream_name)
        entry = catalog.capability_for_tool(upstream_name)
        if tool is None or entry is None:
            _reject("tool_missing")
        if (
            entry.operation != "read"
            or tool.has_confirm
            or tool.has_plan_state
            or tool.annotations.get("readOnlyHint") is not True
            or tool.annotations.get("destructiveHint", False) is not False
        ):
            _reject("not_read_only")
        guide = _check_guide(upstream_name, document["guides"])
        payload = canonical_json(
            {
                "domain": _DIGEST_DOMAIN,
                "upstream_version": upstream_version,
                "mapping_version": MAPPING_VERSION,
                "hub_tool_name": hub_name,
                "upstream_tool_name": upstream_name,
                "module": entry.module,
                "operation": entry.operation,
                "capability": entry.capability,
                "tool": tool.to_dict(),
                "guide_text": guide,
            }
        )
        candidates.append(
            ReadCandidate(
                hub_tool_name=hub_name,
                upstream_tool_name=upstream_name,
                capability=entry.capability,
                contract_digest="sha256:"
                + hashlib.sha256(payload.encode("utf-8")).hexdigest(),
            )
        )

    selected = {upstream for _, upstream in READ_CANDIDATE_NAMES}
    excluded = tuple(
        sorted(
            name
            for name, (module, operation, _) in tool_map().items()
            if module == "files" and operation == "read" and name not in selected
        )
    )
    return ReadCandidateReport(
        upstream_version=upstream_version,
        mapping_version=MAPPING_VERSION,
        digest_algorithm=_DIGEST_ALGORITHM,
        candidates=tuple(candidates),
        excluded_files_read_tools=excluded,
        excluded_tool_count=len(tools) - len(candidates),
        baseline_status="not_provided",
    )


def _check_baseline(
    report: ReadCandidateReport, baseline: Any
) -> ReadCandidateReport:
    current = report.to_dict()
    if (
        not isinstance(baseline, Mapping)
        or set(baseline) != set(current)
        or not _is_schema_version(baseline["schema_version"])
        or baseline["status"] != _STATUS
        or not isinstance(baseline["candidates"], list)
    ):
        _reject("baseline_invalid")
    locked = (
        "upstream_version",
        "mapping_version",
        "digest_algorithm",
        "candidates",
    )
    if any(baseline[key] != current[key] for key in locked):
        _reject("contract_changed")
    return ReadCandidateReport(**{**vars(report), "baseline_status": "matched"})


def build_read_candidates(
    document: Mapping[str, Any],
    *,
    baseline: Mapping[str, Any] | None = None,
) -> ReadCandidateReport:
    """核对一份离线清单，返回候选报告；任一检查失败即抛错。"""

    try:
        report = _build(document)
    except NextcloudCatalogError as exc:
        raise NextcloudReadCandidateError(exc.code) from None
    except (TypeError, ValueError, RecursionError):
        # 规范化拒绝的值（超大整数、孤立代理项、过深嵌套等）。
        raise NextcloudReadCandidateError(
            "nextcloud_read_input_invalid"
        ) from None
    if baseline is None:
        return report
    return _check_baseline(report, baseline)


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("duplicate_json_key")
    return document


def _reject_constant(value: str) -> NoReturn:
    raise ValueError("non_finite_number")


def _load_json(path: str, *, code: str) -> Any:
    try:
        source = Path(path)
        # 只接受普通文件，避免在 FIFO 或设备文件上阻塞。
        if not source.is_file():
            _reject(code)
        with source.open("rb") as handle:
            raw = handle.read(_MAX_INPUT_BYTES + 1)
        if len(raw) > _MAX_INPUT_BYTES:
            _reject(code)
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_constant=_reject_constant,
        )
    except (OSError, ValueError, RecursionError):
        _reject(code)


class _QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse 默认回显参数值，其中可能有本机路径。
        _reject("input_invalid")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _QuietParser(
        prog="nextcloud_read_candidates",
        description="Offline pre-check of Nextcloud read-only tool candidates.",
        allow_abbrev=False,
    )
    parser.add_argument("input")
    parser.add_argument("--baseline")
    try:
        args = parser.parse_args(argv)
        document = _load_json(args.input, code="input_invalid")
        baseline = None
        if args.baseline is not None:
            baseline = _load_json(args.baseline, code="baseline_invalid")
            # JSON null 不能被当作“未提供基线”。
            if baseline is None:
                _reject("baseline_invalid")
        report = build_read_candidates(document, baseline=baseline)
    except NextcloudReadCandidateError as exc:
        print(exc.code, file=sys.stderr)
        return 2
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
