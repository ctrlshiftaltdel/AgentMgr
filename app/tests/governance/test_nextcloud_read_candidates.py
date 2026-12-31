"""离线只读候选目录的专项测试（Issue #223）。

全部使用合成数据，不访问网络与数据库，可用 ``--noconftest`` 单独运行。
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import socket
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.governance import nextcloud_read_candidates as subject
from app.governance.nextcloud_tool_map import tool_map
from app.governance.policies import canonical_json
from app.integrations.nextcloud.normalize import parse_tool_entry

PAIRS = (
    ("nextcloud.files.list", "files_list"),
    ("nextcloud.files.tree", "files_tree"),
    ("nextcloud.files.search", "files_search"),
)
SELECTED = tuple(upstream for _, upstream in PAIRS)
SAME_SCOPE = tuple(
    sorted(
        name
        for name, (module, operation, _) in tool_map().items()
        if module == "files" and operation == "read" and name not in SELECTED
    )
)
MARKER = "SYNTHETIC-MARKER-7f3a"
GUIDE = "Module: Files (`files`). Grant operation: `read`."


def _entry(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "title": f"title {name}",
        "description": "synthetic",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True},
    }


def _document() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "upstream_version": "1.4.0",
        "tools": [_entry(name) for name in SELECTED],
        "guides": {name: GUIDE for name in SELECTED},
        "mappings": [
            {
                "hub_tool_name": hub,
                "upstream_tool_name": upstream,
                "mapping_version": "1.0.0",
            }
            for hub, upstream in PAIRS
        ],
    }


def _report(document: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
    return subject.build_read_candidates(document or _document(), **kwargs).to_dict()


def _rejected(document: Any, code: str, **kwargs: Any) -> Exception:
    with pytest.raises(subject.NextcloudReadCandidateError) as caught:
        subject.build_read_candidates(document, **kwargs)
    assert caught.value.code == code
    assert str(caught.value) == code
    return caught.value


# --- 显式映射、双名与同 scope 排除 ---------------------------------------------


def test_report_lists_exactly_three_explicit_dual_names() -> None:
    report = _report()

    assert set(report) == {
        "schema_version",
        "status",
        "upstream_version",
        "mapping_version",
        "digest_algorithm",
        "baseline_status",
        "candidates",
        "excluded_files_read_tools",
        "excluded_tool_count",
    }
    assert report["schema_version"] == 1
    assert report["status"] == "candidate_only"
    assert report["upstream_version"] == "1.4.0"
    assert report["mapping_version"] == "1.0.0"
    assert report["digest_algorithm"] == "sha256-jcs"
    assert report["baseline_status"] == "not_provided"
    assert [
        (item["hub_tool_name"], item["upstream_tool_name"])
        for item in report["candidates"]
    ] == list(PAIRS)
    for item in report["candidates"]:
        assert set(item) == {
            "hub_tool_name",
            "upstream_tool_name",
            "capability",
            "contract_digest",
        }
        assert item["capability"] == "nextcloud.files.read@1.4.0"


def test_other_files_read_tools_never_become_candidates() -> None:
    assert {"files_read", "files_image_search", "files_list_shares"} <= set(SAME_SCOPE)
    document = _document()
    document["tools"] += [_entry(name) for name in SAME_SCOPE]
    document["guides"].update({name: GUIDE for name in SAME_SCOPE})

    report = _report(document)

    assert [item["upstream_tool_name"] for item in report["candidates"]] == list(SELECTED)
    assert report["excluded_files_read_tools"] == list(SAME_SCOPE)
    assert report["excluded_tool_count"] == len(SAME_SCOPE)
    assert report["candidates"] == _report()["candidates"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.pop(),
        lambda m: m.clear(),
        lambda m: m.append(
            {**m[0], "hub_tool_name": "nextcloud.files.read", "upstream_tool_name": "files_read"}
        ),
        lambda m: m[0].update(upstream_tool_name="files_read"),
        lambda m: m[0].update(hub_tool_name="files_list"),
        lambda m: (
            m[0].update(upstream_tool_name="files_tree"),
            m[1].update(upstream_tool_name="files_list"),
        ),
    ],
    ids=["missing", "empty", "extra", "other-upstream", "other-hub", "swapped"],
)
def test_only_the_exact_mapping_set_is_accepted(mutate: Callable[..., Any]) -> None:
    document = _document()
    mutate(document["mappings"])
    _rejected(document, "nextcloud_read_mapping_invalid")


@pytest.mark.parametrize("key", [None, "hub_tool_name", "upstream_tool_name"])
def test_repeated_mapping_names_are_ambiguous(key: str | None) -> None:
    document = _document()
    mappings = document["mappings"]
    if key is None:
        mappings.append(dict(mappings[0]))
    else:
        mappings[1][key] = mappings[0][key]
    _rejected(document, "nextcloud_read_mapping_ambiguous")


# --- 版本 ------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["1.4.1", "1.3.0", "1.4", "", " 1.4.0"])
def test_upstream_version_must_match_the_pinned_map(version: str) -> None:
    document = _document()
    document["upstream_version"] = version
    _rejected(document, "nextcloud_read_upstream_version_mismatch")


def test_every_mapping_version_must_match() -> None:
    for index in range(3):
        document = _document()
        document["mappings"][index]["mapping_version"] = "1.0.1"
        _rejected(document, "nextcloud_read_mapping_version_mismatch")


@pytest.mark.parametrize("schema_version", [True, 1.0, "1", 2])
def test_schema_version_is_strict(schema_version: Any) -> None:
    document = _document()
    document["schema_version"] = schema_version
    _rejected(document, "nextcloud_read_input_invalid")


# --- 清单、缺失与重复 -------------------------------------------------------------


@pytest.mark.parametrize("name", SELECTED)
def test_each_selected_tool_is_required(name: str) -> None:
    document = _document()
    document["tools"] = [t for t in document["tools"] if t["name"] != name]
    _rejected(document, "nextcloud_read_tool_missing")


@pytest.mark.parametrize("name", ["files_list", "files_read"])
@pytest.mark.parametrize("changed", [False, True])
def test_duplicate_tools_are_rejected(name: str, changed: bool) -> None:
    document = _document()
    if name not in SELECTED:
        document["tools"].append(_entry(name))
    duplicate = _entry(name)
    if changed:
        duplicate["description"] = "changed"
    document["tools"].append(duplicate)
    _rejected(document, "nextcloud_read_tool_duplicate")


def test_unmapped_tool_rejects_the_whole_document() -> None:
    document = _document()
    document["tools"].append(_entry("files_list_" + MARKER))
    error = _rejected(document, "nextcloud_tool_unmapped")
    assert MARKER not in "".join(traceback.format_exception(error))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(extra=1),
        lambda d: d.pop("guides"),
        lambda d: d.update(tools={}),
        lambda d: d.update(guides=[]),
        lambda d: d.update(mappings={}),
        lambda d: d["mappings"][0].update(extra="x"),
        lambda d: d["mappings"][0].update(mapping_version=1),
        lambda d: d["tools"][0].update(outputSchema={}),
        lambda d: d["tools"][0].update(title=None),
        lambda d: d["tools"][0].update(description=[]),
        lambda d: d["tools"][0].update(annotations=None),
        lambda d: d["tools"][0].pop("inputSchema"),
        lambda d: d["tools"][0].update(name=""),
        lambda d: d["tools"][0].update(description="\ud800"),
    ],
)
def test_malformed_input_is_rejected(mutate: Callable[..., Any]) -> None:
    document = _document()
    mutate(document)
    _rejected(document, "nextcloud_read_input_invalid")


# --- 只读与 Guide 核验 ------------------------------------------------------------


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t["annotations"].clear(),
        lambda t: t["annotations"].update(readOnlyHint=False),
        lambda t: t["annotations"].update(readOnlyHint="true"),
        lambda t: t["annotations"].update(readOnlyHint=1),
        lambda t: t["annotations"].update(destructiveHint=True),
        lambda t: t["annotations"].update(destructiveHint="true"),
        lambda t: t["annotations"].update(destructiveHint="false"),
        lambda t: t["annotations"].update(destructiveHint=1),
        lambda t: t["annotations"].update(destructiveHint=0),
        lambda t: t["annotations"].update(destructiveHint=None),
        lambda t: t["inputSchema"]["properties"].update(confirm={"type": "boolean"}),
        lambda t: t["inputSchema"]["properties"].update(plan_state={"type": "string"}),
    ],
)
@pytest.mark.parametrize("index", range(3))
def test_each_tool_must_prove_read_only(index: int, mutate: Callable[..., Any]) -> None:
    document = _document()
    mutate(document["tools"][index])
    _rejected(document, "nextcloud_read_not_read_only")


@pytest.mark.parametrize(
    ("guide", "code"),
    [
        (None, "nextcloud_read_guide_unverified"),
        ("  ", "nextcloud_read_guide_unverified"),
        (7, "nextcloud_read_guide_unverified"),
        ("no module line", "nextcloud_read_guide_mismatch"),
        (GUIDE.replace("`read`", "`edit`"), "nextcloud_read_guide_mismatch"),
        (GUIDE.replace("`files`", "`mail`"), "nextcloud_read_guide_mismatch"),
        (GUIDE + "\n" + GUIDE, "nextcloud_read_guide_ambiguous"),
        (GUIDE + "\n" + GUIDE.replace("`read`", "`edit`"), "nextcloud_read_guide_ambiguous"),
    ],
)
@pytest.mark.parametrize("name", SELECTED)
def test_each_guide_must_be_verified(name: str, guide: Any, code: str) -> None:
    document = _document()
    if guide is None:
        del document["guides"][name]
    else:
        document["guides"][name] = guide
    _rejected(document, code)


@pytest.mark.parametrize("properties", [None, [], ["confirm"], "confirm", 1, False])
@pytest.mark.parametrize("index", range(3))
def test_non_object_properties_are_rejected(index: int, properties: Any) -> None:
    document = _document()
    document["tools"][index]["inputSchema"]["properties"] = properties
    _rejected(document, "nextcloud_read_input_invalid")


def test_false_destructive_hint_and_absent_properties_are_accepted() -> None:
    document = _document()
    for entry in document["tools"]:
        entry["annotations"]["destructiveHint"] = False
        del entry["inputSchema"]["properties"]
    assert len(_report(document)["candidates"]) == 3


# --- 摘要、基线与篡改 -------------------------------------------------------------


def test_digest_covers_the_documented_fields() -> None:
    document = _document()
    candidates = _report(document)["candidates"]

    for (hub, upstream), entry, item in zip(PAIRS, document["tools"], candidates):
        payload = canonical_json(
            {
                "domain": "agentmgr.nextcloud.read-candidate.v1",
                "upstream_version": "1.4.0",
                "mapping_version": "1.0.0",
                "hub_tool_name": hub,
                "upstream_tool_name": upstream,
                "module": "files",
                "operation": "read",
                "capability": "nextcloud.files.read@1.4.0",
                "tool": parse_tool_entry(entry).to_dict(),
                "guide_text": GUIDE,
            }
        )
        expected = "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()
        assert item["contract_digest"] == expected
    assert len({item["contract_digest"] for item in candidates}) == 3


def test_ordering_does_not_change_the_report_and_input_is_not_mutated() -> None:
    document = _document()
    original = copy.deepcopy(document)
    expected = _report(document)
    assert document == original

    document["tools"].reverse()
    document["mappings"].reverse()
    assert _report(document) == expected


def test_matching_baseline_is_reported() -> None:
    baseline = _report()
    matched = _report(baseline=baseline)
    assert matched == {**baseline, "baseline_status": "matched"}
    assert _report(baseline=matched) == matched


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["tools"][0].update(title="changed"),
        lambda d: d["tools"][0].update(description="changed"),
        lambda d: d["tools"][0]["inputSchema"]["properties"].update(q={"type": "string"}),
        lambda d: d["tools"][0]["annotations"].update(idempotentHint=True),
        lambda d: d["guides"].update(files_list=GUIDE + "\nchanged"),
    ],
    ids=["title", "description", "schema", "annotations", "guide"],
)
def test_contract_drift_changes_only_that_digest(mutate: Callable[..., Any]) -> None:
    baseline = _report()
    document = _document()
    mutate(document)

    current = _report(document)["candidates"]
    assert current[0]["contract_digest"] != baseline["candidates"][0]["contract_digest"]
    assert current[1:] == baseline["candidates"][1:]
    _rejected(document, "nextcloud_read_contract_changed", baseline=baseline)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(upstream_version="1.4.1"),
        lambda b: b.update(mapping_version="1.0.1"),
        lambda b: b.update(digest_algorithm="sha1"),
        lambda b: b["candidates"].pop(),
        lambda b: b["candidates"].append(dict(b["candidates"][0])),
        lambda b: b["candidates"].reverse(),
        lambda b: b["candidates"][0].update(contract_digest="sha256:" + "0" * 64),
        lambda b: b["candidates"][0].update(hub_tool_name="nextcloud.files.read"),
        lambda b: b["candidates"][0].update(upstream_tool_name="files_read"),
        lambda b: b["candidates"][0].update(capability="nextcloud.files.edit@1.4.0"),
        lambda b: b["candidates"][0].update(extra=True),
    ],
)
def test_tampered_baseline_is_a_contract_change(mutate: Callable[..., Any]) -> None:
    baseline = _report()
    mutate(baseline)
    _rejected(_document(), "nextcloud_read_contract_changed", baseline=baseline)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(status="published"),
        lambda b: b.update(schema_version=True),
        lambda b: b.update(candidates={}),
        lambda b: b.update(authorized=True),
        lambda b: b.pop("status"),
    ],
)
def test_malformed_baseline_is_rejected(mutate: Callable[..., Any]) -> None:
    baseline = _report()
    mutate(baseline)
    _rejected(_document(), "nextcloud_read_baseline_invalid", baseline=baseline)


# --- 脱敏 ------------------------------------------------------------------------


def _marked_document() -> dict[str, Any]:
    document = _document()
    for entry in document["tools"]:
        entry["title"] = MARKER
        entry["description"] = MARKER
        entry["inputSchema"]["properties"][MARKER] = {"description": MARKER}
        entry["annotations"]["title"] = MARKER
    document["guides"] = {name: GUIDE + "\n" + MARKER for name in SELECTED}
    return document


def test_report_omits_raw_upstream_text() -> None:
    assert MARKER not in json.dumps(_report(_marked_document()))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(upstream_version=MARKER),
        lambda d: d.update({MARKER: MARKER}),
        lambda d: d["mappings"][0].update(hub_tool_name=MARKER),
        lambda d: d["mappings"][0].update(mapping_version=MARKER),
        lambda d: d["tools"][0]["annotations"].update(readOnlyHint=MARKER),
        lambda d: d["guides"].update(files_list=MARKER),
        lambda d: d["tools"][0].update(description=MARKER + "\ud800"),
    ],
)
def test_errors_do_not_echo_input(mutate: Callable[..., Any]) -> None:
    document = _marked_document()
    mutate(document)
    with pytest.raises(subject.NextcloudReadCandidateError) as caught:
        subject.build_read_candidates(document)
    error = caught.value
    rendered = repr(error) + "".join(traceback.format_exception(error))
    assert MARKER not in rendered


# --- 命令行 ----------------------------------------------------------------------


def _write(path: Path, value: Any) -> str:
    path.write_text(
        value if isinstance(value, str) else json.dumps(value), encoding="utf-8"
    )
    return str(path)


def test_cli_prints_report_and_accepts_it_as_baseline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _write(tmp_path / f"{MARKER}.json", _marked_document())

    assert subject.main([source]) == 0
    first = capsys.readouterr()
    assert first.err == ""
    assert MARKER not in first.out

    baseline = _write(tmp_path / "baseline.json", first.out)
    assert subject.main([source, "--baseline", baseline]) == 0
    assert json.loads(capsys.readouterr().out)["baseline_status"] == "matched"


@pytest.mark.parametrize(
    "content",
    [
        MARKER,
        "null",
        '{"schema_version": 1, "schema_version": 1}',
        '{"schema_version": NaN}',
        " " * (4 * 1024 * 1024 + 1),
    ],
    ids=["not-json", "null", "duplicate-key", "nan", "oversized"],
)
@pytest.mark.parametrize("role", ["input", "baseline"])
def test_cli_rejects_bad_files_with_only_a_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], role: str, content: str
) -> None:
    good = _write(tmp_path / "good.json", _document())
    bad = _write(tmp_path / f"{MARKER}.json", content)
    argv = [bad] if role == "input" else [good, "--baseline", bad]

    assert subject.main(argv) == 2

    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == f"nextcloud_read_{role}_invalid\n"


@pytest.mark.parametrize(
    "argv",
    [[], [MARKER, "--" + MARKER], [MARKER, "--base", MARKER], [MARKER]],
    ids=["no-args", "unknown-option", "abbreviation", "missing-file"],
)
def test_cli_argument_errors_do_not_echo_values(
    capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    assert subject.main(argv) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == "nextcloud_read_input_invalid\n"


# --- 无授权、无外发 ---------------------------------------------------------------


def test_check_uses_no_network_or_database(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source = _write(tmp_path / "input.json", _document())
    baseline = _write(tmp_path / "baseline.json", _report())
    calls: list[str] = []

    def _forbidden(*args: Any, **kwargs: Any) -> None:
        calls.append("called")
        raise AssertionError("offline check reached an external boundary")

    for owner, name in (
        (socket.socket, "connect"),
        (socket.socket, "connect_ex"),
        (socket.socket, "sendto"),
        (socket, "getaddrinfo"),
        (Engine, "connect"),
        (Session, "execute"),
        (Session, "add"),
        (Session, "commit"),
    ):
        monkeypatch.setattr(owner, name, _forbidden)

    _report(baseline=_report())
    assert subject.main([source, "--baseline", baseline]) == 0
    assert json.loads(capsys.readouterr().out)["baseline_status"] == "matched"
    assert calls == []


def test_module_imports_only_offline_dependencies() -> None:
    tree = ast.parse(Path(subject.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")

    assert {name for name in imported if name.startswith("app.")} == {
        "app.governance.nextcloud_catalog",
        "app.governance.nextcloud_tool_map",
        "app.governance.policies",
        "app.integrations.nextcloud.normalize",
    }
    assert not imported & {"os", "socket", "subprocess", "httpx", "requests", "urllib"}
