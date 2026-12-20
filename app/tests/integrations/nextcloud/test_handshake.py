"""握手信息契约：initialize serverInfo + server/discover _meta 版本交叉核对。"""

from __future__ import annotations

import pytest

from app.integrations.nextcloud.credentials import NextcloudCredentials
from app.integrations.nextcloud.errors import NextcloudUpstreamError

from app.tests.integrations.nextcloud.fake_upstream import (
    SYNTHETIC_BASIC,
    SYNTHETIC_SERVER_INFO,
    FakeUpstream,
)
from app.tests.integrations.nextcloud.helpers import make_adapter, run


def _credentials() -> NextcloudCredentials:
    return NextcloudCredentials.from_authorization_header(SYNTHETIC_BASIC)


def test_handshake_info_reports_both_version_sources() -> None:
    adapter = make_adapter(FakeUpstream())
    info = run(adapter.handshake_info(_credentials()))
    assert info.protocol_version == "2025-06-18"
    assert info.server_info == SYNTHETIC_SERVER_INFO
    assert info.discover_server_info == SYNTHETIC_SERVER_INFO
    assert info.versions_consistent is True


def test_handshake_info_reports_version_mismatch_truthfully() -> None:
    # 两处版本不一致时如实报告（两个值都保留），不猜测权威方。
    drifted = {"name": "mcp-for-cloud", "version": "9.9.9"}
    fake = FakeUpstream(discover_server_info=drifted)
    adapter = make_adapter(fake)
    info = run(adapter.handshake_info(_credentials()))
    assert info.server_info == SYNTHETIC_SERVER_INFO
    assert info.discover_server_info == drifted
    assert info.versions_consistent is False


def test_handshake_info_missing_discover_meta_is_reported_as_inconsistent() -> None:
    fake = FakeUpstream(corrupt="missing_discover_meta")
    adapter = make_adapter(fake)
    info = run(adapter.handshake_info(_credentials()))
    assert info.discover_server_info is None
    assert info.versions_consistent is False
    assert info.server_info == SYNTHETIC_SERVER_INFO


def test_handshake_info_unauthorized_fails_closed() -> None:
    fake = FakeUpstream()
    fake.accepted_authorization = "Basic not-the-synthetic-value"
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.handshake_info(_credentials()))
    assert excinfo.value.code == "upstream_unauthorized"


def test_handshake_info_missing_server_info_fails_closed() -> None:
    fake = FakeUpstream(corrupt="missing_server_info")
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.handshake_info(_credentials()))
    assert excinfo.value.code == "upstream_bad_response"


def test_handshake_info_unknown_protocol_version_fails_closed() -> None:
    fake = FakeUpstream(protocol_version="1999-01-01")
    adapter = make_adapter(fake)
    with pytest.raises(NextcloudUpstreamError) as excinfo:
        run(adapter.handshake_info(_credentials()))
    assert excinfo.value.code == "upstream_protocol_version_mismatch"
