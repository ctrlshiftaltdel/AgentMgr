"""配置的 fail closed 契约：缺失 / 非法一律拒绝，无默认生产上游。"""

from __future__ import annotations

import pytest

from app.integrations.nextcloud.config import (
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_READ_RETRIES,
    DEFAULT_TIMEOUT_SECONDS,
    NextcloudAdapterConfig,
    config_from_env,
)
from app.integrations.nextcloud.errors import NextcloudConfigError

from app.tests.integrations.nextcloud.fake_upstream import SYNTHETIC_BASIC


def test_config_requires_upstream_url() -> None:
    with pytest.raises(NextcloudConfigError) as excinfo:
        config_from_env({})
    assert excinfo.value.code == "upstream_url_missing"
    assert str(excinfo.value) == "upstream_url_missing"


@pytest.mark.parametrize(
    "url",
    [
        "ftp://127.0.0.1/apps/mcp/",
        "not-a-url",
        "http:///apps/mcp/",
        "",
        "   ",
    ],
)
def test_config_rejects_invalid_upstream_url(url: str) -> None:
    with pytest.raises(NextcloudConfigError):
        NextcloudAdapterConfig(upstream_url=url)


def test_config_rejects_userinfo_in_url() -> None:
    # 凭据绝不进 URL（ADR-011 §3.10：只经 Authorization 头透传）。
    with pytest.raises(NextcloudConfigError) as excinfo:
        NextcloudAdapterConfig(upstream_url="http://user:pass@127.0.0.1/apps/mcp/")
    assert excinfo.value.code == "upstream_url_userinfo_forbidden"


@pytest.mark.parametrize("timeout", [0, -1.0, 301.0, "fast", True])
def test_config_rejects_invalid_timeout(timeout: object) -> None:
    with pytest.raises(NextcloudConfigError) as excinfo:
        NextcloudAdapterConfig(upstream_url="http://127.0.0.1/apps/mcp/", timeout_seconds=timeout)  # type: ignore[arg-type]
    assert excinfo.value.code == "timeout_invalid"


@pytest.mark.parametrize("retries", [-1, 6, 1.5, True])
def test_config_rejects_invalid_read_retries(retries: object) -> None:
    with pytest.raises(NextcloudConfigError) as excinfo:
        NextcloudAdapterConfig(upstream_url="http://127.0.0.1/apps/mcp/", read_retries=retries)  # type: ignore[arg-type]
    assert excinfo.value.code == "read_retries_invalid"


@pytest.mark.parametrize("max_bytes", [0, -1, 17 * 1024 * 1024, True])
def test_config_rejects_invalid_max_response_bytes(max_bytes: object) -> None:
    with pytest.raises(NextcloudConfigError) as excinfo:
        NextcloudAdapterConfig(
            upstream_url="http://127.0.0.1/apps/mcp/", max_response_bytes=max_bytes
        )  # type: ignore[arg-type]
    assert excinfo.value.code == "max_response_bytes_invalid"


def test_config_defaults_are_safe() -> None:
    config = NextcloudAdapterConfig(upstream_url="http://127.0.0.1/apps/mcp/")
    assert config.timeout_seconds == DEFAULT_TIMEOUT_SECONDS == 30.0
    assert config.read_retries == DEFAULT_READ_RETRIES == 0
    assert config.max_response_bytes == DEFAULT_MAX_RESPONSE_BYTES == 512 * 1024


def test_config_from_env_builds_full_config() -> None:
    config = config_from_env(
        {
            "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": "https://<nextcloud-url>/apps/mcp/",
            "AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS": "15",
            "AJAIMGR_NEXTCLOUD_READ_RETRIES": "2",
            "AJAIMGR_NEXTCLOUD_MAX_RESPONSE_BYTES": "262144",
        }
    )
    assert config.upstream_url == "https://<nextcloud-url>/apps/mcp/"
    assert config.timeout_seconds == 15.0
    assert config.read_retries == 2
    assert config.max_response_bytes == 262144


def test_config_from_env_rejects_non_numeric_values() -> None:
    with pytest.raises(NextcloudConfigError):
        config_from_env(
            {
                "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": "http://127.0.0.1/apps/mcp/",
                "AJAIMGR_NEXTCLOUD_TIMEOUT_SECONDS": "soon",
            }
        )
    with pytest.raises(NextcloudConfigError):
        config_from_env(
            {
                "AJAIMGR_NEXTCLOUD_UPSTREAM_URL": "http://127.0.0.1/apps/mcp/",
                "AJAIMGR_NEXTCLOUD_READ_RETRIES": "many",
            }
        )


def test_config_has_no_secret_fields() -> None:
    # 配置没有任何凭据字段；repr 不含凭据形态的取值。
    config = config_from_env(
        {"AJAIMGR_NEXTCLOUD_UPSTREAM_URL": "https://<nextcloud-url>/apps/mcp/"}
    )
    text = repr(config)
    assert "token" not in text.lower()
    assert "password" not in text.lower()
    assert SYNTHETIC_BASIC not in text
