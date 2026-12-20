"""受信治理决策页面的链接形态（供 #113 带内返回与 #104 B3 复用）。

入口（挂在既有后台路由 ``/admin`` 之下，不新增顶层挂载）：

* 决策页面：``GET /admin/governance/tasks/<task_id>``
  * 确认门禁：``?confirmation_id=<conf_id>``（缺省时页面按当前核验身份在该任务
    的 pending 确认中查找唯一匹配 web 绑定的一条）；
  * 审批门禁：不需要额外参数（审批人由任务配置决定）。
* 身份核验入口：``GET /admin/governance/verify?task_id=<task_id>[&confirmation_id=...]``
  （页面上的按钮；生成一次性 ``state`` 并 303 跳转到上游授权端点）。
* 回调：``GET /admin/governance/oauth/callback``（必须配置为上游注册的
  ``redirect_uri``）。
* 决策提交：``POST /admin/governance/tasks/<task_id>/confirm`` 与
  ``POST /admin/governance/tasks/<task_id>/approve``（受信会话 + 一次性 CSRF
  令牌；不对外暴露给 MCP/微信）。

链接本身**不是凭据**：仅凭链接（无受信会话）只能看到「需要 Nextcloud 身份
核验」的引导页，看不到任务摘要，也不能提交决定。完整 URL 由调用方（#113）
把本路径拼接到受信页面对外基址（``<agentmgr-host>``）上。
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlencode

__all__ = [
    "CALLBACK_PATH",
    "TRUSTED_PAGE_PREFIX",
    "task_path_segment",
    "trusted_callback_path",
    "trusted_decision_path",
    "trusted_verify_path",
]

TRUSTED_PAGE_PREFIX = "/admin/governance"
CALLBACK_PATH = f"{TRUSTED_PAGE_PREFIX}/oauth/callback"

#: 与 ``app/tasks/models.py::_TASK_ID_PATTERN`` 相同的任务号形态。
_TASK_ID_PATTERN = re.compile(r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
#: 与 ``app/tasks/models.py::_CONFIRMATION_ID_PATTERN`` 相同的确认号形态。
_CONFIRMATION_ID_PATTERN = re.compile(r"^conf_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


def task_path_segment(task_id: str) -> str:
    """校验并返回 task_id 的 URL 路径片段（不合法即 ``ValueError``）。"""
    if not isinstance(task_id, str) or not _TASK_ID_PATTERN.fullmatch(task_id):
        raise ValueError("invalid task_id")
    return quote(task_id, safe="")


def trusted_decision_path(
    task_id: str,
    *,
    confirmation_id: str | None = None,
) -> str:
    """构造受信决策页面路径（相对路径；拼接 ``<agentmgr-host>`` 得到完整链接）。"""
    path = f"{TRUSTED_PAGE_PREFIX}/tasks/{task_path_segment(task_id)}"
    if confirmation_id is not None:
        if not isinstance(confirmation_id, str) or not _CONFIRMATION_ID_PATTERN.fullmatch(
            confirmation_id
        ):
            raise ValueError("invalid confirmation_id")
        path = f"{path}?{urlencode({'confirmation_id': confirmation_id})}"
    return path


def trusted_verify_path(
    task_id: str,
    *,
    confirmation_id: str | None = None,
) -> str:
    """构造「开始 Nextcloud 身份核验」路径（仅用于页面内链接）。"""
    params: dict[str, str] = {"task_id": task_path_segment(task_id)}
    if confirmation_id is not None:
        if not isinstance(confirmation_id, str) or not _CONFIRMATION_ID_PATTERN.fullmatch(
            confirmation_id
        ):
            raise ValueError("invalid confirmation_id")
        params["confirmation_id"] = confirmation_id
    return f"{TRUSTED_PAGE_PREFIX}/verify?{urlencode(params)}"


def trusted_callback_path() -> str:
    """受信页面 OAuth 回调路径（部署时配置为 ``redirect_uri`` 的路径部分）。"""
    return CALLBACK_PATH
