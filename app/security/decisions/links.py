"""Safe path builders for the independent Hub decision surface ``/decisions/``."""

from __future__ import annotations

import re
from urllib.parse import urlencode

__all__ = [
    "DECISION_AUTH_CALLBACK_PATH",
    "DECISION_AUTH_START_PATH",
    "DECISION_LOGOUT_PATH",
    "DECISION_PREFIX",
    "hub_decision_auth_start_path",
    "hub_decision_question_auth_start_path",
    "hub_decision_question_path",
    "hub_decision_task_path",
]

DECISION_PREFIX = "/decisions"
DECISION_AUTH_START_PATH = "/decisions/auth/start"
DECISION_AUTH_CALLBACK_PATH = "/decisions/auth/callback"
DECISION_LOGOUT_PATH = "/decisions/logout"

_TASK_ID_RE = re.compile(r"^task_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_CONFIRMATION_ID_RE = re.compile(r"^conf_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")
_QUESTION_ID_RE = re.compile(r"^clarq_[A-Za-z0-9][A-Za-z0-9_-]{3,63}$")


def _validate_question_id(question_id: str) -> str:
    if not isinstance(question_id, str) or not _QUESTION_ID_RE.fullmatch(question_id):
        raise ValueError("invalid question_id")
    return question_id


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise ValueError("invalid task_id")
    return task_id


def _validate_confirmation_id(confirmation_id: str | None) -> str | None:
    if confirmation_id is None or confirmation_id == "":
        return None
    if not isinstance(confirmation_id, str) or not _CONFIRMATION_ID_RE.fullmatch(
        confirmation_id
    ):
        raise ValueError("invalid confirmation_id")
    return confirmation_id


def hub_decision_task_path(
    task_id: str,
    *,
    confirmation_id: str | None = None,
) -> str:
    """Return a relative ``/decisions/tasks/<task_id>`` path (no open redirects)."""
    tid = _validate_task_id(task_id)
    cid = _validate_confirmation_id(confirmation_id)
    base = f"{DECISION_PREFIX}/tasks/{tid}"
    if cid is not None:
        return f"{base}?{urlencode({'confirmation_id': cid})}"
    return base


def hub_decision_auth_start_path(
    task_id: str,
    *,
    confirmation_id: str | None = None,
    reauth: bool = False,
) -> str:
    """Return a relative ``/decisions/auth/start`` path bound to ``task_id``."""
    tid = _validate_task_id(task_id)
    cid = _validate_confirmation_id(confirmation_id)
    params: dict[str, str] = {"task_id": tid}
    if cid is not None:
        params["confirmation_id"] = cid
    if reauth:
        params["reauth"] = "1"
    return f"{DECISION_AUTH_START_PATH}?{urlencode(params)}"


def hub_decision_question_path(question_id: str) -> str:
    """Return a relative ``/decisions/questions/<question_id>`` path."""
    qid = _validate_question_id(question_id)
    return f"{DECISION_PREFIX}/questions/{qid}"


def hub_decision_question_auth_start_path(
    question_id: str,
    *,
    reauth: bool = False,
) -> str:
    """Return a relative ``/decisions/auth/start`` path bound to ``question_id``."""
    qid = _validate_question_id(question_id)
    params: dict[str, str] = {"question_id": qid}
    if reauth:
        params["reauth"] = "1"
    return f"{DECISION_AUTH_START_PATH}?{urlencode(params)}"
