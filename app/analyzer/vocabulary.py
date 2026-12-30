"""Local intent vocabulary for the optional natural-language entry (P5-1).

Outbound analyzer payloads may only contain intent terms from this whitelist.
Nothing else from the user's free text (values, descriptions, attachments,
verbatim sentences) is ever matched, stored, or forwarded to the model.

ASCII terms are matched case-insensitively on word boundaries; CJK terms are
matched as plain substrings because Chinese does not use word separators.
"""

from __future__ import annotations

import re

# Whitelisted intent words/phrases (Chinese and English). Sorted in usage for
# stable payloads; membership order carries no semantics.
INTENT_TERMS: frozenset[str] = frozenset(
    {
        # Chinese
        "归档",
        "存档",
        "上传",
        "报销",
        "发票",
        "账单",
        "收据",
        "创建",
        "新建",
        "草稿",
        "读取",
        "查看",
        "查询",
        "搜索",
        "检索",
        "列表",
        "清单",
        "下载",
        "分享",
        "提交",
        "递交",
        "审批",
        "批准",
        "取消",
        "更新",
        "替换",
        "删除",
        "移除",
        # English
        "archive",
        "upload",
        "expense",
        "invoice",
        "bill",
        "receipt",
        "create",
        "draft",
        "read",
        "view",
        "search",
        "list",
        "download",
        "share",
        "submit",
        "approval",
        "approve",
        "cancel",
        "update",
        "replace",
        "delete",
        "remove",
    }
)

_ASCII_TERM_PATTERN_PREFIX = r"(?<![A-Za-z_])"
_ASCII_TERM_PATTERN_SUFFIX = r"(?![A-Za-z_])"


def _is_ascii(term: str) -> bool:
    return all(ord(char) < 128 for char in term)


def _matches(text: str, term: str) -> bool:
    if _is_ascii(term):
        pattern = re.compile(
            _ASCII_TERM_PATTERN_PREFIX + re.escape(term) + _ASCII_TERM_PATTERN_SUFFIX,
            re.IGNORECASE,
        )
        return pattern.search(text) is not None
    return term in text


def extract_intent_terms(text: str) -> tuple[str, ...]:
    """Return the sorted whitelist terms present in text.

    The result is bounded by the whitelist itself: it can never contain any
    substring of the input that is not a known term.
    """

    matched = [term for term in sorted(INTENT_TERMS) if _matches(text, term)]
    return tuple(matched)
