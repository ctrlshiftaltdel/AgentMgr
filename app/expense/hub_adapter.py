"""Internal in-process reimbursement adapter sample (Issue #170 / P1H-3).

Wraps the deterministic internal reimbursement service
(:mod:`app.expense.service`) behind the P1H-2 ``internal_in_process`` adapter
contract with **zero external resource configuration** (no Nextcloud, no
upstream HTTP, no external credentials).

Supported operations:
* ``claim.create_and_submit`` -- create an expense claim draft, add one or more
  validated ``Decimal`` expense lines (verifying every category and optional
  cost center belongs to the caller's active company), and submit the claim;
* ``claim.read`` -- read a company-scoped expense claim summary after verifying
  caller RBAC permission (own claim or company/team reviewer).

Transaction boundary: flush-only (caller owns commit/rollback).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.organization import Company, Employee
from app.dispatch.contracts import (
    InProcessAdapterContext,
    InProcessAdapterExecutionError,
    InProcessAdapterSpec,
    InProcessExecutionResult,
)
from app.expense import service as expense_service
from app.expense.models import CostCenter, ExpenseCategory, ExpenseClaim, ExpenseLine
from app.expense.money import to_decimal
from app.identity.authorization import Principal, can_approve, has_permission

__all__ = [
    "INTERNAL_REIMBURSEMENT_ADAPTER_ID",
    "INTERNAL_REIMBURSEMENT_ADAPTER_VERSION",
    "INTERNAL_REIMBURSEMENT_OPERATIONS",
    "INTERNAL_REIMBURSEMENT_SPEC",
    "InternalReimbursementAdapterError",
    "execute_internal_reimbursement",
]

INTERNAL_REIMBURSEMENT_ADAPTER_ID = "internal.reimbursement"
INTERNAL_REIMBURSEMENT_ADAPTER_VERSION = "1.0.0"
INTERNAL_REIMBURSEMENT_OPERATIONS: frozenset[str] = frozenset(
    {"claim.create_and_submit", "claim.read"}
)

INTERNAL_REIMBURSEMENT_SPEC = InProcessAdapterSpec(
    adapter_id=INTERNAL_REIMBURSEMENT_ADAPTER_ID,
    version=INTERNAL_REIMBURSEMENT_ADAPTER_VERSION,
    operations=INTERNAL_REIMBURSEMENT_OPERATIONS,
    description=(
        "Internal in-process reimbursement adapter sample "
        "(zero external resource configuration)"
    ),
)

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_CREATE_AND_SUBMIT_ALLOWED_KEYS: frozenset[str] = frozenset({"currency", "lines"})
_CREATE_AND_SUBMIT_LINE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "expense_date",
        "category_id",
        "cost_center_id",
        "description",
        "amount",
        "tax_amount",
    }
)
_READ_ALLOWED_KEYS: frozenset[str] = frozenset({"claim_id"})


def _reject_unknown_keys(
    mapping: Mapping[str, Any], *, allowed: frozenset[str], scope: str
) -> None:
    unknown = sorted(str(k) for k in mapping if str(k) not in allowed)
    if unknown:
        raise InternalReimbursementAdapterError(
            "invalid_input",
            f"{scope} contains unsupported keys: {', '.join(unknown)}",
        )


class InternalReimbursementAdapterError(InProcessAdapterExecutionError):
    """Deterministic business or authorization error from the internal adapter."""


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _parse_iso_date(value: Any, *, field: str) -> date:
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        raise InternalReimbursementAdapterError(
            "invalid_input", f"{field} must be an ISO date string (YYYY-MM-DD)"
        )
    try:
        return date.fromisoformat(value.strip())
    except ValueError as exc:
        raise InternalReimbursementAdapterError(
            "invalid_input", f"{field} must be a valid ISO date"
        ) from exc


def _parse_money(value: Any, *, field: str) -> Decimal:
    if isinstance(value, (bool, float)):
        raise InternalReimbursementAdapterError(
            "invalid_input", f"{field} must be a fixed-precision decimal string or integer"
        )
    try:
        return to_decimal(value)
    except (TypeError, ValueError, InvalidOperation) as exc:
        raise InternalReimbursementAdapterError(
            "invalid_input", f"{field} is not a valid decimal amount"
        ) from exc


def _verify_active_actor(
    session: Session, *, company_id: int, employee_id: int
) -> Principal:
    company = session.get(Company, company_id, populate_existing=True)
    if company is None or company.status != "active":
        raise InternalReimbursementAdapterError(
            "company_inactive", "actor company is inactive or missing"
        )
    employee = session.get(Employee, employee_id, populate_existing=True)
    if (
        employee is None
        or employee.status != "active"
        or employee.company_id != company_id
    ):
        raise InternalReimbursementAdapterError(
            "employee_inactive_or_mismatch",
            "actor employee is inactive or does not belong to company",
        )
    return Principal(employee_id=employee.id, company_id=employee.company_id)


def _handle_create_and_submit(
    session: Session,
    principal: Principal,
    context: InProcessAdapterContext,
) -> InProcessExecutionResult:
    if not (
        has_permission(session, principal, "expense_claim", "create", "own")
        and has_permission(session, principal, "expense_claim", "submit", "own")
    ):
        raise InternalReimbursementAdapterError(
            "forbidden",
            "insufficient permission to create and submit expense claim",
        )
    payload = context.payload
    if not isinstance(payload, Mapping):
        raise InternalReimbursementAdapterError(
            "invalid_input", "payload must be an object"
        )
    _reject_unknown_keys(
        payload, allowed=_CREATE_AND_SUBMIT_ALLOWED_KEYS, scope="payload"
    )

    raw_currency = payload.get("currency", "CNY")
    if not isinstance(raw_currency, str) or not _CURRENCY_RE.fullmatch(
        raw_currency.strip()
    ):
        raise InternalReimbursementAdapterError(
            "invalid_input", "currency must be a 3-letter uppercase ISO code"
        )
    currency = raw_currency.strip()

    raw_lines = payload.get("lines")
    if (
        not isinstance(raw_lines, Sequence)
        or isinstance(raw_lines, (str, bytes))
        or len(raw_lines) < 1
        or len(raw_lines) > 50
    ):
        raise InternalReimbursementAdapterError(
            "invalid_input", "lines must contain between 1 and 50 items"
        )

    validated_lines: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_lines):
        if not isinstance(item, Mapping):
            raise InternalReimbursementAdapterError(
                "invalid_input", f"lines[{idx}] must be an object"
            )
        _reject_unknown_keys(
            item,
            allowed=_CREATE_AND_SUBMIT_LINE_ALLOWED_KEYS,
            scope=f"lines[{idx}]",
        )
        expense_date = _parse_iso_date(
            item.get("expense_date"), field=f"lines[{idx}].expense_date"
        )
        category_id = item.get("category_id")
        if not _is_positive_int(category_id):
            raise InternalReimbursementAdapterError(
                "invalid_input", f"lines[{idx}].category_id must be a positive integer"
            )
        category = session.get(ExpenseCategory, category_id, populate_existing=True)
        if (
            category is None
            or category.company_id != principal.company_id
            or category.status != "active"
        ):
            raise InternalReimbursementAdapterError(
                "category_not_available",
                f"lines[{idx}].category_id is not active in the caller's company",
            )

        cost_center_id = item.get("cost_center_id")
        if cost_center_id is not None:
            if not _is_positive_int(cost_center_id):
                raise InternalReimbursementAdapterError(
                    "invalid_input",
                    f"lines[{idx}].cost_center_id must be a positive integer",
                )
            cost_center = session.get(
                CostCenter, cost_center_id, populate_existing=True
            )
            if (
                cost_center is None
                or cost_center.company_id != principal.company_id
                or cost_center.status != "active"
            ):
                raise InternalReimbursementAdapterError(
                    "cost_center_not_available",
                    f"lines[{idx}].cost_center_id is not active in the caller's company",
                )

        description = item.get("description")
        if not isinstance(description, str) or not description.strip():
            raise InternalReimbursementAdapterError(
                "invalid_input", f"lines[{idx}].description is required"
            )
        amount = _parse_money(item.get("amount"), field=f"lines[{idx}].amount")
        tax_amount = (
            _parse_money(item["tax_amount"], field=f"lines[{idx}].tax_amount")
            if "tax_amount" in item and item["tax_amount"] is not None
            else Decimal("0.00")
        )
        validated_lines.append(
            {
                "expense_date": expense_date,
                "category_id": category_id,
                "description": description.strip(),
                "amount": amount,
                "tax_amount": tax_amount,
                "cost_center_id": cost_center_id,
            }
        )

    try:
        claim = expense_service.create_claim(
            session,
            principal,
            currency=currency,
            request_id=context.request_id,
        )
        for entry in validated_lines:
            expense_service.add_line(
                session,
                principal,
                claim.id,
                expense_date=entry["expense_date"],
                category_id=entry["category_id"],
                description=entry["description"],
                amount=entry["amount"],
                tax_amount=entry["tax_amount"],
                cost_center_id=entry["cost_center_id"],
                request_id=context.request_id,
            )
        claim = expense_service.submit(
            session,
            principal,
            claim.id,
            request_id=context.request_id,
        )
    except expense_service.AuthorizationDeniedError as exc:
        raise InternalReimbursementAdapterError(
            "forbidden", exc.reason
        ) from exc
    except expense_service.ExpenseServiceError as exc:
        raise InternalReimbursementAdapterError(
            "expense_validation_failed", str(exc)
        ) from exc

    return InProcessExecutionResult(
        result_ref=f"result_claim_{claim.id}",
        evidence_refs=(f"evidence:expense_claim:{claim.id}:submitted",),
        business_resource_ref=f"res_expense_claim_{claim.id}",
        business_state=claim.status,
        output={
            "claim_id": claim.id,
            "claim_no": claim.claim_no,
            "status": claim.status,
            "currency": claim.currency,
            "total_amount": str(claim.total_amount),
            "line_count": len(validated_lines),
        },
    )


def _handle_read(
    session: Session,
    principal: Principal,
    context: InProcessAdapterContext,
) -> InProcessExecutionResult:
    payload = context.payload
    if not isinstance(payload, Mapping):
        raise InternalReimbursementAdapterError(
            "invalid_input", "payload must be an object"
        )
    _reject_unknown_keys(payload, allowed=_READ_ALLOWED_KEYS, scope="payload")
    claim_id = payload.get("claim_id")
    if not _is_positive_int(claim_id):
        raise InternalReimbursementAdapterError(
            "invalid_input", "claim_id must be a positive integer"
        )
    claim = session.get(ExpenseClaim, claim_id, populate_existing=True)
    if claim is None:
        raise InternalReimbursementAdapterError("not_found", "expense claim not found")
    claim_owner = session.get(Employee, claim.employee_id, populate_existing=True)
    if claim_owner is None or claim_owner.company_id != principal.company_id:
        raise InternalReimbursementAdapterError("not_found", "expense claim not found")

    allowed = False
    if claim.employee_id == principal.employee_id:
        allowed = has_permission(session, principal, "expense_claim", "read", "own")
    elif can_approve(session, principal, claim.employee_id) or has_permission(
        session, principal, "expense_claim", "finance_review", "company"
    ):
        allowed = True
    if not allowed:
        raise InternalReimbursementAdapterError(
            "forbidden", "insufficient permission to read expense claim"
        )

    line_count = len(
        list(
            session.scalars(
                select(ExpenseLine.id).where(ExpenseLine.claim_id == claim.id)
            ).all()
        )
    )
    return InProcessExecutionResult(
        result_ref=f"result_claim_read_{claim.id}",
        evidence_refs=(f"evidence:expense_claim:{claim.id}:read",),
        business_resource_ref=f"res_expense_claim_{claim.id}",
        business_state=claim.status,
        output={
            "claim_id": claim.id,
            "claim_no": claim.claim_no,
            "status": claim.status,
            "currency": claim.currency,
            "total_amount": str(claim.total_amount),
            "line_count": line_count,
        },
    )


def execute_internal_reimbursement(
    session: Session, context: InProcessAdapterContext
) -> InProcessExecutionResult:
    """Dispatch an internal reimbursement adapter operation deterministically."""
    principal = _verify_active_actor(
        session, company_id=context.company_id, employee_id=context.employee_id
    )
    if context.operation == "claim.create_and_submit":
        return _handle_create_and_submit(session, principal, context)
    if context.operation == "claim.read":
        return _handle_read(session, principal, context)
    raise InternalReimbursementAdapterError(
        "unsupported_operation", f"unsupported operation: {context.operation}"
    )
