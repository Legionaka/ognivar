"""Calculate remaining error budgets from probe-based SLI observations."""

from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy.orm import Session

from app.models import ServiceLevelObjective
from app.sli import SLIStatus, calculate_sli

_PERCENTAGE_QUANTUM = Decimal("0.00001")
_HUNDRED = Decimal("100")


@dataclass(frozen=True, slots=True)
class ErrorBudgetResult:
    """An on-demand error-budget calculation for one persisted objective."""

    objective_id: str
    indicator_type: str
    window_start: datetime
    window_end: datetime
    total_checks: int
    good_checks: int
    bad_checks: int
    sli_percentage: Decimal | None
    target_percentage: Decimal
    allowed_bad_checks: Decimal | None
    consumed_bad_checks: int
    remaining_bad_checks: Decimal | None
    budget_remaining_percentage: Decimal | None
    status: SLIStatus


def calculate_error_budget(
    db: Session,
    objective: ServiceLevelObjective,
    *,
    now: datetime | None = None,
) -> ErrorBudgetResult:
    """Calculate remaining budget from the objective's rolling probe window.

    The error allowance is the number of bad observations permitted by the
    target: total observations multiplied by (100 - target) / 100. The
    remaining budget may be negative when the objective has overspent its
    allowance. An empty SLI window remains insufficient data, not a full
    error budget.
    """
    sli = calculate_sli(db, objective, now=now)

    if sli.status == "insufficient_data":
        return ErrorBudgetResult(
            objective_id=sli.objective_id,
            indicator_type=sli.indicator_type,
            window_start=sli.window_start,
            window_end=sli.window_end,
            total_checks=sli.total_checks,
            good_checks=sli.good_checks,
            bad_checks=0,
            sli_percentage=None,
            target_percentage=sli.target_percentage,
            allowed_bad_checks=None,
            consumed_bad_checks=0,
            remaining_bad_checks=None,
            budget_remaining_percentage=None,
            status=sli.status,
        )

    bad_checks = sli.total_checks - sli.good_checks
    allowed_bad_checks = (
        Decimal(sli.total_checks) * (_HUNDRED - sli.target_percentage) / _HUNDRED
    )
    remaining_bad_checks = allowed_bad_checks - Decimal(bad_checks)
    remaining_percentage = (
        remaining_bad_checks / allowed_bad_checks * _HUNDRED
    ).quantize(_PERCENTAGE_QUANTUM, rounding=ROUND_HALF_UP)

    return ErrorBudgetResult(
        objective_id=sli.objective_id,
        indicator_type=sli.indicator_type,
        window_start=sli.window_start,
        window_end=sli.window_end,
        total_checks=sli.total_checks,
        good_checks=sli.good_checks,
        bad_checks=bad_checks,
        sli_percentage=sli.sli_percentage,
        target_percentage=sli.target_percentage,
        allowed_bad_checks=allowed_bad_checks,
        consumed_bad_checks=bad_checks,
        remaining_bad_checks=remaining_bad_checks,
        budget_remaining_percentage=remaining_percentage,
        status=sli.status,
    )
