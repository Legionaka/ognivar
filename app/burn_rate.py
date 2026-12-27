"""Calculate multi-window SLO error-budget burn rates from probe history."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Literal

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from app.models import ServiceCheck, ServiceLevelObjective

BurnRateStatus = Literal["calculated", "insufficient_data", "zero_budget"]
_PERCENTAGE_QUANTUM = Decimal("0.00001")
_BURN_RATE_QUANTUM = Decimal("0.00001")
_HUNDRED = Decimal("100")

DEFAULT_BURN_RATE_WINDOWS = (
    timedelta(hours=1),
    timedelta(hours=6),
    timedelta(hours=24),
    timedelta(days=3),
)


@dataclass(frozen=True, slots=True)
class BurnRateWindowResult:
    """Burn-rate calculation for one rolling evaluation window."""

    window: timedelta
    window_start: datetime
    window_end: datetime
    total_checks: int
    good_checks: int
    bad_checks: int
    error_rate_percentage: Decimal | None
    allowed_error_rate_percentage: Decimal
    burn_rate: Decimal | None
    status: BurnRateStatus


@dataclass(frozen=True, slots=True)
class BurnRateResult:
    """Multi-window burn-rate evaluation for one persisted objective."""

    objective_id: str
    indicator_type: str
    target_percentage: Decimal
    evaluated_at: datetime
    windows: tuple[BurnRateWindowResult, ...]


def calculate_burn_rate(
    db: Session,
    objective: ServiceLevelObjective,
    *,
    windows: Sequence[timedelta] = DEFAULT_BURN_RATE_WINDOWS,
    now: datetime | None = None,
) -> BurnRateResult:
    """Calculate observed error rate divided by the SLO's allowed error rate.

    Each window is evaluated independently against the same SLO target. Only
    recorded probes count as observations; missed probes are not synthesized.
    A zero-observation window is insufficient data. A zero allowed error rate
    has no finite burn-rate ratio and is reported explicitly as zero_budget.
    """
    evaluated_at = now or datetime.now(UTC)
    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() is None:
        raise ValueError("Burn-rate calculation time must be timezone-aware")
    evaluated_at = evaluated_at.astimezone(UTC)

    if objective.window_days not in (7, 30, 90):
        raise ValueError("Unsupported SLO window")
    if objective.indicator_type not in ("availability", "latency"):
        raise ValueError("Unsupported SLO indicator")
    if objective.indicator_type == "latency" and (
        objective.latency_threshold_ms is None or objective.latency_threshold_ms <= 0
    ):
        raise ValueError("Latency objectives require a positive threshold")

    target = Decimal(objective.target_percentage)
    if target <= 0 or target > _HUNDRED:
        raise ValueError("SLO target must be greater than 0 and no greater than 100")

    requested_windows = tuple(windows)
    if not requested_windows:
        raise ValueError("At least one burn-rate window is required")
    if any(
        not isinstance(window, timedelta) or window <= timedelta(0)
        for window in requested_windows
    ):
        raise ValueError("Burn-rate windows must be positive timedeltas")
    if len(set(requested_windows)) != len(requested_windows):
        raise ValueError("Burn-rate windows must be unique")
    if any(window > timedelta(days=objective.window_days) for window in requested_windows):
        raise ValueError("Burn-rate windows cannot exceed the SLO window")

    if objective.indicator_type == "availability":
        is_good = ServiceCheck.status == "up"
    else:
        threshold = objective.latency_threshold_ms
        is_good = and_(
            ServiceCheck.status == "up",
            ServiceCheck.latency_ms.is_not(None),
            ServiceCheck.latency_ms >= 0,
            ServiceCheck.latency_ms <= threshold,
        )

    starts = tuple(evaluated_at - window for window in requested_windows)
    earliest_start = min(starts)
    aggregate_columns = []
    for index, start in enumerate(starts):
        in_window = ServiceCheck.created_at >= start
        aggregate_columns.extend(
            (
                func.coalesce(func.sum(case((in_window, 1), else_=0)), 0).label(
                    f"total_{index}"
                ),
                func.coalesce(
                    func.sum(case((and_(in_window, is_good), 1), else_=0)), 0
                ).label(f"good_{index}"),
            )
        )

    aggregate = db.execute(
        select(*aggregate_columns).where(
            ServiceCheck.service_id == objective.service_id,
            ServiceCheck.created_at >= earliest_start,
            ServiceCheck.created_at <= evaluated_at,
        )
    ).one()

    allowed_error_rate = _HUNDRED - target
    results = []
    for index, (window, start) in enumerate(zip(requested_windows, starts, strict=True)):
        total_checks = int(aggregate[index * 2])
        good_checks = int(aggregate[index * 2 + 1])
        bad_checks = total_checks - good_checks

        if total_checks == 0:
            status: BurnRateStatus = "insufficient_data"
            error_rate = None
            burn_rate = None
        elif allowed_error_rate == 0:
            status = "zero_budget"
            error_rate = (Decimal(bad_checks) * _HUNDRED / Decimal(total_checks)).quantize(
                _PERCENTAGE_QUANTUM, rounding=ROUND_HALF_UP
            )
            burn_rate = None
        else:
            status = "calculated"
            error_rate = (
                Decimal(bad_checks) * _HUNDRED / Decimal(total_checks)
            ).quantize(_PERCENTAGE_QUANTUM, rounding=ROUND_HALF_UP)
            burn_rate = (error_rate / allowed_error_rate).quantize(
                _BURN_RATE_QUANTUM, rounding=ROUND_HALF_UP
            )

        results.append(
            BurnRateWindowResult(
                window=window,
                window_start=start,
                window_end=evaluated_at,
                total_checks=total_checks,
                good_checks=good_checks,
                bad_checks=bad_checks,
                error_rate_percentage=error_rate,
                allowed_error_rate_percentage=allowed_error_rate,
                burn_rate=burn_rate,
                status=status,
            )
        )

    return BurnRateResult(
        objective_id=objective.id,
        indicator_type=objective.indicator_type,
        target_percentage=target,
        evaluated_at=evaluated_at,
        windows=tuple(results),
    )
