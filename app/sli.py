"""Calculate probe-based service-level indicators from historical checks."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from typing import Literal

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from app.models import ServiceCheck, ServiceLevelObjective

SLIStatus = Literal["calculated", "insufficient_data"]
_PERCENTAGE_QUANTUM = Decimal("0.00001")


@dataclass(frozen=True, slots=True)
class SLIResult:
    """A point-in-time SLI calculation for one persisted objective."""

    objective_id: str
    indicator_type: str
    window_start: datetime
    window_end: datetime
    total_checks: int
    good_checks: int
    sli_percentage: Decimal | None
    target_percentage: Decimal
    status: SLIStatus
    meets_target: bool | None


def calculate_sli(
    db: Session,
    objective: ServiceLevelObjective,
    *,
    now: datetime | None = None,
) -> SLIResult:
    """Calculate an objective's SLI over its rolling window.

    Only recorded probes are observations: missing or missed probes are not
    synthesized as downtime. An empty window is explicitly insufficient data.
    Counts are aggregated in the database to avoid loading unbounded history.
    """
    window_end = now or datetime.now(UTC)
    if window_end.tzinfo is None or window_end.utcoffset() is None:
        raise ValueError("SLI calculation time must be timezone-aware")
    window_end = window_end.astimezone(UTC)

    if objective.window_days not in (7, 30, 90):
        raise ValueError("Unsupported SLO window")
    if objective.indicator_type not in ("availability", "latency"):
        raise ValueError("Unsupported SLO indicator")
    if objective.indicator_type == "latency" and (
        objective.latency_threshold_ms is None or objective.latency_threshold_ms <= 0
    ):
        raise ValueError("Latency objectives require a positive threshold")

    window_start = window_end - timedelta(days=objective.window_days)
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

    total_checks, good_checks = db.execute(
        select(
            func.count(ServiceCheck.id),
            func.coalesce(func.sum(case((is_good, 1), else_=0)), 0),
        ).where(
            ServiceCheck.service_id == objective.service_id,
            ServiceCheck.created_at >= window_start,
            ServiceCheck.created_at <= window_end,
        )
    ).one()
    total_checks = int(total_checks)
    good_checks = int(good_checks)

    if total_checks == 0:
        return SLIResult(
            objective_id=objective.id,
            indicator_type=objective.indicator_type,
            window_start=window_start,
            window_end=window_end,
            total_checks=0,
            good_checks=0,
            sli_percentage=None,
            target_percentage=objective.target_percentage,
            status="insufficient_data",
            meets_target=None,
        )

    percentage = (
        Decimal(good_checks) * Decimal("100") / Decimal(total_checks)
    ).quantize(_PERCENTAGE_QUANTUM, rounding=ROUND_HALF_UP)
    return SLIResult(
        objective_id=objective.id,
        indicator_type=objective.indicator_type,
        window_start=window_start,
        window_end=window_end,
        total_checks=total_checks,
        good_checks=good_checks,
        sli_percentage=percentage,
        target_percentage=objective.target_percentage,
        status="calculated",
        meets_target=percentage >= objective.target_percentage,
    )
