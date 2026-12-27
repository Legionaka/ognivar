"""Tenant-scoped aggregation for the reliability dashboard API."""

from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from app.models import (
    Incident,
    Service,
    ServiceCheck,
    ServiceLevelObjective,
    SLOAlertPolicy,
    SLOAlertState,
)
from app.schemas import (
    ReliabilityActiveIncidentOut,
    ReliabilityIncidentSummaryOut,
    ReliabilityOverviewOut,
    ReliabilityServiceSummaryOut,
    ReliabilitySLOAlertSummaryOut,
    ReliabilitySLOSummaryOut,
)

_PERCENTAGE_QUANTUM = Decimal("0.00001")
_ACTIVE_INCIDENT_PREVIEW_LIMIT = 10
_SLO_WINDOWS_DAYS = (7, 30, 90)


def build_reliability_overview(
    db: Session,
    organization_id: str,
    *,
    now: datetime | None = None,
) -> ReliabilityOverviewOut:
    """Build one timestamped, bounded dashboard overview for an organisation.

    Service and incident totals are tenant-filtered aggregates. SLO compliance
    is calculated from the same recorded-probe rules as the SLI endpoint, using
    at most three grouped queries (one per supported rolling window). The active
    incident preview is intentionally capped so the overview cannot return an
    unbounded incident history.
    """
    generated_at = now or datetime.now(UTC)
    if generated_at.tzinfo is None or generated_at.utcoffset() is None:
        raise ValueError("Reliability overview time must be timezone-aware")
    generated_at = generated_at.astimezone(UTC)
    seven_days_ago = generated_at - timedelta(days=7)

    service_row = db.execute(
        select(
            func.count(Service.id),
            func.coalesce(func.sum(case((Service.monitor_enabled.is_(True), 1), else_=0)), 0),
            func.coalesce(func.sum(case((Service.current_status == "up", 1), else_=0)), 0),
            func.coalesce(func.sum(case((Service.current_status == "down", 1), else_=0)), 0),
            func.coalesce(func.sum(case((Service.current_status == "unknown", 1), else_=0)), 0),
        ).where(Service.organization_id == organization_id)
    ).one()
    service_total, service_enabled, service_up, service_down, service_unknown = (
        int(value or 0) for value in service_row
    )

    incident_row = db.execute(
        select(
            func.coalesce(func.sum(case((Incident.status == "open", 1), else_=0)), 0),
            func.coalesce(func.sum(case((Incident.status == "acknowledged", 1), else_=0)), 0),
            func.coalesce(
                func.sum(
                    case(
                        (
                            and_(
                                Incident.status == "resolved",
                                Incident.resolved_at >= seven_days_ago,
                                Incident.resolved_at <= generated_at,
                            ),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        ).where(Incident.organization_id == organization_id)
    ).one()
    incident_open, incident_acknowledged, incident_resolved_recent = (
        int(value or 0) for value in incident_row
    )

    slo_total, slo_enabled, slo_disabled = db.execute(
        select(
            func.count(ServiceLevelObjective.id),
            func.coalesce(
                func.sum(case((ServiceLevelObjective.is_enabled.is_(True), 1), else_=0)), 0
            ),
            func.coalesce(
                func.sum(case((ServiceLevelObjective.is_enabled.is_(False), 1), else_=0)), 0
            ),
        ).where(ServiceLevelObjective.organization_id == organization_id)
    ).one()
    slo_enabled = int(slo_enabled or 0)
    slo_compliant = 0
    slo_breaching = 0
    slo_insufficient = 0

    for window_days in _SLO_WINDOWS_DAYS:
        window_start = generated_at - timedelta(days=window_days)
        is_good = or_(
            and_(
                ServiceLevelObjective.indicator_type == "availability",
                ServiceCheck.status == "up",
            ),
            and_(
                ServiceLevelObjective.indicator_type == "latency",
                ServiceCheck.status == "up",
                ServiceCheck.latency_ms.is_not(None),
                ServiceCheck.latency_ms >= 0,
                ServiceCheck.latency_ms <= ServiceLevelObjective.latency_threshold_ms,
            ),
        )
        rows = db.execute(
            select(
                ServiceLevelObjective.target_percentage,
                func.count(ServiceCheck.id),
                func.coalesce(func.sum(case((is_good, 1), else_=0)), 0),
            )
            .select_from(ServiceLevelObjective)
            .outerjoin(
                ServiceCheck,
                and_(
                    ServiceCheck.service_id == ServiceLevelObjective.service_id,
                    ServiceCheck.created_at >= window_start,
                    ServiceCheck.created_at <= generated_at,
                ),
            )
            .where(
                ServiceLevelObjective.organization_id == organization_id,
                ServiceLevelObjective.is_enabled.is_(True),
                ServiceLevelObjective.window_days == window_days,
            )
            .group_by(ServiceLevelObjective.id, ServiceLevelObjective.target_percentage)
        ).all()
        for target, total_checks, good_checks in rows:
            total_checks = int(total_checks or 0)
            good_checks = int(good_checks or 0)
            if total_checks == 0:
                slo_insufficient += 1
                continue
            percentage = (
                Decimal(good_checks) * Decimal("100") / Decimal(total_checks)
            ).quantize(_PERCENTAGE_QUANTUM, rounding=ROUND_HALF_UP)
            if percentage >= target:
                slo_compliant += 1
            else:
                slo_breaching += 1

    alert_row = db.execute(
        select(
            func.count(SLOAlertState.id),
            func.coalesce(
                func.sum(case((SLOAlertPolicy.severity == "warning", 1), else_=0)), 0
            ),
            func.coalesce(
                func.sum(case((SLOAlertPolicy.severity == "critical", 1), else_=0)), 0
            ),
        )
        .select_from(SLOAlertState)
        .join(SLOAlertPolicy, SLOAlertPolicy.id == SLOAlertState.policy_id)
        .join(
            ServiceLevelObjective,
            and_(
                ServiceLevelObjective.id == SLOAlertPolicy.slo_id,
                ServiceLevelObjective.organization_id == SLOAlertPolicy.organization_id,
            ),
        )
        .where(
            SLOAlertPolicy.organization_id == organization_id,
            SLOAlertPolicy.is_enabled.is_(True),
            ServiceLevelObjective.is_enabled.is_(True),
            SLOAlertState.status == "firing",
        )
    ).one()
    alert_firing, alert_warning, alert_critical = (int(value or 0) for value in alert_row)

    active_incident_rows = db.execute(
        select(Incident, Service.name)
        .join(Service, Service.id == Incident.service_id)
        .where(
            Incident.organization_id == organization_id,
            Service.organization_id == organization_id,
            Incident.status.in_(("open", "acknowledged")),
        )
        .order_by(Incident.started_at.desc(), Incident.id)
        .limit(_ACTIVE_INCIDENT_PREVIEW_LIMIT)
    ).all()

    return ReliabilityOverviewOut(
        generated_at=generated_at,
        services=ReliabilityServiceSummaryOut(
            total=service_total,
            enabled=service_enabled,
            disabled=service_total - service_enabled,
            up=service_up,
            down=service_down,
            unknown=service_unknown,
        ),
        incidents=ReliabilityIncidentSummaryOut(
            open=incident_open,
            acknowledged=incident_acknowledged,
            active_total=incident_open + incident_acknowledged,
            resolved_last_7_days=incident_resolved_recent,
        ),
        slos=ReliabilitySLOSummaryOut(
            total=int(slo_total or 0),
            enabled=slo_enabled,
            disabled=int(slo_disabled or 0),
            meeting_target=slo_compliant,
            breaching_target=slo_breaching,
            insufficient_data=slo_insufficient,
        ),
        slo_alerts=ReliabilitySLOAlertSummaryOut(
            firing=alert_firing,
            warning=alert_warning,
            critical=alert_critical,
        ),
        active_incidents=[
            ReliabilityActiveIncidentOut(
                id=incident.id,
                service_id=incident.service_id,
                service_name=service_name,
                status=incident.status,
                failure_count=incident.failure_count,
                started_at=incident.started_at,
                last_failure_at=incident.last_failure_at,
                acknowledged_at=incident.acknowledged_at,
            )
            for incident, service_name in active_incident_rows
        ],
    )
