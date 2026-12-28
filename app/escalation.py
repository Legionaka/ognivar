"""On-call rotation resolution and durable incident escalation lifecycle."""

import math
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.metrics import active_worker_metrics
from app.models import (
    AuditEvent,
    Incident,
    IncidentEscalation,
    IncidentEscalationPolicy,
    IncidentEvent,
    OnCallSchedule,
    OnCallScheduleMember,
    OrganizationMembership,
    Service,
    User,
)
from app.notifications import enqueue_incident_event


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def current_on_call_member(
    session: Session,
    schedule: OnCallSchedule,
    observed_at: datetime,
) -> dict | None:
    """Resolve the member whose fixed-duration rotation currently covers observed_at."""
    if not schedule.enabled:
        return None

    members = list(
        session.execute(
            select(OnCallScheduleMember, User)
            .join(
                OrganizationMembership,
                and_(
                    OrganizationMembership.organization_id == OnCallScheduleMember.organization_id,
                    OrganizationMembership.user_id == OnCallScheduleMember.user_id,
                    OrganizationMembership.role.in_(("owner", "admin", "member")),
                ),
            )
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OnCallScheduleMember.organization_id == schedule.organization_id,
                OnCallScheduleMember.schedule_id == schedule.id,
                User.disabled_at.is_(None),
            )
            .order_by(OnCallScheduleMember.position, OnCallScheduleMember.id)
        )
    )
    if not members:
        return None

    anchor = _utc(schedule.rotation_starts_at)
    observed_at = _utc(observed_at)
    if observed_at < anchor:
        return None
    interval = schedule.rotation_interval_seconds
    elapsed = (observed_at - anchor).total_seconds()
    rotation_number = max(0, math.floor(elapsed / interval))
    position = rotation_number % len(members)
    rotation_started_at = anchor + timedelta(seconds=rotation_number * interval)
    rotation_ends_at = rotation_started_at + timedelta(seconds=interval)
    member, user = members[position]
    return {
        "user_id": user.id,
        "display_name": user.display_name,
        "position": member.position,
        "rotation_started_at": rotation_started_at,
        "rotation_ends_at": rotation_ends_at,
    }


def start_incident_escalation(
    session: Session,
    incident: Incident,
    occurred_at: datetime,
) -> IncidentEscalation | None:
    """Create the per-incident escalation cursor in the incident-open transaction."""
    policy = session.scalar(
        select(IncidentEscalationPolicy)
        .where(
            IncidentEscalationPolicy.organization_id == incident.organization_id,
            IncidentEscalationPolicy.service_id == incident.service_id,
            IncidentEscalationPolicy.enabled.is_(True),
        )
        .options(selectinload(IncidentEscalationPolicy.steps))
    )
    if policy is None or not policy.steps:
        return None

    existing = session.scalar(
        select(IncidentEscalation.id).where(IncidentEscalation.incident_id == incident.id)
    )
    if existing is not None:
        return session.get(IncidentEscalation, existing)

    first_step = min(policy.steps, key=lambda item: item.step_number)
    if first_step.step_number != 1:
        return None

    occurred_at = _utc(occurred_at)
    escalation = IncidentEscalation(
        organization_id=incident.organization_id,
        incident_id=incident.id,
        policy_id=policy.id,
        status="active",
        current_step_number=1,
        next_escalation_at=occurred_at + timedelta(seconds=first_step.delay_seconds),
        created_at=occurred_at,
        updated_at=occurred_at,
    )
    session.add(escalation)
    session.flush()
    session.add(
        IncidentEvent(
            organization_id=incident.organization_id,
            incident_id=incident.id,
            event_type="escalation_started",
            message="Incident escalation schedule started.",
            details={
                "policy_id": policy.id,
                "policy_name": policy.name,
                "first_step": 1,
                "first_delay_seconds": first_step.delay_seconds,
                "next_escalation_at": escalation.next_escalation_at.isoformat(),
            },
            created_at=occurred_at,
        )
    )
    session.add(
        AuditEvent(
            organization_id=incident.organization_id,
            action="incident.escalation_started",
            target_type="incident",
            target_id=incident.id,
            details={"policy_id": policy.id, "policy_name": policy.name},
            created_at=occurred_at,
        )
    )
    return escalation


def cancel_incident_escalation(
    session: Session,
    incident: Incident,
    occurred_at: datetime,
    reason: str,
) -> bool:
    """Stop a pending escalation when the incident is acknowledged, resolved or disabled."""
    escalation = session.scalar(
        select(IncidentEscalation)
        .where(
            IncidentEscalation.incident_id == incident.id,
            IncidentEscalation.organization_id == incident.organization_id,
        )
        .with_for_update()
    )
    if escalation is None or escalation.status != "active":
        return False

    occurred_at = _utc(occurred_at)
    escalation.status = "cancelled"
    escalation.next_escalation_at = None
    escalation.cancelled_at = occurred_at
    escalation.cancellation_reason = reason
    escalation.updated_at = occurred_at
    session.add(
        IncidentEvent(
            organization_id=incident.organization_id,
            incident_id=incident.id,
            event_type="escalation_cancelled",
            message="Pending incident escalation was cancelled.",
            details={"reason": reason, "current_step_number": escalation.current_step_number},
            created_at=occurred_at,
        )
    )
    session.add(
        AuditEvent(
            organization_id=incident.organization_id,
            action="incident.escalation_cancelled",
            target_type="incident",
            target_id=incident.id,
            details={"reason": reason, "current_step_number": escalation.current_step_number},
            created_at=occurred_at,
        )
    )
    return True


def process_one_escalation(
    session_factory: sessionmaker,
    *,
    batch_size: int = 25,
) -> bool:
    """Process one due escalation stage, locking incident before its escalation cursor."""
    now = datetime.now(UTC)
    with session_factory() as session:
        due_ids = list(
            session.scalars(
                select(IncidentEscalation.id)
                .where(
                    IncidentEscalation.status == "active",
                    IncidentEscalation.next_escalation_at <= now,
                )
                .order_by(IncidentEscalation.next_escalation_at, IncidentEscalation.id)
                .limit(batch_size)
            )
        )

    for escalation_id in due_ids:
        with session_factory() as session:
            incident_id = session.scalar(
                select(IncidentEscalation.incident_id).where(IncidentEscalation.id == escalation_id)
            )
            if incident_id is None:
                continue

            incident = session.scalar(
                select(Incident).where(Incident.id == incident_id).with_for_update()
            )
            if incident is None:
                continue

            escalation = session.scalar(
                select(IncidentEscalation)
                .where(
                    IncidentEscalation.id == escalation_id,
                    IncidentEscalation.incident_id == incident.id,
                )
                .with_for_update()
            )
            if (
                escalation is None
                or escalation.status != "active"
                or escalation.next_escalation_at is None
                or _utc(escalation.next_escalation_at) > now
            ):
                continue

            if incident.status != "open":
                reason = (
                    "incident_acknowledged"
                    if incident.status == "acknowledged"
                    else "incident_resolved"
                )
                cancel_incident_escalation(session, incident, now, reason)
                session.commit()
                active_worker_metrics.get().record_job("escalation", "cancelled")
                return True

            policy = session.scalar(
                select(IncidentEscalationPolicy)
                .where(
                    IncidentEscalationPolicy.id == escalation.policy_id,
                    IncidentEscalationPolicy.organization_id == incident.organization_id,
                )
                .options(selectinload(IncidentEscalationPolicy.steps))
            )
            if policy is None or not policy.enabled:
                cancel_incident_escalation(session, incident, now, "policy_disabled")
                session.commit()
                active_worker_metrics.get().record_job("escalation", "cancelled")
                return True

            step = next(
                (
                    item
                    for item in policy.steps
                    if item.step_number == escalation.current_step_number
                ),
                None,
            )
            if step is None:
                escalation.status = "completed"
                escalation.next_escalation_at = None
                escalation.completed_at = now
                escalation.updated_at = now
                session.add(
                    IncidentEvent(
                        organization_id=incident.organization_id,
                        incident_id=incident.id,
                        event_type="escalation_completed",
                        message="Incident escalation policy completed.",
                        details={"policy_id": policy.id},
                        created_at=now,
                    )
                )
                session.commit()
                active_worker_metrics.get().record_job("escalation", "success")
                return True

            schedule = session.scalar(
                select(OnCallSchedule).where(
                    OnCallSchedule.id == step.schedule_id,
                    OnCallSchedule.organization_id == incident.organization_id,
                )
            )
            current_member = (
                current_on_call_member(session, schedule, now) if schedule is not None else None
            )
            service = session.get(Service, incident.service_id)
            service_name = service.name if service is not None else "Unknown service"
            assignment = {
                "step_number": step.step_number,
                "policy_id": policy.id,
                "policy_name": policy.name,
                "schedule_id": schedule.id if schedule is not None else step.schedule_id,
                "schedule_name": schedule.name if schedule is not None else None,
                "on_call": (
                    {
                        "user_id": current_member["user_id"],
                        "display_name": current_member["display_name"],
                    }
                    if current_member is not None
                    else None
                ),
                "assignment_status": "assigned" if current_member is not None else "unassigned",
            }
            message = (
                f"Incident escalated to {current_member['display_name']}."
                if current_member is not None
                else "Incident escalation step ran without an available on-call member."
            )
            session.add(
                IncidentEvent(
                    organization_id=incident.organization_id,
                    incident_id=incident.id,
                    event_type="escalated",
                    message=message,
                    details=assignment,
                    created_at=now,
                )
            )
            enqueue_incident_event(
                session,
                incident,
                service_name,
                "incident.escalated",
                now,
                context={"escalation": assignment},
                idempotency_suffix=f"step-{step.step_number}",
            )
            session.add(
                AuditEvent(
                    organization_id=incident.organization_id,
                    action="incident.escalated",
                    target_type="incident",
                    target_id=incident.id,
                    details=assignment,
                    created_at=now,
                )
            )

            next_step = next(
                (
                    item
                    for item in policy.steps
                    if item.step_number == escalation.current_step_number + 1
                ),
                None,
            )
            escalation.last_escalated_at = now
            if next_step is None:
                escalation.status = "completed"
                escalation.next_escalation_at = None
                escalation.completed_at = now
                session.add(
                    IncidentEvent(
                        organization_id=incident.organization_id,
                        incident_id=incident.id,
                        event_type="escalation_completed",
                        message="All configured incident escalation steps have run.",
                        details={"policy_id": policy.id, "last_step": step.step_number},
                        created_at=now,
                    )
                )
                session.add(
                    AuditEvent(
                        organization_id=incident.organization_id,
                        action="incident.escalation_completed",
                        target_type="incident",
                        target_id=incident.id,
                        details={"policy_id": policy.id, "last_step": step.step_number},
                        created_at=now,
                    )
                )
            else:
                escalation.current_step_number = next_step.step_number
                escalation.next_escalation_at = now + timedelta(seconds=next_step.delay_seconds)
            escalation.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("escalation", "success")
            return True

    return False
