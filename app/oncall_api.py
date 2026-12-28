"""Tenant-scoped on-call schedule and incident escalation policy APIs."""

# FastAPI dependency defaults use Depends(...) as the standard injection pattern.
# This file intentionally follows the same convention as the main API router.
# ruff: noqa: B008

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.auth import Principal, require_scope
from app.database import get_session
from app.escalation import cancel_incident_escalation, current_on_call_member
from app.identity import record_audit_event
from app.models import (
    Incident,
    IncidentEscalation,
    IncidentEscalationPolicy,
    IncidentEscalationStep,
    OnCallSchedule,
    OnCallScheduleMember,
    OrganizationMembership,
    Service,
    User,
)
from app.schemas import (
    IncidentEscalationPolicyCreate,
    IncidentEscalationPolicyOut,
    IncidentEscalationPolicyUpdate,
    OnCallCurrentUserOut,
    OnCallScheduleCreate,
    OnCallScheduleMemberOut,
    OnCallScheduleOut,
    OnCallScheduleUpdate,
)

router = APIRouter()


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _require_aware(value: datetime | None) -> None:
    if value is not None and value.tzinfo is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Rotation timestamps must include a timezone",
        )


def _validate_schedule_users(
    db: Session,
    organization_id: str,
    user_ids: list[str],
) -> None:
    eligible_ids = set(
        db.scalars(
            select(OrganizationMembership.user_id)
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.user_id.in_(user_ids),
                OrganizationMembership.role.in_(("owner", "admin", "member")),
                User.disabled_at.is_(None),
            )
        )
    )
    if eligible_ids != set(user_ids):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                "Every on-call member must be an active Owner, Admin or Member "
                "of this organisation"
            ),
        )


def _schedule_response(
    db: Session,
    schedule: OnCallSchedule,
) -> OnCallScheduleOut:
    rows = list(
        db.execute(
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
    members = [
        OnCallScheduleMemberOut(
            user_id=user.id,
            display_name=user.display_name,
            position=member.position,
        )
        for member, user in rows
    ]
    current = current_on_call_member(db, schedule, datetime.now(UTC))
    current_out = OnCallCurrentUserOut(**current) if current is not None else None
    return OnCallScheduleOut(
        id=schedule.id,
        name=schedule.name,
        rotation_interval_seconds=schedule.rotation_interval_seconds,
        rotation_starts_at=_utc(schedule.rotation_starts_at),
        enabled=schedule.enabled,
        members=members,
        current_on_call=current_out,
        created_at=_utc(schedule.created_at),
        updated_at=_utc(schedule.updated_at),
    )


def _load_schedule(
    db: Session,
    schedule_id: str,
    organization_id: str,
    *,
    for_update: bool = False,
) -> OnCallSchedule:
    statement = (
        select(OnCallSchedule)
        .where(
            OnCallSchedule.id == schedule_id,
            OnCallSchedule.organization_id == organization_id,
        )
        .options(selectinload(OnCallSchedule.members))
    )
    if for_update:
        statement = statement.with_for_update()
    schedule = db.scalar(statement)
    if schedule is None:
        raise HTTPException(status_code=404, detail="On-call schedule not found")
    return schedule


def _ensure_schedule_not_in_enabled_policy(db: Session, schedule_id: str) -> None:
    referenced = db.scalar(
        select(IncidentEscalationStep.id)
        .join(
            IncidentEscalationPolicy,
            IncidentEscalationPolicy.id == IncidentEscalationStep.policy_id,
        )
        .where(
            IncidentEscalationStep.schedule_id == schedule_id,
            IncidentEscalationPolicy.enabled.is_(True),
        )
        .limit(1)
    )
    if referenced is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Disable the service escalation policies using this schedule "
                "before disabling it"
            ),
        )


@router.post(
    "/api/v1/on-call/schedules",
    response_model=OnCallScheduleOut,
    status_code=status.HTTP_201_CREATED,
    tags=["on-call"],
)
def create_on_call_schedule(
    payload: OnCallScheduleCreate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:manage")),
) -> OnCallScheduleOut:
    _validate_schedule_users(db, principal.organization_id, payload.member_user_ids)
    _require_aware(payload.rotation_starts_at)
    now = datetime.now(UTC)
    schedule = OnCallSchedule(
        organization_id=principal.organization_id,
        name=payload.name,
        rotation_interval_seconds=payload.rotation_interval_seconds,
        rotation_starts_at=_utc(payload.rotation_starts_at or now),
        enabled=True,
        created_at=now,
        updated_at=now,
    )
    db.add(schedule)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An on-call schedule with this name already exists",
        ) from exc
    for position, user_id in enumerate(payload.member_user_ids):
        db.add(
            OnCallScheduleMember(
                organization_id=principal.organization_id,
                schedule_id=schedule.id,
                user_id=user_id,
                position=position,
                created_at=now,
            )
        )
    record_audit_event(
        db,
        principal.organization_id,
        "oncall.schedule_created",
        "on_call_schedule",
        schedule.id,
        principal=principal,
        details={
            "name": schedule.name,
            "rotation_interval_seconds": schedule.rotation_interval_seconds,
            "member_count": len(payload.member_user_ids),
        },
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An on-call schedule with this name already exists",
        ) from exc
    schedule = _load_schedule(db, schedule.id, principal.organization_id)
    return _schedule_response(db, schedule)


@router.get(
    "/api/v1/on-call/schedules",
    response_model=list[OnCallScheduleOut],
    tags=["on-call"],
)
def list_on_call_schedules(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:read")),
) -> list[OnCallScheduleOut]:
    schedules = list(
        db.scalars(
            select(OnCallSchedule)
            .where(OnCallSchedule.organization_id == principal.organization_id)
            .order_by(OnCallSchedule.name, OnCallSchedule.id)
            .limit(limit)
        )
    )
    return [_schedule_response(db, schedule) for schedule in schedules]


@router.get(
    "/api/v1/on-call/schedules/{schedule_id}",
    response_model=OnCallScheduleOut,
    tags=["on-call"],
)
def get_on_call_schedule(
    schedule_id: str,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:read")),
) -> OnCallScheduleOut:
    schedule = _load_schedule(db, schedule_id, principal.organization_id)
    return _schedule_response(db, schedule)


@router.patch(
    "/api/v1/on-call/schedules/{schedule_id}",
    response_model=OnCallScheduleOut,
    tags=["on-call"],
)
def update_on_call_schedule(
    schedule_id: str,
    payload: OnCallScheduleUpdate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:manage")),
) -> OnCallScheduleOut:
    schedule = _load_schedule(db, schedule_id, principal.organization_id, for_update=True)
    changes = payload.model_dump(exclude_unset=True)
    _require_aware(changes.get("rotation_starts_at"))
    if changes.get("enabled") is False and schedule.enabled:
        _ensure_schedule_not_in_enabled_policy(db, schedule.id)
    member_ids = changes.pop("member_user_ids", None)
    for field, value in changes.items():
        if field == "rotation_starts_at":
            value = _utc(value)
        setattr(schedule, field, value)
    if member_ids is not None:
        _validate_schedule_users(db, principal.organization_id, member_ids)
        schedule.members.clear()
        db.flush()
        now = datetime.now(UTC)
        schedule.members.extend(
            OnCallScheduleMember(
                organization_id=principal.organization_id,
                schedule_id=schedule.id,
                user_id=user_id,
                position=position,
                created_at=now,
            )
            for position, user_id in enumerate(member_ids)
        )
    schedule.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        principal.organization_id,
        "oncall.schedule_updated",
        "on_call_schedule",
        schedule.id,
        principal=principal,
        details={"changed_fields": sorted(payload.model_fields_set)},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The on-call schedule update conflicts with an existing schedule",
        ) from exc
    schedule = _load_schedule(db, schedule_id, principal.organization_id)
    return _schedule_response(db, schedule)


@router.delete(
    "/api/v1/on-call/schedules/{schedule_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["on-call"],
)
def disable_on_call_schedule(
    schedule_id: str,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:manage")),
) -> None:
    schedule = _load_schedule(db, schedule_id, principal.organization_id, for_update=True)
    _ensure_schedule_not_in_enabled_policy(db, schedule.id)
    schedule.enabled = False
    schedule.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        principal.organization_id,
        "oncall.schedule_disabled",
        "on_call_schedule",
        schedule.id,
        principal=principal,
        details={"name": schedule.name},
    )
    db.commit()


def _validate_escalation_schedules(
    db: Session,
    organization_id: str,
    schedule_ids: list[str],
) -> None:
    schedules = list(
        db.scalars(
            select(OnCallSchedule)
            .where(
                OnCallSchedule.organization_id == organization_id,
                OnCallSchedule.id.in_(schedule_ids),
                OnCallSchedule.enabled.is_(True),
            )
        )
    )
    if len(schedules) != len(set(schedule_ids)):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Every escalation step must reference an enabled schedule in this organisation",
        )
    for schedule in schedules:
        valid_member_id = db.scalar(
            select(OnCallScheduleMember.id)
            .join(
                OrganizationMembership,
                and_(
                    OrganizationMembership.organization_id
                    == OnCallScheduleMember.organization_id,
                    OrganizationMembership.user_id == OnCallScheduleMember.user_id,
                    OrganizationMembership.role.in_(("owner", "admin", "member")),
                ),
            )
            .join(User, User.id == OrganizationMembership.user_id)
            .where(
                OnCallScheduleMember.schedule_id == schedule.id,
                User.disabled_at.is_(None),
            )
            .limit(1)
        )
        if valid_member_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"On-call schedule '{schedule.name}' has no eligible members",
            )


def _load_policy(
    db: Session,
    service_id: str,
    organization_id: str,
    *,
    for_update: bool = False,
) -> IncidentEscalationPolicy:
    statement = (
        select(IncidentEscalationPolicy)
        .where(
            IncidentEscalationPolicy.service_id == service_id,
            IncidentEscalationPolicy.organization_id == organization_id,
        )
        .options(selectinload(IncidentEscalationPolicy.steps))
    )
    if for_update:
        statement = statement.with_for_update()
    policy = db.scalar(statement)
    if policy is None:
        raise HTTPException(status_code=404, detail="Incident escalation policy not found")
    return policy


@router.post(
    "/api/v1/services/{service_id}/escalation-policy",
    response_model=IncidentEscalationPolicyOut,
    status_code=status.HTTP_201_CREATED,
    tags=["on-call"],
)
def create_incident_escalation_policy(
    service_id: str,
    payload: IncidentEscalationPolicyCreate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:manage")),
) -> IncidentEscalationPolicy:
    service = db.scalar(
        select(Service).where(
            Service.id == service_id,
            Service.organization_id == principal.organization_id,
        )
    )
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    schedule_ids = [step.schedule_id for step in payload.steps]
    _validate_escalation_schedules(db, principal.organization_id, schedule_ids)
    existing = db.scalar(
        select(IncidentEscalationPolicy.id).where(
            IncidentEscalationPolicy.organization_id == principal.organization_id,
            IncidentEscalationPolicy.service_id == service.id,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This service already has an escalation policy; update the existing policy",
        )
    now = datetime.now(UTC)
    policy = IncidentEscalationPolicy(
        organization_id=principal.organization_id,
        service_id=service.id,
        name=payload.name,
        enabled=payload.enabled,
        created_at=now,
        updated_at=now,
    )
    db.add(policy)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An escalation policy already exists for this service",
        ) from exc
    policy.steps.extend(
        IncidentEscalationStep(
            organization_id=principal.organization_id,
            policy_id=policy.id,
            schedule_id=step.schedule_id,
            step_number=number,
            delay_seconds=step.delay_seconds,
        )
        for number, step in enumerate(payload.steps, start=1)
    )
    record_audit_event(
        db,
        principal.organization_id,
        "incident.escalation_policy_created",
        "incident_escalation_policy",
        policy.id,
        principal=principal,
        details={
            "service_id": service.id,
            "name": policy.name,
            "step_count": len(payload.steps),
        },
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An escalation policy already exists for this service or a "
                "referenced schedule changed"
            ),
        ) from exc
    return _load_policy(db, service.id, principal.organization_id)


@router.get(
    "/api/v1/services/{service_id}/escalation-policy",
    response_model=IncidentEscalationPolicyOut,
    tags=["on-call"],
)
def get_incident_escalation_policy(
    service_id: str,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:read")),
) -> IncidentEscalationPolicy:
    service = db.scalar(
        select(Service.id).where(
            Service.id == service_id,
            Service.organization_id == principal.organization_id,
        )
    )
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return _load_policy(db, service_id, principal.organization_id)


@router.patch(
    "/api/v1/services/{service_id}/escalation-policy",
    response_model=IncidentEscalationPolicyOut,
    tags=["on-call"],
)
def update_incident_escalation_policy(
    service_id: str,
    payload: IncidentEscalationPolicyUpdate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("oncall:manage")),
) -> IncidentEscalationPolicy:
    policy = _load_policy(db, service_id, principal.organization_id, for_update=True)
    changes = payload.model_dump(exclude_unset=True)
    requested_steps = changes.pop("steps", None)
    disabling = changes.get("enabled") is False and policy.enabled
    enabling = changes.get("enabled") is True and not policy.enabled

    if requested_steps is not None:
        _validate_escalation_schedules(
            db,
            principal.organization_id,
            [step.schedule_id for step in requested_steps],
        )
    elif enabling:
        _validate_escalation_schedules(
            db,
            principal.organization_id,
            [step.schedule_id for step in policy.steps],
        )

    active_runs = list(
        db.execute(
            select(IncidentEscalation.id, IncidentEscalation.incident_id).where(
                IncidentEscalation.policy_id == policy.id,
                IncidentEscalation.status == "active",
            )
        )
    )
    if requested_steps is not None and active_runs and not disabling:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Disable the escalation policy before changing its steps",
        )

    if disabling:
        now = datetime.now(UTC)
        for _run_id, incident_id in active_runs:
            incident = db.scalar(
                select(Incident)
                .where(
                    Incident.id == incident_id,
                    Incident.organization_id == principal.organization_id,
                )
                .with_for_update()
            )
            if incident is not None:
                cancel_incident_escalation(db, incident, now, "policy_disabled")

    if requested_steps is not None:
        policy.steps.clear()
        db.flush()
        policy.steps.extend(
            IncidentEscalationStep(
                organization_id=principal.organization_id,
                policy_id=policy.id,
                schedule_id=step.schedule_id,
                step_number=number,
                delay_seconds=step.delay_seconds,
            )
            for number, step in enumerate(requested_steps, start=1)
        )

    for field, value in changes.items():
        setattr(policy, field, value)
    policy.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        principal.organization_id,
        "incident.escalation_policy_updated",
        "incident_escalation_policy",
        policy.id,
        principal=principal,
        details={"changed_fields": sorted(changes)},
    )
    db.commit()
    return _load_policy(db, service_id, principal.organization_id)
