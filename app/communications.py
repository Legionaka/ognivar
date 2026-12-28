"""Opt-in notification preferences and append-only public incident updates."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import Principal, require_principal, require_scope
from app.database import get_session
from app.email_notifications import email_delivery_configured
from app.identity import record_audit_event, require_roles
from app.models import EmailNotificationPreference, Incident, IncidentUpdate

router = APIRouter(tags=["incident-communications"])


class NotificationPreferenceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    incident_notifications_enabled: bool
    slo_alert_notifications_enabled: bool


class NotificationPreferenceOut(BaseModel):
    incident_notifications_enabled: bool
    slo_alert_notifications_enabled: bool
    email_delivery_configured: bool


class IncidentUpdateCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    status: Literal["investigating", "identified", "monitoring", "resolved"]
    message: StrictStr = Field(min_length=1, max_length=2000)

    @field_validator("message")
    @classmethod
    def trim_message(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Incident update message cannot be blank")
        return value


class IncidentUpdateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    incident_id: str
    status: str
    message: str
    created_by_user_id: str | None
    published_at: datetime


def _require_user_session(principal: Principal) -> None:
    if principal.user is None or principal.membership is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="An organisation user session is required",
        )


def _preference_out(
    preference: EmailNotificationPreference | None,
) -> NotificationPreferenceOut:
    return NotificationPreferenceOut(
        incident_notifications_enabled=(
            preference.incident_notifications_enabled if preference else False
        ),
        slo_alert_notifications_enabled=(
            preference.slo_alert_notifications_enabled if preference else False
        ),
        email_delivery_configured=email_delivery_configured(),
    )


@router.get(
    "/api/v1/notification-preferences/me",
    response_model=NotificationPreferenceOut,
)
def get_notification_preferences(
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_principal),
) -> NotificationPreferenceOut:
    _require_user_session(principal)
    preference = db.scalar(
        select(EmailNotificationPreference).where(
            EmailNotificationPreference.organization_id == principal.organization_id,
            EmailNotificationPreference.user_id == principal.user.id,
        )
    )
    return _preference_out(preference)


@router.put(
    "/api/v1/notification-preferences/me",
    response_model=NotificationPreferenceOut,
)
def update_notification_preferences(
    payload: NotificationPreferenceUpdate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_principal),
) -> NotificationPreferenceOut:
    _require_user_session(principal)
    if (
        payload.incident_notifications_enabled or payload.slo_alert_notifications_enabled
    ) and not email_delivery_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email notifications are not configured",
        )

    preference = db.scalar(
        select(EmailNotificationPreference)
        .where(
            EmailNotificationPreference.organization_id == principal.organization_id,
            EmailNotificationPreference.user_id == principal.user.id,
        )
        .with_for_update()
    )
    now = datetime.now(UTC)
    if preference is None:
        preference = EmailNotificationPreference(
            organization_id=principal.organization_id,
            user_id=principal.user.id,
            created_at=now,
            updated_at=now,
        )
        db.add(preference)

    preference.incident_notifications_enabled = payload.incident_notifications_enabled
    preference.slo_alert_notifications_enabled = payload.slo_alert_notifications_enabled
    preference.updated_at = now
    record_audit_event(
        db,
        principal.organization_id,
        "notification.email_preferences_updated",
        "email_notification_preferences",
        principal.user.id,
        principal=principal,
        details={
            "incident_notifications_enabled": payload.incident_notifications_enabled,
            "slo_alert_notifications_enabled": payload.slo_alert_notifications_enabled,
        },
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Notification preferences changed concurrently; retry the request",
        ) from exc
    db.refresh(preference)
    return _preference_out(preference)


@router.post(
    "/api/v1/incidents/{incident_id}/updates",
    response_model=IncidentUpdateOut,
    status_code=status.HTTP_201_CREATED,
)
def publish_incident_update(
    incident_id: str,
    payload: IncidentUpdateCreate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_roles("owner", "admin")),
) -> IncidentUpdate:
    incident = db.scalar(
        select(Incident)
        .where(
            Incident.id == incident_id,
            Incident.organization_id == principal.organization_id,
        )
        .with_for_update()
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    if payload.status == "resolved" and incident.status != "resolved":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A resolved update can only be published after the incident is resolved",
        )

    now = datetime.now(UTC)
    update = IncidentUpdate(
        organization_id=principal.organization_id,
        incident_id=incident.id,
        status=payload.status,
        message=payload.message,
        created_by_user_id=principal.user.id,
        created_at=now,
        published_at=now,
    )
    db.add(update)
    db.flush()
    record_audit_event(
        db,
        principal.organization_id,
        "incident.update_published",
        "incident_update",
        update.id,
        principal=principal,
        details={
            "incident_id": incident.id,
            "service_id": incident.service_id,
            "status": update.status,
            "message_length": len(update.message),
        },
    )
    db.commit()
    db.refresh(update)
    return update


@router.get(
    "/api/v1/incidents/{incident_id}/updates",
    response_model=list[IncidentUpdateOut],
)
def list_incident_updates(
    incident_id: str,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_scope("monitor:read")),
) -> list[IncidentUpdate]:
    incident = db.scalar(
        select(Incident.id).where(
            Incident.id == incident_id,
            Incident.organization_id == principal.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return list(
        db.scalars(
            select(IncidentUpdate)
            .where(
                IncidentUpdate.incident_id == incident_id,
                IncidentUpdate.organization_id == principal.organization_id,
            )
            .order_by(IncidentUpdate.published_at.desc(), IncidentUpdate.id.desc())
            .limit(100)
        )
    )
