"""Opt-in email notification enqueueing and Resend-compatible HTTPS delivery."""

import hashlib
import json
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import (
    EmailNotificationDelivery,
    EmailNotificationPreference,
    Incident,
    User,
)


def email_delivery_configured() -> bool:
    settings = get_settings()
    return bool(settings.ognivar_email_api_key and settings.ognivar_email_from)


def _enqueue(
    session: Session,
    *,
    organization_id: str,
    event_type: str,
    idempotency_key: str,
    subject: str,
    text_body: str,
    occurred_at: datetime,
    preference_field: str,
) -> int:
    preference_flag = getattr(EmailNotificationPreference, preference_field)
    recipients = session.scalars(
        select(EmailNotificationPreference.user_id)
        .join(User, User.id == EmailNotificationPreference.user_id)
        .where(
            EmailNotificationPreference.organization_id == organization_id,
            preference_flag.is_(True),
            User.disabled_at.is_(None),
        )
    )
    enqueued = 0
    payload = {"subject": subject[:180], "text": text_body[:8000]}
    recipient_keys = {
        user_id: (
            f"{idempotency_key}:"
            f"{hashlib.sha256(f'{idempotency_key}:{user_id}'.encode()).hexdigest()[:32]}"
        )
        for user_id in recipients
    }
    existing_keys = set(
        session.scalars(
            select(EmailNotificationDelivery.idempotency_key).where(
                EmailNotificationDelivery.organization_id == organization_id,
                EmailNotificationDelivery.idempotency_key.in_(recipient_keys.values()),
            )
        )
    )
    for recipient_user_id, recipient_idempotency_key in recipient_keys.items():
        if recipient_idempotency_key in existing_keys:
            continue
        session.add(
            EmailNotificationDelivery(
                organization_id=organization_id,
                recipient_user_id=recipient_user_id,
                event_type=event_type,
                idempotency_key=recipient_idempotency_key,
                payload=payload,
                status="queued",
                attempt_count=0,
                available_at=occurred_at,
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        enqueued += 1
    return enqueued


def enqueue_incident_email_event(
    session: Session,
    incident: Incident,
    service_name: str,
    event_type: str,
    occurred_at: datetime,
    *,
    idempotency_suffix: str | None = None,
) -> int:
    """Queue minimal lifecycle messages for users who explicitly opted in."""
    labels = {
        "incident.opened": "opened",
        "incident.acknowledged": "acknowledged",
        "incident.resolved": "resolved",
        "incident.escalated": "escalated",
    }
    label = labels.get(event_type)
    if label is None:
        return 0

    public_event = event_type
    idempotency_key = f"{incident.id}:{public_event}"
    if idempotency_suffix is not None:
        idempotency_key = f"{idempotency_key}:{idempotency_suffix}"
    subject = f"[OGNIVAR] {service_name}: incident {label}"
    text_body = (
        f"OGNIVAR Monitor incident update\n\n"
        f"Service: {service_name}\n"
        f"Incident: {label}\n"
        f"Current status: {incident.status}\n"
        f"Started at: {incident.started_at.isoformat()}\n"
        f"Updated at: {occurred_at.isoformat()}\n\n"
        "Sign in to OGNIVAR Monitor to review the incident."
    )
    return _enqueue(
        session,
        organization_id=incident.organization_id,
        event_type=public_event,
        idempotency_key=idempotency_key,
        subject=subject,
        text_body=text_body,
        occurred_at=occurred_at,
        preference_field="incident_notifications_enabled",
    )


def enqueue_slo_alert_email_event(
    session: Session,
    *,
    policy,
    objective,
    alert_event,
    service_name: str | None,
    occurred_at: datetime,
) -> int:
    """Queue a privacy-minimal SLO lifecycle email without evaluator internals."""
    firing = alert_event.event_type == "firing"
    label = "firing" if firing else "resolved"
    event_type = "slo.alert.firing" if firing else "slo.alert.resolved"
    subject = f"[OGNIVAR] {policy.severity.title()} SLO alert {label}: {policy.name}"
    text_body = (
        f"OGNIVAR Monitor SLO alert update\n\n"
        f"Service: {service_name or 'Unknown service'}\n"
        f"SLO: {objective.name}\n"
        f"Alert policy: {policy.name}\n"
        f"Severity: {policy.severity}\n"
        f"State: {label}\n"
        f"Updated at: {occurred_at.isoformat()}\n\n"
        "Sign in to OGNIVAR Monitor to review the alert."
    )
    return _enqueue(
        session,
        organization_id=policy.organization_id,
        event_type=event_type,
        idempotency_key=f"slo-alert:{alert_event.id}",
        subject=subject,
        text_body=text_body,
        occurred_at=occurred_at,
        preference_field="slo_alert_notifications_enabled",
    )


def send_email(
    recipient: str,
    subject: str,
    text_body: str,
    idempotency_key: str,
    timeout_seconds: float,
) -> int:
    """Send plain-text mail through the fixed Resend HTTPS API endpoint."""
    from app.ssrf import PinnedHTTPSConnection, resolve_public_target

    settings = get_settings()
    if not email_delivery_configured():
        raise ValueError("Email delivery is not configured")

    target = resolve_public_target("https://api.resend.com/emails")
    if target.scheme != "https":
        raise ValueError("Email provider must use HTTPS")
    body = json.dumps(
        {
            "from": settings.ognivar_email_from,
            "to": [recipient],
            "subject": subject,
            "text": text_body,
        },
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    connection = PinnedHTTPSConnection(
        target.host,
        target.port,
        target.addresses,
        timeout_seconds,
    )
    try:
        connection.putrequest("POST", target.request_target, skip_host=True)
        connection.putheader("Host", target.host_header)
        connection.putheader("User-Agent", "OGNIVAR-Monitor/0.5")
        connection.putheader("Accept", "application/json")
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(body)))
        connection.putheader("Authorization", f"Bearer {settings.ognivar_email_api_key}")
        connection.putheader("Idempotency-Key", idempotency_key)
        connection.putheader("Connection", "close")
        connection.endheaders(body)
        response = connection.getresponse()
        response.read(1024)
        return response.status
    finally:
        connection.close()
