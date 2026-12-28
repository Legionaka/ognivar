"""Durable email outbox worker with leases and bounded exponential retries."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.email_notifications import (
    build_identity_action_url,
    build_identity_email,
    email_delivery_configured,
    identity_email_delivery_configured,
    send_email,
)
from app.identity_tokens import derive_identity_token
from app.metrics import active_worker_metrics
from app.models import (
    EmailNotificationDelivery,
    EmailNotificationPreference,
    EmailVerificationToken,
    IdentityEmailDelivery,
    PasswordResetToken,
    User,
)


def _process_one_identity_email_notification(
    session_factory: sessionmaker,
    sender: Callable[[str, str, str, str, float], int],
    lease_seconds: int,
    max_attempts: int,
) -> bool:
    now = datetime.now(UTC)
    lease_expired = and_(
        IdentityEmailDelivery.status == "delivering",
        IdentityEmailDelivery.locked_at.is_not(None),
        IdentityEmailDelivery.locked_at < now - timedelta(seconds=lease_seconds),
    )
    ready = and_(
        IdentityEmailDelivery.status == "queued",
        IdentityEmailDelivery.available_at <= now,
    )

    with session_factory() as session:
        delivery = session.scalar(
            select(IdentityEmailDelivery)
            .where(or_(ready, lease_expired))
            .order_by(
                IdentityEmailDelivery.available_at,
                IdentityEmailDelivery.created_at,
                IdentityEmailDelivery.id,
            )
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if delivery is None:
            return False

        if delivery.status == "delivering" and delivery.attempt_count >= max_attempts:
            delivery.status = "dead"
            delivery.last_error = "Delivery lease expired after maximum attempts"
            delivery.locked_at = None
            delivery.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("email_notification", "permanent_failure")
            return True

        token_model = {
            "email_verification": EmailVerificationToken,
            "password_reset": PasswordResetToken,
        }.get(delivery.event_type)
        user = session.scalar(
            select(User).where(
                User.id == delivery.user_id,
                User.disabled_at.is_(None),
            )
        )
        token = None
        if token_model is not None:
            token = session.scalar(
                select(token_model).where(
                    token_model.id == delivery.token_id,
                    token_model.user_id == delivery.user_id,
                    token_model.consumed_at.is_(None),
                    token_model.revoked_at.is_(None),
                    token_model.expires_at > now,
                )
            )
        if user is None or token is None or token.email != user.email:
            delivery.status = "cancelled"
            delivery.last_error = "Identity action is no longer valid or eligible"
            delivery.locked_at = None
            delivery.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("email_notification", "cancelled")
            return True

        delivery_id = delivery.id
        event_type = delivery.event_type
        token_id = delivery.token_id
        recipient = user.email
        display_name = user.display_name
        payload = dict(delivery.payload)
        idempotency_key = delivery.idempotency_key
        delivery.status = "delivering"
        delivery.locked_at = now
        delivery.attempt_count += 1
        attempt_number = delivery.attempt_count
        delivery.updated_at = now
        session.commit()

    status_code: int | None = None
    error: str | None = None
    try:
        raw_token = derive_identity_token(
            event_type,
            token_id,
            get_settings().ognivar_identity_token_key,
        )
        action_url = build_identity_action_url(event_type, raw_token)
        subject, text_body = build_identity_email(
            event_type,
            display_name=display_name,
            action_url=action_url,
            expires_at=str(payload["expires_at"]),
            expires_minutes=int(payload["expires_minutes"]),
        )
        status_code = sender(
            recipient,
            subject,
            text_body,
            idempotency_key,
            get_settings().email_timeout_seconds,
        )
        if not 200 <= status_code < 300:
            error = f"HTTP {status_code}"
    except Exception as exc:
        error = type(exc).__name__

    finished_at = datetime.now(UTC)
    with session_factory() as session:
        current = session.scalar(
            select(IdentityEmailDelivery)
            .where(IdentityEmailDelivery.id == delivery_id)
            .with_for_update()
        )
        if (
            current is None
            or current.status != "delivering"
            or current.attempt_count != attempt_number
        ):
            active_worker_metrics.get().record_job("email_notification", "stale")
            return True

        current.locked_at = None
        current.response_status_code = status_code
        current.updated_at = finished_at
        if error is None:
            current.status = "delivered"
            current.delivered_at = finished_at
            current.last_error = None
            active_worker_metrics.get().record_job("email_notification", "success")
        else:
            current.last_error = error[:120]
            if current.attempt_count >= max_attempts:
                current.status = "dead"
                active_worker_metrics.get().record_job("email_notification", "permanent_failure")
            else:
                delay_seconds = min(15 * (2 ** (current.attempt_count - 1)), 3600)
                current.status = "queued"
                current.available_at = finished_at + timedelta(seconds=delay_seconds)
                active_worker_metrics.get().record_job("email_notification", "retryable_failure")
        session.commit()
    return True


def process_one_email_notification(
    session_factory: sessionmaker,
    sender: Callable[[str, str, str, str, float], int] = send_email,
    lease_seconds: int = 90,
    max_attempts: int = 8,
) -> bool:
    """Claim and send one opted-in email delivery; never persist recipient addresses."""
    if not email_delivery_configured():
        return False

    if identity_email_delivery_configured() and _process_one_identity_email_notification(
        session_factory,
        sender,
        lease_seconds,
        max_attempts,
    ):
        return True

    now = datetime.now(UTC)
    lease_expired = and_(
        EmailNotificationDelivery.status == "delivering",
        EmailNotificationDelivery.locked_at.is_not(None),
        EmailNotificationDelivery.locked_at < now - timedelta(seconds=lease_seconds),
    )
    ready = and_(
        EmailNotificationDelivery.status == "queued",
        EmailNotificationDelivery.available_at <= now,
    )

    with session_factory() as session:
        delivery = session.scalar(
            select(EmailNotificationDelivery)
            .where(or_(ready, lease_expired))
            .order_by(
                EmailNotificationDelivery.available_at,
                EmailNotificationDelivery.created_at,
                EmailNotificationDelivery.id,
            )
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if delivery is None:
            return False

        if delivery.status == "delivering" and delivery.attempt_count >= max_attempts:
            delivery.status = "dead"
            delivery.last_error = "Delivery lease expired after maximum attempts"
            delivery.locked_at = None
            delivery.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("email_notification", "permanent_failure")
            return True

        preference = session.scalar(
            select(EmailNotificationPreference).where(
                EmailNotificationPreference.organization_id == delivery.organization_id,
                EmailNotificationPreference.user_id == delivery.recipient_user_id,
            )
        )
        user = session.scalar(
            select(User).where(
                User.id == delivery.recipient_user_id,
                User.disabled_at.is_(None),
            )
        )
        preference_enabled = False
        if preference is not None:
            if delivery.event_type.startswith("incident."):
                preference_enabled = preference.incident_notifications_enabled
            elif delivery.event_type.startswith("slo.alert."):
                preference_enabled = preference.slo_alert_notifications_enabled

        if not preference_enabled or user is None:
            delivery.status = "cancelled"
            delivery.last_error = "Recipient is no longer opted in or active"
            delivery.locked_at = None
            delivery.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("email_notification", "cancelled")
            return True

        delivery_id = delivery.id
        recipient = user.email
        payload = dict(delivery.payload)
        idempotency_key = delivery.idempotency_key
        delivery.status = "delivering"
        delivery.locked_at = now
        delivery.attempt_count += 1
        attempt_number = delivery.attempt_count
        delivery.updated_at = now
        session.commit()

    status_code: int | None = None
    error: str | None = None
    try:
        status_code = sender(
            recipient,
            payload["subject"],
            payload["text"],
            idempotency_key,
            get_settings().email_timeout_seconds,
        )
        if not 200 <= status_code < 300:
            error = f"HTTP {status_code}"
    except Exception as exc:
        error = type(exc).__name__

    finished_at = datetime.now(UTC)
    with session_factory() as session:
        current = session.scalar(
            select(EmailNotificationDelivery)
            .where(EmailNotificationDelivery.id == delivery_id)
            .with_for_update()
        )
        if (
            current is None
            or current.status != "delivering"
            or current.attempt_count != attempt_number
        ):
            active_worker_metrics.get().record_job("email_notification", "stale")
            return True

        current.locked_at = None
        current.response_status_code = status_code
        current.updated_at = finished_at
        if error is None:
            current.status = "delivered"
            current.delivered_at = finished_at
            current.last_error = None
            active_worker_metrics.get().record_job("email_notification", "success")
        else:
            current.last_error = error[:120]
            if current.attempt_count >= max_attempts:
                current.status = "dead"
                active_worker_metrics.get().record_job("email_notification", "permanent_failure")
            else:
                delay_seconds = min(15 * (2 ** (current.attempt_count - 1)), 3600)
                current.status = "queued"
                current.available_at = finished_at + timedelta(seconds=delay_seconds)
                active_worker_metrics.get().record_job("email_notification", "retryable_failure")
        session.commit()
    return True
