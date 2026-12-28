from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.metrics import active_worker_metrics
from app.models import NotificationDelivery, WebhookEndpoint
from app.notifications import send_webhook


def process_one_notification(
    session_factory: sessionmaker,
    sender: Callable[[str, dict, str, str, str, float], int] = send_webhook,
    lease_seconds: int = 90,
    max_attempts: int = 8,
) -> bool:
    """Claim and deliver one outbox item with leases and bounded exponential retries."""
    now = datetime.now(UTC)
    lease_expired = and_(
        NotificationDelivery.status == "delivering",
        NotificationDelivery.locked_at.is_not(None),
        NotificationDelivery.locked_at < now - timedelta(seconds=lease_seconds),
    )
    ready = and_(
        NotificationDelivery.status == "queued",
        NotificationDelivery.available_at <= now,
    )

    with session_factory() as session:
        delivery = session.scalar(
            select(NotificationDelivery)
            .where(or_(ready, lease_expired))
            .order_by(NotificationDelivery.available_at, NotificationDelivery.created_at)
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
            active_worker_metrics.get().record_job("webhook_notification", "permanent_failure")
            return True

        endpoint = session.get(WebhookEndpoint, delivery.endpoint_id)
        if endpoint is None or not endpoint.enabled:
            delivery.status = "cancelled"
            delivery.last_error = "Endpoint disabled"
            delivery.locked_at = None
            delivery.updated_at = now
            session.commit()
            active_worker_metrics.get().record_job("webhook_notification", "cancelled")
            return True

        delivery_id = delivery.id
        endpoint_id = endpoint.id
        destination_url = endpoint.url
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
            destination_url,
            payload,
            endpoint_id,
            delivery_id,
            idempotency_key,
            get_settings().webhook_timeout_seconds,
        )
        if not 200 <= status_code < 300:
            error = f"HTTP {status_code}"
    except Exception as exc:
        # Network exception text may contain destination details; persist only its type.
        error = type(exc).__name__

    finished_at = datetime.now(UTC)
    with session_factory() as session:
        current = session.scalar(
            select(NotificationDelivery)
            .where(NotificationDelivery.id == delivery_id)
            .with_for_update()
        )
        if (
            current is None
            or current.status != "delivering"
            or current.attempt_count != attempt_number
        ):
            # A newer worker reclaimed this lease; do not overwrite its outcome.
            active_worker_metrics.get().record_job("webhook_notification", "stale")
            return True

        current.locked_at = None
        current.response_status_code = status_code
        current.updated_at = finished_at
        if error is None:
            current.status = "delivered"
            current.delivered_at = finished_at
            current.last_error = None
            active_worker_metrics.get().record_job("webhook_notification", "success")
        else:
            current.last_error = error[:120]
            if current.attempt_count >= max_attempts:
                current.status = "dead"
                active_worker_metrics.get().record_job("webhook_notification", "permanent_failure")
            else:
                delay_seconds = min(15 * (2 ** (current.attempt_count - 1)), 3600)
                current.status = "queued"
                current.available_at = finished_at + timedelta(seconds=delay_seconds)
                active_worker_metrics.get().record_job("webhook_notification", "retryable_failure")
        session.commit()
    return True
