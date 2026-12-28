import base64
import hashlib
import hmac
import json
import time
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.email_notifications import enqueue_incident_email_event, enqueue_slo_alert_email_event
from app.models import Incident, NotificationDelivery, Service, WebhookEndpoint
from app.ssrf import PinnedHTTPSConnection, resolve_public_target


def derive_signing_secret(endpoint_id: str) -> str:
    """Derive a stable per-endpoint secret without persisting it in the database."""
    master_key = get_settings().ognivar_webhook_signing_key
    if len(master_key.encode("utf-8")) < 32:
        raise ValueError("Webhook signing is not configured with a strong key")
    material = f"ognivar-webhook-v1:{endpoint_id}".encode()
    digest = hmac.new(master_key.encode("utf-8"), material, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def sign_webhook_body(secret: str, timestamp: str, body: bytes) -> str:
    message = timestamp.encode("ascii") + b"." + body
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def enqueue_incident_event(
    session: Session,
    incident: Incident,
    service_name: str,
    event_type: str,
    occurred_at: datetime,
    *,
    context: dict | None = None,
    idempotency_suffix: str | None = None,
) -> int:
    """Add matching webhook deliveries inside the incident state transaction."""
    endpoints = list(
        session.scalars(
            select(WebhookEndpoint).where(
                WebhookEndpoint.organization_id == incident.organization_id,
                WebhookEndpoint.enabled.is_(True),
            )
        )
    )
    idempotency_key = f"{incident.id}:{event_type}"
    if idempotency_suffix is not None:
        idempotency_key = f"{idempotency_key}:{idempotency_suffix}"
    payload = {
        "id": idempotency_key,
        "event": event_type,
        "occurred_at": occurred_at.isoformat(),
        "incident": {
            "id": incident.id,
            "service_id": incident.service_id,
            "service_name": service_name,
            "status": incident.status,
            "failure_count": incident.failure_count,
            "started_at": _iso(incident.started_at),
            "last_failure_at": _iso(incident.last_failure_at),
            "acknowledged_at": _iso(incident.acknowledged_at),
            "resolved_at": _iso(incident.resolved_at),
        },
    }
    if context is not None:
        payload["context"] = context
    enqueued = 0
    for endpoint in endpoints:
        if event_type not in endpoint.event_types:
            continue
        session.add(
            NotificationDelivery(
                organization_id=incident.organization_id,
                endpoint_id=endpoint.id,
                incident_id=incident.id,
                event_type=event_type,
                idempotency_key=idempotency_key,
                payload=payload,
                status="queued",
                attempt_count=0,
                available_at=occurred_at,
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        enqueued += 1
    enqueue_incident_email_event(
        session,
        incident,
        service_name,
        event_type,
        occurred_at,
        idempotency_suffix=idempotency_suffix,
    )
    return enqueued


def enqueue_slo_alert_event(
    session: Session,
    *,
    policy,
    objective,
    alert_event,
    occurred_at: datetime,
) -> int:
    """Enqueue one durable SLO lifecycle event for each matching endpoint."""
    event_type = "slo.alert.firing" if alert_event.event_type == "firing" else "slo.alert.resolved"
    service = session.get(Service, policy.service_id)
    idempotency_key = f"slo-alert:{alert_event.id}"
    payload = {
        "id": idempotency_key,
        "event": event_type,
        "occurred_at": occurred_at.isoformat(),
        "slo_alert": {
            "event_id": alert_event.id,
            "state_id": alert_event.alert_state_id,
            "transition_number": alert_event.transition_number,
            "status": alert_event.event_type,
            "policy_id": policy.id,
            "policy_name": policy.name,
            "severity": policy.severity,
            "slo_id": objective.id,
            "slo_name": objective.name,
            "service_id": policy.service_id,
            "service_name": service.name if service is not None else None,
            "details": alert_event.details,
        },
    }
    endpoints = list(
        session.scalars(
            select(WebhookEndpoint).where(
                WebhookEndpoint.organization_id == policy.organization_id,
                WebhookEndpoint.enabled.is_(True),
            )
        )
    )
    enqueued = 0
    for endpoint in endpoints:
        if event_type not in endpoint.event_types:
            continue
        session.add(
            NotificationDelivery(
                organization_id=policy.organization_id,
                endpoint_id=endpoint.id,
                incident_id=None,
                slo_alert_event_id=alert_event.id,
                event_type=event_type,
                idempotency_key=idempotency_key,
                payload=payload,
                status="queued",
                attempt_count=0,
                available_at=occurred_at,
                created_at=occurred_at,
                updated_at=occurred_at,
            )
        )
        enqueued += 1
    service_name = service.name if service is not None else None
    enqueue_slo_alert_email_event(
        session,
        policy=policy,
        objective=objective,
        alert_event=alert_event,
        service_name=service_name,
        occurred_at=occurred_at,
    )
    return enqueued


def send_webhook(
    url: str,
    payload: dict,
    endpoint_id: str,
    delivery_id: str,
    idempotency_key: str,
    timeout_seconds: float,
) -> int:
    """Send one signed HTTPS request over a DNS-pinned socket, without redirects or proxies."""
    target = resolve_public_target(url)
    if target.scheme != "https":
        raise ValueError("Webhook destinations must use HTTPS")
    secret = derive_signing_secret(endpoint_id)
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = sign_webhook_body(secret, timestamp, body)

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
        connection.putheader("Connection", "close")
        connection.putheader("X-OGNIVAR-Timestamp", timestamp)
        connection.putheader("X-OGNIVAR-Signature", signature)
        connection.putheader("X-OGNIVAR-Delivery-ID", delivery_id)
        connection.putheader("Idempotency-Key", idempotency_key)
        connection.endheaders(body)
        response = connection.getresponse()
        response.read(1024)
        return response.status
    finally:
        connection.close()
