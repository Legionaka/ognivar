from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import AuditEvent, Incident, NotificationDelivery, Service, WebhookEndpoint
from app.monitor import CheckResult
from app.notification_worker import process_one_notification
from app.notifications import sign_webhook_body
from app.worker import process_one_job

ORG_ID = "test-default-organization"


def _create_delivery(session_factory, *, enabled=True):
    now = datetime.now(UTC)
    with session_factory() as session:
        service = Service(
            organization_id=ORG_ID,
            name="Notification test service",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            current_status="down",
            next_check_at=now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        )
        session.add(service)
        session.flush()
        incident = Incident(
            organization_id=ORG_ID,
            service_id=service.id,
            status="open",
            failure_count=1,
            started_at=now,
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        endpoint = WebhookEndpoint(
            organization_id=ORG_ID,
            name="Test receiver",
            url="https://hooks.example.com/ognivar",
            event_types=["incident.opened"],
            enabled=enabled,
            created_at=now,
            updated_at=now,
        )
        session.add_all([incident, endpoint])
        session.flush()
        delivery = NotificationDelivery(
            organization_id=ORG_ID,
            endpoint_id=endpoint.id,
            incident_id=incident.id,
            event_type="incident.opened",
            idempotency_key=f"{incident.id}:incident.opened",
            payload={"id": f"{incident.id}:incident.opened", "event": "incident.opened"},
            status="queued",
            attempt_count=0,
            available_at=now - timedelta(seconds=1),
            created_at=now,
            updated_at=now,
        )
        session.add(delivery)
        session.commit()
        return delivery.id


def test_webhook_endpoint_creation_is_scoped_and_secret_is_not_listed(
    client, monkeypatch, session_factory
):
    from app.config import get_settings

    monkeypatch.setenv("OGNIVAR_WEBHOOK_SIGNING_KEY", "test-signing-key-with-at-least-32-bytes")
    get_settings.cache_clear()
    try:
        response = client.post(
            "/api/v1/webhook-endpoints",
            json={
                "name": "Operations receiver",
                "url": "https://hooks.example.com/ognivar",
                "event_types": ["incident.opened", "incident.resolved"],
            },
        )
        assert response.status_code == 201
        issued = response.json()
        assert issued["signing_secret"]
        assert len(issued["signing_secret"]) >= 40

        listed = client.get("/api/v1/webhook-endpoints")
        assert listed.status_code == 200
        assert len(listed.json()) == 1
        assert "signing_secret" not in listed.json()[0]

        read_only = client.post(
            "/api/v1/api-keys",
            json={"name": "Monitoring only", "scopes": ["monitor:read"]},
        ).json()
        forbidden = client.post(
            "/api/v1/webhook-endpoints",
            headers={"X-API-Key": read_only["key"]},
            json={"name": "Denied receiver", "url": "https://hooks.example.com/denied"},
        )
        assert forbidden.status_code == 403

        tenant = client.post(
            "/api/v1/organizations",
            headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
            json={"name": "Webhook Tenant", "slug": "webhook-tenant"},
        ).json()
        client.headers["X-API-Key"] = tenant["api_key"]["key"]
        assert client.get("/api/v1/webhook-endpoints").json() == []
        assert client.get("/api/v1/notification-deliveries").json() == []

        with session_factory() as session:
            stored = session.scalar(
                select(WebhookEndpoint).where(WebhookEndpoint.name == "Operations receiver")
            )
            assert stored is not None
            assert stored.organization_id == ORG_ID
            assert "signing_secret" not in stored.__dict__
    finally:
        get_settings.cache_clear()


def test_webhook_creation_requires_signing_configuration(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.delenv("OGNIVAR_WEBHOOK_SIGNING_KEY", raising=False)
    get_settings.cache_clear()
    try:
        response = client.post(
            "/api/v1/webhook-endpoints",
            json={"name": "No key receiver", "url": "https://hooks.example.com/receiver"},
        )
        assert response.status_code == 503
    finally:
        get_settings.cache_clear()


def test_webhook_endpoint_rejects_http_and_private_destinations(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("OGNIVAR_WEBHOOK_SIGNING_KEY", "test-signing-key-with-at-least-32-bytes")
    get_settings.cache_clear()
    try:
        http_response = client.post(
            "/api/v1/webhook-endpoints",
            json={"name": "HTTP receiver", "url": "http://hooks.example.com/receiver"},
        )
        assert http_response.status_code == 422
        private_response = client.post(
            "/api/v1/webhook-endpoints",
            json={"name": "Private receiver", "url": "https://127.0.0.1/receiver"},
        )
        assert private_response.status_code == 422
    finally:
        get_settings.cache_clear()


def test_incident_transitions_enqueue_matching_webhook_deliveries(session_factory, client):
    now = datetime.now(UTC)
    with session_factory() as session:
        service = Service(
            organization_id=ORG_ID,
            name="Lifecycle receiver test",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            failure_threshold=1,
            recovery_threshold=1,
            current_status="unknown",
            next_check_at=now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        )
        endpoint = WebhookEndpoint(
            organization_id=ORG_ID,
            name="Lifecycle events",
            url="https://hooks.example.com/lifecycle",
            event_types=[
                "incident.opened",
                "incident.acknowledged",
                "incident.resolved",
            ],
            enabled=True,
            created_at=now,
            updated_at=now,
        )
        session.add_all([service, endpoint])
        session.commit()
        service_id = service.id

    with session_factory() as session:
        from app.models import CheckJob

        session.add(
            CheckJob(
                service_id=service_id,
                status="queued",
                run_after=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
        session.commit()

    assert process_one_job(
        session_factory,
        checker=lambda _url, _timeout: CheckResult("down", 503, 5.0, "HTTP 503"),
    )
    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        incident_id = incident.id

    acknowledged = client.post(f"/api/v1/incidents/{incident_id}/acknowledge")
    assert acknowledged.status_code == 200

    with session_factory() as session:
        from app.models import CheckJob

        session.add(
            CheckJob(
                service_id=service_id,
                status="queued",
                run_after=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
        session.commit()

    assert process_one_job(
        session_factory,
        checker=lambda _url, _timeout: CheckResult("up", 200, 5.0, None),
    )
    with session_factory() as session:
        deliveries = list(
            session.scalars(
                select(NotificationDelivery)
                .where(NotificationDelivery.incident_id == incident_id)
                .order_by(NotificationDelivery.created_at, NotificationDelivery.id)
            )
        )
        assert [item.event_type for item in deliveries] == [
            "incident.opened",
            "incident.acknowledged",
            "incident.resolved",
        ]
        assert [item.payload["incident"]["status"] for item in deliveries] == [
            "open",
            "acknowledged",
            "resolved",
        ]


def test_notification_worker_sends_and_records_delivery(session_factory):
    delivery_id = _create_delivery(session_factory)
    observed = {}

    def sender(url, payload, endpoint_id, current_delivery_id, idempotency_key, timeout):
        observed.update(
            {
                "url": url,
                "payload": payload,
                "endpoint_id": endpoint_id,
                "delivery_id": current_delivery_id,
                "idempotency_key": idempotency_key,
                "timeout": timeout,
            }
        )
        return 204

    assert process_one_notification(session_factory, sender=sender)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "delivered"
        assert delivery.attempt_count == 1
        assert delivery.response_status_code == 204
        assert delivery.delivered_at is not None
        assert observed["idempotency_key"] == delivery.idempotency_key
        assert observed["url"] == "https://hooks.example.com/ognivar"


def test_notification_worker_retries_then_marks_delivery_dead(session_factory):
    delivery_id = _create_delivery(session_factory)

    assert process_one_notification(session_factory, sender=lambda *_args: 503, max_attempts=2)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "queued"
        assert delivery.attempt_count == 1
        assert delivery.last_error == "HTTP 503"
        delivery.available_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    assert process_one_notification(session_factory, sender=lambda *_args: 503, max_attempts=2)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "dead"
        assert delivery.attempt_count == 2


def test_notification_worker_cancels_delivery_for_disabled_endpoint(session_factory):
    delivery_id = _create_delivery(session_factory, enabled=False)
    called = False

    def sender(*_args):
        nonlocal called
        called = True
        return 204

    assert process_one_notification(session_factory, sender=sender)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "cancelled"
        assert called is False


def test_signature_is_bound_to_timestamp_and_exact_body():
    secret = "receiver-secret"
    body = b'{"event":"incident.opened"}'
    first = sign_webhook_body(secret, "100", body)
    assert first.startswith("sha256=")
    assert first != sign_webhook_body(secret, "101", body)
    assert first != sign_webhook_body(secret, "100", body + b" ")


def test_expired_delivery_at_attempt_limit_is_dead_lettered(session_factory):
    delivery_id = _create_delivery(session_factory)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        delivery.status = "delivering"
        delivery.attempt_count = 8
        delivery.locked_at = datetime.now(UTC) - timedelta(minutes=3)
        session.commit()

    called = False

    def sender(*_args):
        nonlocal called
        called = True
        return 204

    assert process_one_notification(
        session_factory,
        sender=sender,
        lease_seconds=60,
        max_attempts=8,
    )
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "dead"
        assert delivery.attempt_count == 8
        assert delivery.locked_at is None
        assert called is False


def test_notification_delivery_summary_and_detail_are_tenant_scoped(client, session_factory):
    delivery_id = _create_delivery(session_factory)

    summary = client.get("/api/v1/notification-deliveries/summary")
    assert summary.status_code == 200
    assert summary.json()["queued"] == 1
    assert summary.json()["total"] == 1
    assert summary.json()["oldest_queued_at"] is not None
    assert summary.json()["dead"] == 0

    detail = client.get(f"/api/v1/notification-deliveries/{delivery_id}")
    assert detail.status_code == 200
    assert detail.json()["id"] == delivery_id
    assert detail.json()["payload"]["event"] == "incident.opened"
    assert detail.json()["manual_retry_count"] == 0

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Isolated Notification Tenant", "slug": "isolated-notifications"},
    ).json()
    tenant_headers = {"X-API-Key": tenant["api_key"]["key"]}
    assert (
        client.get(
            f"/api/v1/notification-deliveries/{delivery_id}",
            headers=tenant_headers,
        ).status_code
        == 404
    )
    tenant_summary = client.get(
        "/api/v1/notification-deliveries/summary",
        headers=tenant_headers,
    )
    assert tenant_summary.status_code == 200
    assert tenant_summary.json()["total"] == 0
    assert tenant_summary.json()["queued"] == 0


def test_manual_retry_requeues_only_dead_deliveries_and_is_audited(client, session_factory):
    delivery_id = _create_delivery(session_factory)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        original_key = delivery.idempotency_key
        delivery.status = "dead"
        delivery.attempt_count = 8
        delivery.last_error = "HTTP 503"
        session.commit()

    queued = client.post(f"/api/v1/notification-deliveries/{delivery_id}/retry")
    assert queued.status_code == 200
    result = queued.json()
    assert result["status"] == "queued"
    assert result["attempt_count"] == 8
    assert result["manual_retry_count"] == 1
    assert result["last_error"] is None

    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.idempotency_key == original_key
        assert delivery.available_at is not None
        event = session.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "notification.delivery_manual_retry_queued",
                AuditEvent.target_id == delivery_id,
            )
        )
        assert event is not None
        assert event.details["manual_retry_count"] == 1
        assert event.details["previous_error"] == "HTTP 503"

    observed_keys = []

    def fail_once_more(_url, _payload, _endpoint_id, _delivery_id, idempotency_key, _timeout):
        observed_keys.append(idempotency_key)
        return 503

    assert process_one_notification(session_factory, sender=fail_once_more)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "dead"
        assert delivery.attempt_count == 9
        assert delivery.manual_retry_count == 1
    assert observed_keys == [original_key]


def test_manual_retry_requires_management_scope_and_respects_retry_limit(client, session_factory):
    delivery_id = _create_delivery(session_factory)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        delivery.status = "dead"
        delivery.attempt_count = 8
        session.commit()

    read_key = client.post(
        "/api/v1/api-keys",
        json={"name": "Notification reader", "scopes": ["notifications:read"]},
    ).json()
    forbidden = client.post(
        f"/api/v1/notification-deliveries/{delivery_id}/retry",
        headers={"X-API-Key": read_key["key"]},
    )
    assert forbidden.status_code == 403

    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        delivery.manual_retry_count = 3
        session.commit()
    capped = client.post(f"/api/v1/notification-deliveries/{delivery_id}/retry")
    assert capped.status_code == 409


def test_manual_retry_rejects_non_dead_or_unsubscribed_delivery(client, session_factory):
    delivery_id = _create_delivery(session_factory)
    active = client.post(f"/api/v1/notification-deliveries/{delivery_id}/retry")
    assert active.status_code == 409

    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        delivery.status = "dead"
        delivery.attempt_count = 8
        endpoint = session.get(WebhookEndpoint, delivery.endpoint_id)
        endpoint.event_types = ["incident.resolved"]
        session.commit()

    unsubscribed = client.post(f"/api/v1/notification-deliveries/{delivery_id}/retry")
    assert unsubscribed.status_code == 409


def test_manual_retry_rejects_disabled_endpoint(client, session_factory):
    delivery_id = _create_delivery(session_factory)
    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        delivery.status = "dead"
        delivery.attempt_count = 8
        endpoint = session.get(WebhookEndpoint, delivery.endpoint_id)
        endpoint.enabled = False
        session.commit()

    response = client.post(f"/api/v1/notification-deliveries/{delivery_id}/retry")
    assert response.status_code == 409
