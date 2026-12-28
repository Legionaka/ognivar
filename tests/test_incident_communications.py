from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from app.auth import hash_token
from app.config import get_settings
from app.email_notification_worker import process_one_email_notification
from app.email_notifications import (
    enqueue_incident_email_event,
    enqueue_slo_alert_email_event,
)
from app.models import (
    EmailNotificationDelivery,
    Incident,
    OrganizationMembership,
    User,
    UserSession,
)


def _user_headers(session_factory, *, role="owner", user_id="communications-owner"):
    now = datetime.now(UTC)
    token = f"ogns_{user_id}_session"
    with session_factory() as session:
        user = User(
            id=user_id,
            email=f"{user_id}@example.test",
            display_name="Communications Test User",
            password_hash="unused",
            created_at=now,
        )
        session.add(user)
        session.flush()
        session.add(
            OrganizationMembership(
                id=f"{user_id}-membership",
                organization_id="test-default-organization",
                user_id=user_id,
                role=role,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            UserSession(
                id=f"{user_id}-session",
                user_id=user_id,
                organization_id="test-default-organization",
                token_hash=hash_token(token),
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        session.commit()
    return {"Authorization": f"Bearer {token}"}


def test_email_preferences_default_off_and_require_provider(client, session_factory, monkeypatch):
    monkeypatch.delenv("OGNIVAR_EMAIL_API_KEY", raising=False)
    monkeypatch.delenv("OGNIVAR_EMAIL_FROM", raising=False)
    get_settings.cache_clear()
    headers = _user_headers(session_factory)
    client.headers.pop("X-API-Key")

    default = client.get("/api/v1/notification-preferences/me", headers=headers)
    assert default.status_code == 200
    assert default.json()["incident_notifications_enabled"] is False
    assert default.json()["slo_alert_notifications_enabled"] is False
    assert default.json()["email_delivery_configured"] is False

    rejected = client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": True,
            "slo_alert_notifications_enabled": False,
        },
    )
    assert rejected.status_code == 503

    disabled = client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": False,
            "slo_alert_notifications_enabled": False,
        },
    )
    assert disabled.status_code == 200


def test_opted_in_incident_email_uses_live_address_and_durable_delivery(
    client, session_factory, monkeypatch
):
    monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", "test-provider-key-not-used-by-fake")
    monkeypatch.setenv("OGNIVAR_EMAIL_FROM", "OGNIVAR Tests <notifications@example.test>")
    get_settings.cache_clear()

    service_response = client.post(
        "/api/v1/services",
        json={"name": "Communications API", "url": "https://example.test/health"},
    )
    assert service_response.status_code == 201, service_response.text
    service = service_response.json()

    headers = _user_headers(session_factory)
    client.headers.pop("X-API-Key")
    preference = client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": True,
            "slo_alert_notifications_enabled": False,
        },
    )
    assert preference.status_code == 200, preference.text

    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="open",
            failure_count=2,
            started_at=now - timedelta(minutes=3),
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(incident)
        session.flush()
        count = enqueue_incident_email_event(
            session,
            incident,
            service["name"],
            "incident.opened",
            now,
        )
        session.commit()
        assert count == 1
        incident_id = incident.id

    sent = []

    def fake_sender(recipient, subject, text_body, idempotency_key, timeout):
        sent.append((recipient, subject, text_body, idempotency_key, timeout))
        return 202

    assert process_one_email_notification(session_factory, sender=fake_sender)
    assert len(sent) == 1
    recipient, subject, text_body, idempotency_key, timeout = sent[0]
    assert recipient == "communications-owner@example.test"
    assert "Communications API" in subject
    assert "incident opened" in subject
    assert "PRIVATE_CHECK_ERROR" not in text_body
    assert idempotency_key.startswith(f"{incident_id}:incident.opened:")
    assert len(idempotency_key.rsplit(":", 1)[-1]) == 32
    assert timeout > 0

    with session_factory() as session:
        delivery = session.query(EmailNotificationDelivery).one()
        assert delivery.status == "delivered"
        assert delivery.response_status_code == 202
        assert delivery.recipient_user_id == "communications-owner"
        assert "communications-owner@example.test" not in str(delivery.payload)
        assert "api_key" not in str(delivery.payload).lower()


def test_pending_email_is_cancelled_after_recipient_opts_out(client, session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", "test-provider-key-not-used-by-fake")
    monkeypatch.setenv("OGNIVAR_EMAIL_FROM", "OGNIVAR Tests <notifications@example.test>")
    get_settings.cache_clear()

    service_response = client.post(
        "/api/v1/services",
        json={"name": "Opt-out API", "url": "https://example.test/health"},
    )
    service = service_response.json()
    headers = _user_headers(session_factory, user_id="communications-optout")
    client.headers.pop("X-API-Key")
    client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": True,
            "slo_alert_notifications_enabled": False,
        },
    )

    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="open",
            failure_count=1,
            started_at=now,
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(incident)
        session.flush()
        enqueue_incident_email_event(session, incident, service["name"], "incident.opened", now)
        session.commit()

    client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": False,
            "slo_alert_notifications_enabled": False,
        },
    )
    sent = []
    assert process_one_email_notification(
        session_factory,
        sender=lambda *args: sent.append(args) or 202,
    )
    assert sent == []
    with session_factory() as session:
        delivery = session.query(EmailNotificationDelivery).one()
        assert delivery.status == "cancelled"


def test_member_cannot_publish_public_incident_updates(client, session_factory):
    service_response = client.post(
        "/api/v1/services",
        json={"name": "Member API", "url": "https://example.test/health"},
    )
    service = service_response.json()
    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="open",
            failure_count=1,
            started_at=now,
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add(incident)
        session.commit()
        incident_id = incident.id

    member_headers = _user_headers(
        session_factory,
        role="member",
        user_id="communications-member",
    )
    client.headers.pop("X-API-Key")
    response = client.post(
        f"/api/v1/incidents/{incident_id}/updates",
        headers=member_headers,
        json={"status": "investigating", "message": "Investigating."},
    )
    assert response.status_code == 403


def test_opted_in_slo_alert_email_uses_a_recipient_scoped_outbox_row(
    client, session_factory, monkeypatch
):
    monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", "test-provider-key-not-used-by-fake")
    monkeypatch.setenv("OGNIVAR_EMAIL_FROM", "OGNIVAR Tests <notifications@example.test>")
    get_settings.cache_clear()
    headers = _user_headers(session_factory, user_id="slo-communications-owner")
    client.headers.pop("X-API-Key")

    preference = client.put(
        "/api/v1/notification-preferences/me",
        headers=headers,
        json={
            "incident_notifications_enabled": False,
            "slo_alert_notifications_enabled": True,
        },
    )
    assert preference.status_code == 200, preference.text

    now = datetime.now(UTC)
    with session_factory() as session:
        count = enqueue_slo_alert_email_event(
            session,
            policy=SimpleNamespace(
                organization_id="test-default-organization",
                severity="critical",
                name="API burn-rate policy",
            ),
            objective=SimpleNamespace(name="API availability"),
            alert_event=SimpleNamespace(id="slo-alert-event-1", event_type="firing"),
            service_name="Communications API",
            occurred_at=now,
        )
        session.commit()
        assert count == 1
        delivery = session.query(EmailNotificationDelivery).one()
        assert delivery.event_type == "slo.alert.firing"
        assert delivery.recipient_user_id == "slo-communications-owner"
        assert "API burn-rate policy" in delivery.payload["subject"]
        assert "API availability" in delivery.payload["text"]
        assert "evaluator" not in delivery.payload["text"].lower()

