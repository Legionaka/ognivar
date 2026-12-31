from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.escalation import process_one_escalation
from app.models import (
    CheckJob,
    Incident,
    IncidentEscalation,
    IncidentEvent,
    NotificationDelivery,
    OrganizationMembership,
    User,
    WebhookEndpoint,
)
from app.monitor import CheckResult
from app.worker import process_one_job

ORG_ID = "test-default-organization"


def _create_users(session_factory, count=2):
    user_ids = []
    with session_factory() as session:
        for index in range(count):
            user = User(
                email=f"oncall-{index}@example.test",
                display_name=f"On-call {index}",
                password_hash="test-password-hash",
                created_at=datetime.now(UTC),
            )
            session.add(user)
            session.flush()
            session.add(
                OrganizationMembership(
                    organization_id=ORG_ID,
                    user_id=user.id,
                    role="member",
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
            )
            user_ids.append(user.id)
        session.commit()
    return user_ids


def _create_schedule(client, user_id, name):
    now = datetime.now(UTC)
    response = client.post(
        "/api/v1/on-call/schedules",
        json={
            "name": name,
            "rotation_interval_seconds": 604800,
            "rotation_starts_at": (now - timedelta(days=1)).isoformat(),
            "member_user_ids": [user_id],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _create_service(client):
    response = client.post(
        "/api/v1/services",
        json={
            "name": "Escalation test service",
            "url": "https://example.com/health",
            "failure_threshold": 1,
            "recovery_threshold": 1,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _open_incident(session_factory, service_id):
    with session_factory() as session:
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
        assert incident is not None
        return incident.id


def _create_policy(client, service_id, primary_schedule_id, secondary_schedule_id=None):
    steps = [{"schedule_id": primary_schedule_id, "delay_seconds": 0}]
    if secondary_schedule_id is not None:
        steps.append({"schedule_id": secondary_schedule_id, "delay_seconds": 300})
    response = client.post(
        f"/api/v1/services/{service_id}/escalation-policy",
        json={"name": "Production escalation", "steps": steps},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_on_call_schedule_resolves_rotation_member_and_updates_member_order(
    client, session_factory
):
    first_user, second_user = _create_users(session_factory)
    anchor = datetime.now(UTC) - timedelta(days=8)
    created = client.post(
        "/api/v1/on-call/schedules",
        json={
            "name": "Primary on-call",
            "rotation_interval_seconds": 604800,
            "rotation_starts_at": anchor.isoformat(),
            "member_user_ids": [first_user, second_user],
        },
    )
    assert created.status_code == 201, created.text
    schedule = created.json()
    assert [member["user_id"] for member in schedule["members"]] == [
        first_user,
        second_user,
    ]
    assert schedule["current_on_call"]["user_id"] == second_user
    assert schedule["current_on_call"]["position"] == 1

    changed = client.patch(
        f"/api/v1/on-call/schedules/{schedule['id']}",
        json={"member_user_ids": [second_user, first_user]},
    )
    assert changed.status_code == 200, changed.text
    assert [member["user_id"] for member in changed.json()["members"]] == [
        second_user,
        first_user,
    ]
    assert changed.json()["current_on_call"]["user_id"] == first_user


def test_on_call_schedule_rejects_non_member_and_is_tenant_scoped(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    limited_key = client.post(
        "/api/v1/api-keys",
        json={"name": "On-call read only", "scopes": ["oncall:read"]},
    )
    assert limited_key.status_code == 201, limited_key.text
    forbidden = client.post(
        "/api/v1/on-call/schedules",
        headers={"X-API-Key": limited_key.json()["key"]},
        json={
            "name": "Read-only cannot manage",
            "rotation_interval_seconds": 604800,
            "member_user_ids": [user_id],
        },
    )
    assert forbidden.status_code == 403

    invalid = client.post(
        "/api/v1/on-call/schedules",
        json={
            "name": "Invalid rota",
            "rotation_interval_seconds": 604800,
            "member_user_ids": ["not-a-member"],
        },
    )
    assert invalid.status_code == 422

    created = _create_schedule(client, user_id, "Tenant rota")
    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Other On-call Tenant", "slug": "other-oncall-tenant"},
    ).json()
    client.headers["X-API-Key"] = tenant["api_key"]["key"]
    assert client.get("/api/v1/on-call/schedules").json() == []
    assert client.get(f"/api/v1/on-call/schedules/{created['id']}").status_code == 404


def test_escalation_policy_runs_timed_steps_and_enqueues_webhooks(client, session_factory):
    first_user, second_user = _create_users(session_factory)
    primary = _create_schedule(client, first_user, "Primary responders")
    secondary = _create_schedule(client, second_user, "Secondary responders")
    service = _create_service(client)
    policy = _create_policy(client, service["id"], primary["id"], secondary["id"])
    assert policy["enabled"] is True
    assert [step["step_number"] for step in policy["steps"]] == [1, 2]

    with session_factory() as session:
        session.add(
            WebhookEndpoint(
                organization_id=ORG_ID,
                name="Escalation webhook",
                url="https://hooks.example.test/ognivar",
                event_types=["incident.escalated"],
                enabled=True,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
        session.commit()

    incident_id = _open_incident(session_factory, service["id"])
    with session_factory() as session:
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation is not None
        assert escalation.status == "active"
        assert escalation.current_step_number == 1
        assert escalation.next_escalation_at is not None

    assert process_one_escalation(session_factory) is True
    with session_factory() as session:
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation.current_step_number == 2
        assert escalation.status == "active"
        assert escalation.next_escalation_at is not None
        events = list(
            session.scalars(
                select(IncidentEvent).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_type == "escalated",
                )
            )
        )
        assert len(events) == 1
        assert events[0].details["on_call"]["user_id"] == first_user
        assert events[0].details["step_number"] == 1
        delivery = session.scalar(
            select(NotificationDelivery).where(NotificationDelivery.incident_id == incident_id)
        )
        assert delivery is not None
        assert delivery.event_type == "incident.escalated"
        assert delivery.idempotency_key.endswith(":step-1")
        assert delivery.payload["context"]["escalation"]["on_call"]["user_id"] == first_user

        escalation.next_escalation_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()

    assert process_one_escalation(session_factory) is True
    with session_factory() as session:
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation.status == "completed"
        assert escalation.completed_at is not None
        assert escalation.next_escalation_at is None
        events = list(
            session.scalars(
                select(IncidentEvent).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_type == "escalated",
                )
            )
        )
        assert len(events) == 2
        assert events[1].details["on_call"]["user_id"] == second_user
        deliveries = list(
            session.scalars(
                select(NotificationDelivery)
                .where(NotificationDelivery.incident_id == incident_id)
                .order_by(NotificationDelivery.created_at, NotificationDelivery.id)
            )
        )
        assert len(deliveries) == 2
        assert {item.idempotency_key.rsplit(":", 1)[-1] for item in deliveries} == {
            "step-1",
            "step-2",
        }
        assert (
            session.scalar(
                select(IncidentEvent.id).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_type == "escalation_completed",
                )
            )
            is not None
        )


def test_acknowledgement_cancels_pending_escalation(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    primary = _create_schedule(client, user_id, "Acknowledgement responders")
    service = _create_service(client)
    _create_policy(client, service["id"], primary["id"])
    incident_id = _open_incident(session_factory, service["id"])

    acknowledged = client.post(f"/api/v1/incidents/{incident_id}/acknowledge")
    assert acknowledged.status_code == 200, acknowledged.text
    detail = client.get(f"/api/v1/incidents/{incident_id}")
    assert detail.status_code == 200
    assert detail.json()["escalation"]["status"] == "cancelled"
    assert detail.json()["escalation"]["cancellation_reason"] == "incident_acknowledged"
    assert process_one_escalation(session_factory) is False

    with session_factory() as session:
        assert (
            session.scalar(
                select(IncidentEvent.id).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_type == "escalation_cancelled",
                )
            )
            is not None
        )
        assert (
            session.scalar(
                select(IncidentEvent.id).where(
                    IncidentEvent.incident_id == incident_id,
                    IncidentEvent.event_type == "escalated",
                )
            )
            is None
        )


def test_disabling_escalation_policy_cancels_current_incident_schedule(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    primary = _create_schedule(client, user_id, "Policy responders")
    service = _create_service(client)
    _create_policy(client, service["id"], primary["id"])
    incident_id = _open_incident(session_factory, service["id"])

    disabled = client.patch(
        f"/api/v1/services/{service['id']}/escalation-policy",
        json={"enabled": False},
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["enabled"] is False
    with session_factory() as session:
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation.status == "cancelled"
        assert escalation.cancellation_reason == "policy_disabled"


def test_future_on_call_rotation_has_no_current_assignee(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    starts_at = datetime.now(UTC) + timedelta(hours=2)
    response = client.post(
        "/api/v1/on-call/schedules",
        json={
            "name": "Future on-call",
            "rotation_interval_seconds": 3600,
            "rotation_starts_at": starts_at.isoformat(),
            "member_user_ids": [user_id],
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["current_on_call"] is None


def test_escalation_steps_can_only_change_after_policy_is_disabled(client, session_factory):
    first_user, second_user = _create_users(session_factory)
    primary = _create_schedule(client, first_user, "Current escalation rota")
    replacement = _create_schedule(client, second_user, "Replacement escalation rota")
    service = _create_service(client)
    _create_policy(client, service["id"], primary["id"])
    incident_id = _open_incident(session_factory, service["id"])

    conflict = client.patch(
        f"/api/v1/services/{service['id']}/escalation-policy",
        json={"steps": [{"schedule_id": replacement["id"], "delay_seconds": 60}]},
    )
    assert conflict.status_code == 409

    updated = client.patch(
        f"/api/v1/services/{service['id']}/escalation-policy",
        json={
            "enabled": False,
            "steps": [{"schedule_id": replacement["id"], "delay_seconds": 60}],
        },
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["enabled"] is False
    assert updated.json()["steps"][0]["schedule_id"] == replacement["id"]

    with session_factory() as session:
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation.status == "cancelled"

    reenabled = client.patch(
        f"/api/v1/services/{service['id']}/escalation-policy",
        json={"enabled": True},
    )
    assert reenabled.status_code == 200, reenabled.text
    assert reenabled.json()["enabled"] is True


def test_successful_recovery_cancels_pending_escalation(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    primary = _create_schedule(client, user_id, "Recovery responders")
    service = _create_service(client)
    _create_policy(client, service["id"], primary["id"])
    incident_id = _open_incident(session_factory, service["id"])

    with session_factory() as session:
        session.add(
            CheckJob(
                service_id=service["id"],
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
        incident = session.get(Incident, incident_id)
        escalation = session.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert incident.status == "resolved"
        assert escalation.status == "cancelled"
        assert escalation.cancellation_reason == "incident_resolved"
        assert escalation.next_escalation_at is None
    assert process_one_escalation(session_factory) is False


def test_on_call_writes_reject_foreign_tenant_members_and_schedules(client, session_factory):
    user_id = _create_users(session_factory, count=1)[0]
    foreign_schedule = _create_schedule(client, user_id, "Tenant A private rota")

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Tenant B On-call", "slug": "tenant-b-oncall"},
    )
    assert tenant.status_code == 201, tenant.text
    client.headers["X-API-Key"] = tenant.json()["api_key"]["key"]

    foreign_member_schedule = client.post(
        "/api/v1/on-call/schedules",
        json={
            "name": "Attempted foreign member",
            "rotation_interval_seconds": 604800,
            "member_user_ids": [user_id],
        },
    )
    assert foreign_member_schedule.status_code == 422

    service = _create_service(client)
    foreign_schedule_policy = client.post(
        f"/api/v1/services/{service['id']}/escalation-policy",
        json={
            "name": "Attempted foreign schedule",
            "steps": [{"schedule_id": foreign_schedule["id"], "delay_seconds": 0}],
        },
    )
    assert foreign_schedule_policy.status_code == 422

    foreign_schedule_update = client.patch(
        f"/api/v1/on-call/schedules/{foreign_schedule['id']}",
        json={"enabled": False},
    )
    assert foreign_schedule_update.status_code == 404
