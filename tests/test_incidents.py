from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import worker as worker_module
from app.models import (
    AuditEvent,
    Incident,
    IncidentEvent,
    Service,
    ServiceCheck,
)
from app.monitor import CheckResult
from app.worker import process_one_job


def _create_service(
    session_factory,
    organization_id="test-default-organization",
    **service_settings,
):
    now = datetime.now(UTC)
    with session_factory() as session:
        service = Service(
            organization_id=organization_id,
            name="Incident test service",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            current_status="unknown",
            **service_settings,
            next_check_at=now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        )
        session.add(service)
        session.commit()
        session.refresh(service)
        return service.id


def _enqueue_check(session_factory, service_id):
    from app.models import CheckJob

    with session_factory() as session:
        session.add(
            CheckJob(
                service_id=service_id,
                status="queued",
                run_after=datetime.now(UTC) - timedelta(seconds=1),
            )
        )
        session.commit()


def _run_check(session_factory, service_id, status, status_code):
    _enqueue_check(session_factory, service_id)

    def checker(_url, _timeout):
        return CheckResult(
            status,
            status_code,
            10.0,
            None if status == "up" else f"HTTP {status_code}",
        )

    assert process_one_job(session_factory, checker=checker) is True


def test_repeated_failures_deduplicate_and_recovery_resolves_incident(session_factory):
    service_id = _create_service(session_factory)

    _run_check(session_factory, service_id, "down", 503)
    _run_check(session_factory, service_id, "down", 502)

    with session_factory() as session:
        incidents = list(session.scalars(select(Incident).where(Incident.service_id == service_id)))
        assert len(incidents) == 1
        incident = incidents[0]
        assert incident.status == "open"
        assert incident.failure_count == 2
        assert incident.last_check_id is not None
        assert [event.event_type for event in incident.events] == ["opened"]
        opened_audits = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "incident.opened",
                    AuditEvent.target_id == incident.id,
                )
            )
        )
        assert len(opened_audits) == 1

    _run_check(session_factory, service_id, "up", 200)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "open"
        assert incident.resolved_at is None

    _run_check(session_factory, service_id, "up", 200)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "resolved"
        assert incident.resolved_at is not None
        assert incident.resolution_check_id is not None
        assert [event.event_type for event in incident.events] == ["opened", "resolved"]
        resolved_audits = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "incident.resolved",
                    AuditEvent.target_id == incident.id,
                )
            )
        )
        assert len(resolved_audits) == 1

    # A later outage is a new incident, not a reopening of the resolved record.
    _run_check(session_factory, service_id, "down", 503)
    _run_check(session_factory, service_id, "down", 503)
    with session_factory() as session:
        incidents = list(
            session.scalars(
                select(Incident)
                .where(Incident.service_id == service_id)
                .order_by(Incident.started_at)
            )
        )
        assert len(incidents) == 2
        assert [item.status for item in incidents] == ["resolved", "open"]
        assert sum(item.status in {"open", "acknowledged"} for item in incidents) == 1
        checks = list(
            session.scalars(select(ServiceCheck).where(ServiceCheck.service_id == service_id))
        )
        assert len(checks) == 6


def test_acknowledged_incident_continues_deduplicating_until_recovery(session_factory):
    service_id = _create_service(session_factory)
    _run_check(session_factory, service_id, "down", 503)
    _run_check(session_factory, service_id, "down", 503)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        incident.status = "acknowledged"
        incident.acknowledged_at = datetime.now(UTC)
        session.commit()

    _run_check(session_factory, service_id, "down", 502)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "acknowledged"
        assert incident.failure_count == 3

    _run_check(session_factory, service_id, "up", 200)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "acknowledged"

    _run_check(session_factory, service_id, "up", 200)

    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "resolved"


def test_configurable_failure_and_recovery_thresholds(session_factory):
    service_id = _create_service(
        session_factory,
        failure_threshold=3,
        recovery_threshold=2,
    )

    _run_check(session_factory, service_id, "down", 503)
    _run_check(session_factory, service_id, "down", 503)
    with session_factory() as session:
        assert (
            list(session.scalars(select(Incident).where(Incident.service_id == service_id))) == []
        )
        service = session.get(Service, service_id)
        assert service.consecutive_failure_count == 2

    # A successful check breaks the failure streak; a partial failure run must not open.
    _run_check(session_factory, service_id, "up", 200)
    _run_check(session_factory, service_id, "down", 503)
    _run_check(session_factory, service_id, "down", 503)
    with session_factory() as session:
        assert (
            list(session.scalars(select(Incident).where(Incident.service_id == service_id))) == []
        )

    _run_check(session_factory, service_id, "down", 503)
    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "open"
        assert incident.failure_count == 3

    _run_check(session_factory, service_id, "up", 200)
    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "open"

    _run_check(session_factory, service_id, "up", 200)
    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident.status == "resolved"


def test_flapping_is_detected_without_hiding_a_sustained_outage(session_factory, monkeypatch):
    class MonotonicDateTime(datetime):
        current = datetime.now(UTC)

        @classmethod
        def now(cls, tz=None):
            cls.current = cls.current + timedelta(milliseconds=10)
            return cls.current.astimezone(tz) if tz else cls.current.replace(tzinfo=None)

    # Coarse host clocks can give consecutive checks identical timestamps.
    monkeypatch.setattr(worker_module, "datetime", MonotonicDateTime)
    service_id = _create_service(session_factory)

    for status, code in [
        ("down", 503),
        ("up", 200),
        ("down", 503),
        ("up", 200),
        ("down", 503),
    ]:
        _run_check(session_factory, service_id, status, code)

    with session_factory() as session:
        service = session.get(Service, service_id)
        assert service.is_flapping is True
        assert service.flapping_since is not None
        assert service.consecutive_failure_count == 1
        assert (
            list(session.scalars(select(Incident).where(Incident.service_id == service_id))) == []
        )
        started = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "service.flapping_started",
                    AuditEvent.target_id == service_id,
                )
            )
        )
        assert len(started) == 1
        assert started[0].details["transition_count"] == 4

    # Hysteresis still opens a real incident once failures are sustained, even while flapping.
    _run_check(session_factory, service_id, "down", 503)
    with session_factory() as session:
        incident = session.scalar(select(Incident).where(Incident.service_id == service_id))
        assert incident is not None
        assert incident.status == "open"
        assert incident.failure_count == 2


def test_incident_api_is_tenant_scoped_and_acknowledgement_is_idempotent(client, session_factory):
    service = client.post(
        "/api/v1/services",
        json={"name": "API incident service", "url": "https://example.com"},
    ).json()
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
        session.add(
            IncidentEvent(
                organization_id=incident.organization_id,
                incident_id=incident.id,
                event_type="opened",
                message="Service failed its health check.",
                details={"status_code": 503},
                created_at=now,
            )
        )
        session.commit()
        incident_id = incident.id

    listed = client.get("/api/v1/incidents")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["id"] == incident_id

    detail = client.get(f"/api/v1/incidents/{incident_id}")
    assert detail.status_code == 200
    assert [event["event_type"] for event in detail.json()["events"]] == ["opened"]

    read_only = client.post(
        "/api/v1/api-keys",
        json={"name": "Incident read-only", "scopes": ["monitor:read"]},
    ).json()
    forbidden = client.post(
        f"/api/v1/incidents/{incident_id}/acknowledge",
        headers={"X-API-Key": read_only["key"]},
    )
    assert forbidden.status_code == 403

    acknowledged = client.post(f"/api/v1/incidents/{incident_id}/acknowledge")
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"

    repeated = client.post(f"/api/v1/incidents/{incident_id}/acknowledge")
    assert repeated.status_code == 200
    with session_factory() as session:
        stored = session.get(Incident, incident_id)
        assert stored.status == "acknowledged"
        assert [event.event_type for event in stored.events] == ["opened", "acknowledged"]
        audit = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "incident.acknowledged",
                    AuditEvent.target_id == incident_id,
                )
            )
        )
        assert len(audit) == 1

    filtered = client.get("/api/v1/incidents?status=acknowledged")
    assert filtered.status_code == 200
    assert [item["id"] for item in filtered.json()] == [incident_id]
    assert client.get("/api/v1/incidents?status=unknown").status_code == 422

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Another Tenant", "slug": "another-tenant"},
    ).json()
    client.headers["X-API-Key"] = tenant["api_key"]["key"]
    assert client.get("/api/v1/incidents").json() == []
    assert client.get(f"/api/v1/incidents/{incident_id}").status_code == 404
    assert client.post(f"/api/v1/incidents/{incident_id}/acknowledge").status_code == 404


def test_resolved_incident_cannot_be_acknowledged(client, session_factory):
    service = client.post(
        "/api/v1/services",
        json={"name": "Resolved service", "url": "https://example.org"},
    ).json()
    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="resolved",
            failure_count=1,
            started_at=now - timedelta(minutes=1),
            last_failure_at=now - timedelta(minutes=1),
            resolved_at=now,
            created_at=now - timedelta(minutes=1),
            updated_at=now,
        )
        session.add(incident)
        session.commit()
        incident_id = incident.id
    response = client.post(f"/api/v1/incidents/{incident_id}/acknowledge")
    assert response.status_code == 409
