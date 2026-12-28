import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.metrics import build_queue_diagnostics_registry, collect_queue_diagnostics
from app.models import (
    CheckJob,
    EmailNotificationDelivery,
    Incident,
    IncidentEscalation,
    IncidentEscalationPolicy,
    NotificationDelivery,
    Organization,
    OrganizationMembership,
    Service,
    User,
    WebhookEndpoint,
)


def _postgres_url() -> str | None:
    return os.getenv("OGNIVAR_TEST_POSTGRES_URL")


@pytest.mark.skipif(not _postgres_url(), reason="OGNIVAR_TEST_POSTGRES_URL is not configured")
def test_postgres_queue_diagnostics_accuracy_and_recovery(monkeypatch):
    engine = create_engine(_postgres_url())
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        now = datetime.now(UTC)
        with factory() as session:
            org = Organization(
                id="pg-diag-org",
                name="PG Diag Org",
                slug="pg-diag-org",
                created_at=now,
            )
            svc = Service(
                id="pg-diag-svc",
                organization_id=org.id,
                name="PG Diag Svc",
                url="https://example.com/health",
                monitor_interval_seconds=60,
                timeout_seconds=5.0,
                monitor_enabled=True,
                next_check_at=now + timedelta(minutes=5),
                created_at=now,
                updated_at=now,
            )
            endpoint = WebhookEndpoint(
                id="pg-wh-1",
                organization_id=org.id,
                name="PG Webhook",
                url="https://hooks.example.com/pg",
                event_types=["incident.opened"],
                enabled=True,
                created_at=now,
                updated_at=now,
            )
            user = User(
                id="pg-user-1",
                email="pgdiag@example.com",
                display_name="PG Diag User",
                password_hash="not-used",
                created_at=now,
            )
            incident = Incident(
                id="pg-inc-1",
                organization_id=org.id,
                service_id=svc.id,
                status="open",
                failure_count=2,
                started_at=now - timedelta(minutes=5),
                last_failure_at=now - timedelta(minutes=2),
                created_at=now - timedelta(minutes=5),
                updated_at=now - timedelta(minutes=2),
            )
            policy = IncidentEscalationPolicy(
                id="pg-pol-1",
                organization_id=org.id,
                service_id=svc.id,
                name="PG Policy",
                enabled=True,
                created_at=now,
                updated_at=now,
            )
            session.add_all([org, user])
            session.flush()
            session.add_all([svc, endpoint])
            session.flush()
            session.add_all([incident, policy])
            session.flush()
            session.add(
                OrganizationMembership(
                    id="pg-mem-1",
                    organization_id=org.id,
                    user_id=user.id,
                    role="member",
                    created_at=now,
                )
            )
            session.flush()
            session.add_all(
                [
                    CheckJob(
                        id="pg-job-queued",
                        service_id=svc.id,
                        status="queued",
                        run_after=now - timedelta(seconds=10),
                        created_at=now - timedelta(seconds=75),
                    ),
                    CheckJob(
                        id="pg-job-expired",
                        service_id=svc.id,
                        status="running",
                        locked_at=now - timedelta(seconds=180),
                        run_after=now - timedelta(seconds=180),
                        created_at=now - timedelta(seconds=180),
                    ),
                    NotificationDelivery(
                        id="pg-notif-dead",
                        organization_id=org.id,
                        endpoint_id=endpoint.id,
                        incident_id=incident.id,
                        event_type="incident.opened",
                        idempotency_key="pg-dead-1",
                        payload={"event": "incident.opened"},
                        status="dead",
                        available_at=now - timedelta(seconds=100),
                        created_at=now - timedelta(seconds=100),
                    ),
                    EmailNotificationDelivery(
                        id="pg-email-queued",
                        organization_id=org.id,
                        recipient_user_id=user.id,
                        event_type="incident.opened",
                        idempotency_key="pg-email-1",
                        payload={"subject": "s", "text": "t"},
                        status="queued",
                        available_at=now - timedelta(seconds=40),
                        created_at=now - timedelta(seconds=40),
                    ),
                    IncidentEscalation(
                        id="pg-esc-due",
                        organization_id=org.id,
                        incident_id=incident.id,
                        policy_id=policy.id,
                        status="active",
                        current_step_number=1,
                        next_escalation_at=now - timedelta(seconds=30),
                        created_at=now - timedelta(seconds=60),
                        updated_at=now - timedelta(seconds=60),
                    ),
                ]
            )
            session.commit()

            snapshot = collect_queue_diagnostics(session, lease_seconds=90, now=now)
            assert snapshot.pending_counts == {
                "check_job": 1,
                "webhook_notification": 0,
                "email_notification": 1,
                "escalation": 1,
            }
            assert snapshot.expired_leases == {
                "check_job": 1,
                "webhook_notification": 0,
                "email_notification": 0,
            }
            assert snapshot.dead_notifications == {"webhook": 1, "email": 0}
            assert snapshot.oldest_pending_age_seconds["check_job"] == pytest.approx(75.0, abs=1.0)

            # Failure in diagnostics rolls back cleanly and subsequent scrape recovers.
            def fail_diagnostics(*_a, **_kw):
                session.execute(text("SELECT 1 / 0"))

            monkeypatch.setattr("app.metrics.collect_queue_diagnostics", fail_diagnostics)
            failed_registry = build_queue_diagnostics_registry(session, lease_seconds=90)
            failed_samples = {
                family.name: [s.value for s in family.samples]
                for family in failed_registry.collect()
            }
            assert failed_samples == {"ognivar_queue_diagnostics_available": [0.0]}

            # Session remains usable after rollback and recovers on the next scrape.
            monkeypatch.undo()
            recovered_registry = build_queue_diagnostics_registry(session, lease_seconds=90)
            recovered_samples = {
                family.name: [s.value for s in family.samples]
                for family in recovered_registry.collect()
            }
            assert recovered_samples["ognivar_queue_diagnostics_available"] == [1.0]
            assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()
