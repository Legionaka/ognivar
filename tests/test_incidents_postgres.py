import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models import (
    AuditEvent,
    CheckJob,
    Incident,
    IncidentEvent,
    Organization,
    Service,
    ServiceCheck,
)
from app.monitor import CheckResult
from app.worker import process_one_job


@pytest.fixture(scope="module")
def postgres_session_factory():
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("PostgreSQL integration database is not configured")

    engine = create_engine(database_url, pool_size=8, max_overflow=4)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    now = datetime.now(UTC)
    with factory() as session:
        session.add(
            Organization(
                id="postgres-incident-test-org",
                name="PostgreSQL Incident Tests",
                slug="postgres-incident-tests",
                created_at=now,
            )
        )
        session.commit()

    yield factory

    Base.metadata.drop_all(engine)
    engine.dispose()


def test_concurrent_failed_checks_create_one_active_incident(postgres_session_factory):
    factory = postgres_session_factory
    now = datetime.now(UTC)
    with factory() as session:
        service = Service(
            organization_id="postgres-incident-test-org",
            name="Concurrent check service",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            current_status="unknown",
            next_check_at=now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        )
        session.add(service)
        session.flush()
        service_id = service.id
        session.add_all(
            [
                CheckJob(
                    service_id=service_id,
                    status="queued",
                    run_after=now - timedelta(seconds=1),
                    created_at=now - timedelta(milliseconds=2),
                ),
                CheckJob(
                    service_id=service_id,
                    status="queued",
                    run_after=now - timedelta(seconds=1),
                    created_at=now - timedelta(milliseconds=1),
                ),
            ]
        )
        session.commit()

    barrier = threading.Barrier(2)

    def checker(_url, _timeout):
        barrier.wait(timeout=15)
        return CheckResult("down", 503, 5.0, "HTTP 503")

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(process_one_job, factory, checker=checker),
            executor.submit(process_one_job, factory, checker=checker),
        ]
        assert [future.result(timeout=30) for future in futures] == [True, True]

    with factory() as session:
        active = list(
            session.scalars(
                select(Incident).where(
                    Incident.service_id == service_id,
                    Incident.status.in_(("open", "acknowledged")),
                )
            )
        )
        assert len(active) == 1
        assert active[0].failure_count == 2
        assert (
            session.scalar(
                select(func.count(ServiceCheck.id)).where(ServiceCheck.service_id == service_id)
            )
            == 2
        )
        assert (
            session.scalar(
                select(func.count(IncidentEvent.id)).where(
                    IncidentEvent.incident_id == active[0].id,
                    IncidentEvent.event_type == "opened",
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.organization_id == "postgres-incident-test-org",
                    AuditEvent.action == "incident.opened",
                )
            )
            == 1
        )
