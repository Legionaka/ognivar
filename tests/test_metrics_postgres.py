import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.metrics import build_queue_diagnostics_registry, collect_queue_diagnostics
from app.models import CheckJob, Organization, Service


def _postgres_url() -> str | None:
    return os.getenv("OGNIVAR_TEST_POSTGRES_URL")


@pytest.mark.skipif(not _postgres_url(), reason="OGNIVAR_TEST_POSTGRES_URL is not configured")
def test_postgres_queue_diagnostics_accuracy_and_timeout_isolation():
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
            session.add_all([org, svc])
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
                ]
            )
            session.commit()

            snapshot = collect_queue_diagnostics(session, lease_seconds=90, now=now)
            assert snapshot.pending_counts["check_job"] == 1
            assert snapshot.expired_leases["check_job"] == 1
            assert snapshot.oldest_pending_age_seconds["check_job"] == pytest.approx(75.0, abs=1.0)

            registry = build_queue_diagnostics_registry(session, lease_seconds=90)
            samples = {
                family.name: [s.value for s in family.samples] for family in registry.collect()
            }
            assert samples["ognivar_queue_diagnostics_available"] == [1.0]
            assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()
