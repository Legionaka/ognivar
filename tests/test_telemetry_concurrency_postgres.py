import hashlib
import json
import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic.config import Config
from fastapi import HTTPException
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from alembic import command
from app.config import get_settings
from app.email_notification_worker import process_one_email_notification
from app.models import (
    CheckJob,
    EmailNotificationDelivery,
    EmailNotificationPreference,
    EmailVerificationToken,
    IdentityEmailDelivery,
    Incident,
    NotificationDelivery,
    Organization,
    OrganizationMembership,
    Service,
    ServiceCheck,
    TelemetryMetric,
    TelemetryPoint,
    TelemetrySeries,
    User,
    WebhookEndpoint,
)
from app.monitor import CheckResult
from app.notification_worker import process_one_notification
from app.rate_limiting import consume_rate_limit
from app.schemas import TelemetryBatchCreate, TelemetryPointCreate
from app.telemetry import ingest_telemetry_batch, prune_expired_telemetry
from app.worker import process_one_job


@pytest.fixture(scope="module")
def postgres_factory():
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    base_url = make_url(database_url)
    if base_url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL concurrency tests require a local disposable test database.")
    if not base_url.database or not base_url.database.endswith("_test"):
        pytest.fail("PostgreSQL concurrency tests require a database name ending in _test.")

    schema_name = f"ognivar_telemetry_concurrency_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url, pool_pre_ping=True)
    test_engine = None
    schema_created = False
    previous_url = os.environ.get("DATABASE_URL")
    previous_unpooled_url = os.environ.get("DATABASE_URL_UNPOOLED")
    try:
        with admin_engine.connect() as connection:
            database_name, server_version = connection.execute(
                text("SELECT current_database(), current_setting('server_version_num')::int")
            ).one()
        if database_name != base_url.database or server_version // 10000 != 17:
            pytest.fail(
                "PostgreSQL concurrency tests require the configured PostgreSQL 17 test DB."
            )

        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
        schema_created = True

        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema_name}"})
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        os.environ["DATABASE_URL"] = isolated_database_url
        os.environ["DATABASE_URL_UNPOOLED"] = isolated_database_url
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        alembic_config = Config(str(repository_root / "alembic.ini"))
        alembic_config.set_main_option("script_location", str(repository_root / "alembic"))
        command.upgrade(alembic_config, "head")

        test_engine = create_engine(isolated_database_url, pool_size=5, max_overflow=5)
        yield sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False), test_engine
    finally:
        get_settings.cache_clear()
        if previous_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous_url
        if previous_unpooled_url is None:
            os.environ.pop("DATABASE_URL_UNPOOLED", None)
        else:
            os.environ["DATABASE_URL_UNPOOLED"] = previous_unpooled_url
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
        admin_engine.dispose()


def _create_service(session_factory, *, name: str = "Concurrency service") -> tuple[str, str]:
    organization_id = str(uuid.uuid4())
    with session_factory() as session:
        organization = Organization(
            id=organization_id,
            name=name,
            slug=f"org-{uuid.uuid4().hex[:12]}",
        )
        service = Service(
            organization_id=organization_id,
            name=name,
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            current_status="unknown",
            next_check_at=datetime.now(UTC) + timedelta(hours=1),
        )
        session.add_all([organization, service])
        session.commit()
        return organization_id, service.id


def _point(
    name: str,
    observed_at: datetime,
    *,
    value: float = 1,
    attributes: dict[str, str] | None = None,
) -> TelemetryPointCreate:
    return TelemetryPointCreate(
        name=name,
        type="gauge",
        value=value,
        observed_at=observed_at,
        attributes=attributes or {},
    )


def _attributes_hash(attributes: dict[str, str]) -> str:
    canonical = json.dumps(attributes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def test_ingestion_racing_retention_keeps_one_consistent_sample(postgres_factory):
    session_factory, engine = postgres_factory
    organization_id, service_id = _create_service(session_factory)
    now = datetime.now(UTC)
    retention_days = 90
    observed_at = now - timedelta(days=retention_days) + timedelta(seconds=90)
    race_at = now - timedelta(days=retention_days) + timedelta(seconds=30)
    expired_at = now - timedelta(days=retention_days) - timedelta(seconds=1)

    with session_factory() as session:
        metric = TelemetryMetric(
            organization_id=organization_id,
            service_id=service_id,
            name="near.retention.boundary",
            metric_type="gauge",
            created_at=now,
            updated_at=now,
        )
        session.add(metric)
        session.flush()
        series = TelemetrySeries(
            metric_id=metric.id,
            attributes={},
            attributes_hash=_attributes_hash({}),
            created_at=now,
            last_seen_at=observed_at,
        )
        session.add(series)
        session.flush()
        expired_series = TelemetrySeries(
            metric_id=metric.id,
            attributes={"source": "expired"},
            attributes_hash=_attributes_hash({"source": "expired"}),
            created_at=now,
            last_seen_at=expired_at,
        )
        session.add(expired_series)
        session.flush()
        session.add(
            TelemetryPoint(series_id=series.id, observed_at=observed_at, value=5, received_at=now)
        )
        session.add(
            TelemetryPoint(
                series_id=expired_series.id,
                observed_at=expired_at,
                value=0,
                received_at=now,
            )
        )
        session.commit()

    ingestion_has_service_lock = threading.Event()
    cleanup_attempted_service_lock = threading.Event()
    allow_ingestion_to_continue = threading.Event()
    ingestion_continued = threading.Event()
    cleanup_deleted_before_ingestion = threading.Event()

    def before_cursor_execute(_connection, _cursor, statement, _parameters, _context, _many):
        normalized = statement.upper()
        thread_name = threading.current_thread().name
        if "FROM SERVICES" in normalized and "FOR UPDATE" in normalized:
            if thread_name.startswith("telemetry-retention"):
                cleanup_attempted_service_lock.set()
        if (
            thread_name.startswith("telemetry-retention")
            and normalized.lstrip().startswith("DELETE FROM TELEMETRY_POINTS")
            and not ingestion_continued.is_set()
        ):
            cleanup_deleted_before_ingestion.set()

    def after_cursor_execute(_connection, _cursor, statement, _parameters, _context, _many):
        if (
            threading.current_thread().name.startswith("telemetry-ingestion")
            and "FROM SERVICES" in statement.upper()
            and "FOR UPDATE" in statement.upper()
        ):
            ingestion_has_service_lock.set()
            if not allow_ingestion_to_continue.wait(timeout=10):
                raise TimeoutError("Timed out waiting to release the ingestion lock gate")
            ingestion_continued.set()

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    event.listen(engine, "after_cursor_execute", after_cursor_execute)
    try:
        with (
            ThreadPoolExecutor(
                max_workers=1,
                thread_name_prefix="telemetry-ingestion",
            ) as ingest_pool,
            ThreadPoolExecutor(
                max_workers=1,
                thread_name_prefix="telemetry-retention",
            ) as cleanup_pool,
        ):
            payload = TelemetryBatchCreate(
                points=[
                    _point("near.retention.boundary", observed_at, value=5),
                    _point("near.retention.boundary", race_at, value=6),
                ]
            )
            ingestion = ingest_pool.submit(
                _ingest_in_fresh_session,
                session_factory,
                organization_id,
                service_id,
                payload,
            )
            assert ingestion_has_service_lock.wait(timeout=10)

            cleanup = cleanup_pool.submit(
                prune_expired_telemetry,
                session_factory,
                retention_days=retention_days,
                batch_size=10,
                now=now + timedelta(seconds=60),
            )
            assert cleanup_attempted_service_lock.wait(timeout=10)
            allow_ingestion_to_continue.set()
            result = ingestion.result(timeout=15)
            assert cleanup.result(timeout=15) <= 10
    finally:
        allow_ingestion_to_continue.set()
        event.remove(engine, "before_cursor_execute", before_cursor_execute)
        event.remove(engine, "after_cursor_execute", after_cursor_execute)

    assert not cleanup_deleted_before_ingestion.is_set()
    assert result.accepted == 1
    assert result.duplicates == 1
    with session_factory() as session:
        metric = session.scalar(
            select(TelemetryMetric).where(
                TelemetryMetric.organization_id == organization_id,
                TelemetryMetric.service_id == service_id,
                TelemetryMetric.name == "near.retention.boundary",
            )
        )
        assert metric is not None
        series_rows = list(
            session.scalars(select(TelemetrySeries).where(TelemetrySeries.metric_id == metric.id))
        )
        assert len(series_rows) == 1
        points = list(
            session.scalars(
                select(TelemetryPoint).where(TelemetryPoint.series_id == series_rows[0].id)
            )
        )
        assert len(points) == 2
        assert {point.observed_at for point in points} == {
            observed_at,
            race_at,
        }
        assert {point.value for point in points} == {5, 6}


def _ingest_in_fresh_session(
    session_factory,
    organization_id: str,
    service_id: str,
    payload: TelemetryBatchCreate,
):
    with session_factory() as session:
        return ingest_telemetry_batch(session, organization_id, service_id, payload)


def _run_concurrent_ingests(session_factory, requests):
    start = threading.Barrier(len(requests))

    def submit(request):
        organization_id, service_id, payload = request
        start.wait(timeout=10)
        try:
            result = _ingest_in_fresh_session(
                session_factory,
                organization_id,
                service_id,
                payload,
            )
            return ("accepted", result)
        except HTTPException as exc:
            return ("rejected", exc.detail["code"])

    with ThreadPoolExecutor(max_workers=len(requests)) as executor:
        futures = [executor.submit(submit, request) for request in requests]
        return [future.result(timeout=20) for future in futures]


def test_concurrent_metric_limit_requests_are_serialized_and_atomic(postgres_factory):
    session_factory, _engine = postgres_factory
    organization_id, service_id = _create_service(session_factory, name="Metric limit service")
    now = datetime.now(UTC)
    with session_factory() as session:
        session.add_all(
            [
                TelemetryMetric(
                    organization_id=organization_id,
                    service_id=service_id,
                    name=f"metric.seed.{index}",
                    metric_type="gauge",
                    created_at=now,
                    updated_at=now,
                )
                for index in range(99)
            ]
        )
        session.commit()

    requests = [
        (
            organization_id,
            service_id,
            TelemetryBatchCreate(
                points=[_point(f"metric.race.{index}", now - timedelta(seconds=1))]
            ),
        )
        for index in range(2)
    ]
    results = _run_concurrent_ingests(session_factory, requests)
    assert [status for status, _result in results].count("accepted") == 1
    rejected = [value for status, value in results if status == "rejected"]
    assert rejected == ["metric_limit_reached"]

    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count(TelemetryMetric.id)).where(
                    TelemetryMetric.service_id == service_id
                )
            )
            == 100
        )
        assert (
            session.scalar(
                select(func.count(TelemetryMetric.id)).where(
                    TelemetryMetric.service_id == service_id,
                    TelemetryMetric.name.like("metric.race.%"),
                )
            )
            == 1
        )


def test_concurrent_series_limit_requests_rollback_entire_losing_batch(postgres_factory):
    session_factory, _engine = postgres_factory
    organization_id, service_id = _create_service(session_factory, name="Series limit service")
    now = datetime.now(UTC)
    with session_factory() as session:
        metric = TelemetryMetric(
            organization_id=organization_id,
            service_id=service_id,
            name="series.race",
            metric_type="gauge",
            created_at=now,
            updated_at=now,
        )
        session.add(metric)
        session.flush()
        session.add_all(
            [
                TelemetrySeries(
                    metric_id=metric.id,
                    attributes={"slot": str(index)},
                    attributes_hash=_attributes_hash({"slot": str(index)}),
                    created_at=now,
                    last_seen_at=now,
                )
                for index in range(99)
            ]
        )
        session.commit()

    requests = [
        (
            organization_id,
            service_id,
            TelemetryBatchCreate(
                points=[
                    _point(
                        "series.race",
                        now - timedelta(seconds=1),
                        attributes={"slot": f"race-{index}"},
                    ),
                    _point(
                        f"metric.rollback.{index}",
                        now - timedelta(seconds=1),
                    ),
                ]
            ),
        )
        for index in range(2)
    ]
    results = _run_concurrent_ingests(session_factory, requests)
    assert [status for status, _result in results].count("accepted") == 1
    rejected = [value for status, value in results if status == "rejected"]
    assert rejected == ["series_limit_reached"]

    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count(TelemetrySeries.id)).where(
                    TelemetrySeries.metric_id
                    == select(TelemetryMetric.id)
                    .where(
                        TelemetryMetric.service_id == service_id,
                        TelemetryMetric.name == "series.race",
                    )
                    .scalar_subquery()
                )
            )
            == 100
        )
        assert (
            session.scalar(
                select(func.count(TelemetryMetric.id)).where(
                    TelemetryMetric.service_id == service_id
                )
            )
            == 2
        )
        assert (
            session.scalar(
                select(func.count(TelemetryMetric.id)).where(
                    TelemetryMetric.service_id == service_id,
                    TelemetryMetric.name.like("metric.rollback.%"),
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count(TelemetryPoint.id))
                .join(TelemetrySeries, TelemetrySeries.id == TelemetryPoint.series_id)
                .join(TelemetryMetric, TelemetryMetric.id == TelemetrySeries.metric_id)
                .where(TelemetryMetric.service_id == service_id)
            )
            == 2
        )


def test_concurrent_rate_limit_requests_are_atomic(postgres_factory):
    session_factory, _engine = postgres_factory
    now = datetime.now(UTC)
    start = threading.Barrier(12)

    def consume():
        start.wait(timeout=10)
        return consume_rate_limit(
            session_factory,
            bucket_name="concurrent-login",
            client_address="198.51.100.42",
            limit=5,
            window_seconds=60,
            hash_key="postgres-concurrency-test-key",
            now=now,
        )

    with ThreadPoolExecutor(max_workers=12) as executor:
        decisions = list(executor.map(lambda _index: consume(), range(12)))

    assert sum(decision.allowed for decision in decisions) == 5
    assert sum(not decision.allowed for decision in decisions) == 7
    assert min(decision.remaining for decision in decisions) == 0


def _expire_delivery_lease(session_factory, model, delivery_id: str) -> None:
    with session_factory() as session:
        delivery = session.get(model, delivery_id)
        assert delivery is not None
        delivery.locked_at = datetime.now(UTC) - timedelta(seconds=5)
        session.commit()


def test_check_worker_discards_stale_result_after_postgres_lease_reclaim(postgres_factory):
    session_factory, _engine = postgres_factory
    _organization_id, service_id = _create_service(session_factory, name="Worker lease race")
    now = datetime.now(UTC)
    with session_factory() as session:
        job = CheckJob(service_id=service_id, status="queued", run_after=now)
        session.add(job)
        session.commit()
        job_id = job.id

    first_started = threading.Event()
    release_first = threading.Event()

    def stale_checker(_url, _timeout):
        first_started.set()
        if not release_first.wait(timeout=10):
            raise TimeoutError("stale check worker was not released")
        return CheckResult("down", 503, 99.0, "stale attempt")

    with ThreadPoolExecutor(max_workers=1) as executor:
        stale_attempt = executor.submit(
            process_one_job,
            session_factory,
            stale_checker,
            0,
        )
        assert first_started.wait(timeout=10)
        try:
            _expire_delivery_lease(session_factory, CheckJob, job_id)
            assert process_one_job(
                session_factory,
                checker=lambda _url, _timeout: CheckResult("up", 200, 5.0, None),
                lease_seconds=0,
            )
        finally:
            release_first.set()
        assert stale_attempt.result(timeout=10)

    with session_factory() as session:
        job = session.get(CheckJob, job_id)
        service = session.get(Service, service_id)
        checks = list(
            session.scalars(select(ServiceCheck).where(ServiceCheck.service_id == service_id))
        )
        assert job.status == "completed"
        assert job.attempt_count == 2
        assert service.current_status == "up"
        assert len(checks) == 1
        assert checks[0].status == "up"
        assert checks[0].status_code == 200


def _create_webhook_delivery(session_factory) -> tuple[str, str]:
    organization_id, service_id = _create_service(
        session_factory,
        name="Webhook lease race",
    )
    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id=organization_id,
            service_id=service_id,
            status="open",
            failure_count=1,
            started_at=now,
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        endpoint = WebhookEndpoint(
            organization_id=organization_id,
            name="Lease race receiver",
            url="https://hooks.example.com/lease-race",
            event_types=["incident.opened"],
            enabled=True,
            created_at=now,
            updated_at=now,
        )
        session.add_all([incident, endpoint])
        session.flush()
        delivery = NotificationDelivery(
            organization_id=organization_id,
            endpoint_id=endpoint.id,
            incident_id=incident.id,
            event_type="incident.opened",
            idempotency_key=f"{incident.id}:incident.opened",
            payload={"event": "incident.opened"},
            status="queued",
            attempt_count=0,
            available_at=now - timedelta(seconds=1),
            created_at=now,
            updated_at=now,
        )
        session.add(delivery)
        session.commit()
        return delivery.id, delivery.idempotency_key


def test_webhook_worker_discards_stale_result_after_postgres_lease_reclaim(postgres_factory):
    session_factory, _engine = postgres_factory
    delivery_id, idempotency_key = _create_webhook_delivery(session_factory)
    first_started = threading.Event()
    release_first = threading.Event()
    observed_keys: list[str] = []

    def stale_sender(_url, _payload, _endpoint_id, _delivery_id, key, _timeout):
        observed_keys.append(key)
        first_started.set()
        if not release_first.wait(timeout=10):
            raise TimeoutError("stale webhook worker was not released")
        return 503

    def current_sender(_url, _payload, _endpoint_id, _delivery_id, key, _timeout):
        observed_keys.append(key)
        return 204

    with ThreadPoolExecutor(max_workers=1) as executor:
        stale_attempt = executor.submit(
            process_one_notification,
            session_factory,
            stale_sender,
            0,
        )
        assert first_started.wait(timeout=10)
        try:
            _expire_delivery_lease(session_factory, NotificationDelivery, delivery_id)
            assert process_one_notification(
                session_factory,
                sender=current_sender,
                lease_seconds=0,
            )
        finally:
            release_first.set()
        assert stale_attempt.result(timeout=10)

    with session_factory() as session:
        delivery = session.get(NotificationDelivery, delivery_id)
        assert delivery.status == "delivered"
        assert delivery.attempt_count == 2
        assert delivery.response_status_code == 204
        assert delivery.delivered_at is not None
        assert delivery.last_error is None
    assert observed_keys == [idempotency_key, idempotency_key]


def test_email_worker_discards_stale_result_after_postgres_lease_reclaim(
    postgres_factory,
    monkeypatch,
):
    session_factory, _engine = postgres_factory
    monkeypatch.setattr("app.email_notification_worker.email_delivery_configured", lambda: True)
    monkeypatch.setattr(
        "app.email_notification_worker.identity_email_delivery_configured",
        lambda: False,
    )
    organization_id = str(uuid.uuid4())
    user_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    with session_factory() as session:
        organization = Organization(
            id=organization_id,
            name="Email lease race",
            slug=f"email-lease-{uuid.uuid4().hex[:12]}",
            created_at=now,
        )
        user = User(
            id=user_id,
            email=f"{uuid.uuid4().hex[:12]}@example.test",
            display_name="Lease Race Recipient",
            password_hash="unused-test-hash",
            created_at=now,
        )
        session.add_all([organization, user])
        session.flush()
        membership = OrganizationMembership(
            organization_id=organization_id,
            user_id=user_id,
            role="member",
            created_at=now,
            updated_at=now,
        )
        preference = EmailNotificationPreference(
            organization_id=organization_id,
            user_id=user_id,
            incident_notifications_enabled=True,
            slo_alert_notifications_enabled=False,
            created_at=now,
            updated_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(preference)
        session.flush()
        delivery = EmailNotificationDelivery(
            organization_id=organization_id,
            recipient_user_id=user_id,
            event_type="incident.opened",
            idempotency_key=f"{organization_id}:incident.opened:{user_id}",
            payload={"subject": "Incident opened", "text": "A monitored service is down."},
            status="queued",
            attempt_count=0,
            available_at=now - timedelta(seconds=1),
            created_at=now,
            updated_at=now,
        )
        session.add(delivery)
        session.commit()
        delivery_id = delivery.id
        idempotency_key = delivery.idempotency_key

    first_started = threading.Event()
    release_first = threading.Event()
    observed_keys: list[str] = []

    def stale_sender(_recipient, _subject, _body, key, _timeout):
        observed_keys.append(key)
        first_started.set()
        if not release_first.wait(timeout=10):
            raise TimeoutError("stale email worker was not released")
        return 500

    def current_sender(_recipient, _subject, _body, key, _timeout):
        observed_keys.append(key)
        return 202

    with ThreadPoolExecutor(max_workers=1) as executor:
        stale_attempt = executor.submit(
            process_one_email_notification,
            session_factory,
            stale_sender,
            0,
        )
        assert first_started.wait(timeout=10)
        try:
            _expire_delivery_lease(session_factory, EmailNotificationDelivery, delivery_id)
            assert process_one_email_notification(
                session_factory,
                sender=current_sender,
                lease_seconds=0,
            )
        finally:
            release_first.set()
        assert stale_attempt.result(timeout=10)

    with session_factory() as session:
        delivery = session.get(EmailNotificationDelivery, delivery_id)
        assert delivery.status == "delivered"
        assert delivery.attempt_count == 2
        assert delivery.response_status_code == 202
        assert delivery.delivered_at is not None
        assert delivery.last_error is None
    assert observed_keys == [idempotency_key, idempotency_key]


def test_identity_email_worker_discards_stale_result_after_postgres_lease_reclaim(
    postgres_factory,
    monkeypatch,
):
    session_factory, _engine = postgres_factory
    monkeypatch.setattr("app.email_notification_worker.email_delivery_configured", lambda: True)
    monkeypatch.setattr(
        "app.email_notification_worker.identity_email_delivery_configured",
        lambda: True,
    )
    monkeypatch.setattr(
        "app.email_notification_worker.get_settings",
        lambda: SimpleNamespace(
            ognivar_identity_token_key="postgres-worker-race-test-key",
            email_timeout_seconds=5.0,
        ),
    )
    monkeypatch.setattr(
        "app.email_notification_worker.derive_identity_token",
        lambda _event_type, _token_id, _key: "test-identity-token",
    )
    monkeypatch.setattr(
        "app.email_notification_worker.build_identity_action_url",
        lambda _event_type, _raw_token: "https://app.example.test/actions/verify-email",
    )
    monkeypatch.setattr(
        "app.email_notification_worker.build_identity_email",
        lambda *_args, **_kwargs: ("Verify your email", "Test verification message"),
    )

    user_id = str(uuid.uuid4())
    token_id = str(uuid.uuid4())
    now = datetime.now(UTC)
    email = f"{uuid.uuid4().hex[:12]}@example.test"
    with session_factory() as session:
        user = User(
            id=user_id,
            email=email,
            display_name="Identity Lease Recipient",
            password_hash="unused-test-hash",
            created_at=now,
        )
        token = EmailVerificationToken(
            id=token_id,
            user_id=user_id,
            email=email,
            token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )
        session.add(user)
        session.flush()
        session.add(token)
        session.flush()
        delivery = IdentityEmailDelivery(
            user_id=user_id,
            event_type="email_verification",
            token_id=token_id,
            idempotency_key=f"email_verification:{token_id}",
            payload={
                "expires_at": (now + timedelta(minutes=30)).isoformat(),
                "expires_minutes": 30,
            },
            status="queued",
            attempt_count=0,
            available_at=now - timedelta(seconds=1),
            created_at=now,
            updated_at=now,
        )
        session.add(delivery)
        session.commit()
        delivery_id = delivery.id
        idempotency_key = delivery.idempotency_key

    first_started = threading.Event()
    release_first = threading.Event()
    observed_keys: list[str] = []

    def stale_sender(_recipient, _subject, _body, key, _timeout):
        observed_keys.append(key)
        first_started.set()
        if not release_first.wait(timeout=10):
            raise TimeoutError("stale identity-email worker was not released")
        return 500

    def current_sender(_recipient, _subject, _body, key, _timeout):
        observed_keys.append(key)
        return 202

    with ThreadPoolExecutor(max_workers=1) as executor:
        stale_attempt = executor.submit(
            process_one_email_notification,
            session_factory,
            stale_sender,
            0,
        )
        assert first_started.wait(timeout=10)
        try:
            _expire_delivery_lease(session_factory, IdentityEmailDelivery, delivery_id)
            assert process_one_email_notification(
                session_factory,
                sender=current_sender,
                lease_seconds=0,
            )
        finally:
            release_first.set()
        assert stale_attempt.result(timeout=10)

    with session_factory() as session:
        delivery = session.get(IdentityEmailDelivery, delivery_id)
        assert delivery.status == "delivered"
        assert delivery.attempt_count == 2
        assert delivery.response_status_code == 202
        assert delivery.delivered_at is not None
        assert delivery.last_error is None
    assert observed_keys == [idempotency_key, idempotency_key]
