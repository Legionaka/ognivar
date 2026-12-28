from datetime import UTC, datetime, timedelta
from threading import Event

import pytest
from conftest import DEFAULT_TEST_KEY, DEFAULT_TEST_ORGANIZATION_ID
from fastapi.testclient import TestClient
from prometheus_client.exposition import generate_latest
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy.orm import sessionmaker

from app.api import create_app
from app.config import get_settings
from app.database import get_session
from app.metrics import HttpMetrics, WorkerMetrics
from app.models import (
    CheckJob,
    EmailNotificationDelivery,
    Incident,
    IncidentEscalation,
    IncidentEscalationPolicy,
    NotificationDelivery,
    Service,
    User,
    WebhookEndpoint,
)
from app.monitor import CheckResult
from app.notification_worker import process_one_notification
from app.worker import process_one_job, run_forever, run_once


def _parse_metrics(text: str | bytes) -> dict[str, list[tuple[dict[str, str], float]]]:
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    parsed: dict[str, list[tuple[dict[str, str], float]]] = {}
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            parsed.setdefault(sample.name, []).append((dict(sample.labels), float(sample.value)))
    return parsed


def _build_client(session_factory: sessionmaker, *, client_host: str = "127.0.0.1") -> TestClient:
    application = create_app()
    application.state.rate_limit_session_factory = session_factory

    def override_session():
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_session] = override_session
    test_client = TestClient(application, client=(client_host, 50000))
    test_client.headers.update({"X-API-Key": DEFAULT_TEST_KEY})
    return test_client


def test_http_metrics_record_status_classes_duration_and_bounded_labels(
    session_factory, monkeypatch
):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        with _build_client(session_factory, client_host="127.0.0.1") as client:
            assert client.get("/health").status_code == 200
            assert client.get("/api/v1/services/does-not-exist?secret=abc").status_code == 404
            assert client.get("/definitely-not-a-route/secret-token-123?pw=xyz").status_code == 404
            assert client.request("PURGE", "/health").status_code == 405

            metrics_response = client.get("/metrics")
            assert metrics_response.status_code == 200
            assert metrics_response.headers["Cache-Control"] == "no-store"
            body = metrics_response.text

        assert "secret-token-123" not in body
        assert "pw=xyz" not in body
        assert "does-not-exist" not in body

        parsed = _parse_metrics(body)
        request_samples = parsed["ognivar_http_requests_total"]
        assert (
            {"method": "GET", "route": "/health", "status_class": "2xx"},
            1.0,
        ) in request_samples
        assert (
            {"method": "GET", "route": "/api/v1/services/{service_id}", "status_class": "4xx"},
            1.0,
        ) in request_samples
        assert (
            {"method": "GET", "route": "unmatched", "status_class": "4xx"},
            1.0,
        ) in request_samples
        assert (
            {"method": "OTHER", "route": "/health", "status_class": "4xx"},
            1.0,
        ) in request_samples

        duration_counts = parsed["ognivar_http_request_duration_seconds_count"]
        assert (
            {"method": "GET", "route": "/health", "status_class": "2xx"},
            1.0,
        ) in duration_counts
        # The /metrics scrape itself is in progress while rendering, then returns to 0.
        assert parsed["ognivar_http_requests_in_progress"] == [({}, 1.0)]
        assert client.app.state.http_metrics.requests_in_progress._value.get() == 0.0
    finally:
        get_settings.cache_clear()


def test_metrics_endpoint_access_restrictions_and_disabled_state(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        # External direct client is rejected by default loopback allowlist.
        with _build_client(session_factory, client_host="203.0.113.25") as external_client:
            assert external_client.get("/metrics").status_code == 403

        # Trusted proxy forwarding an external client IP is also rejected.
        with _build_client(session_factory, client_host="127.0.0.1") as proxied_client:
            response = proxied_client.get("/metrics", headers={"X-Forwarded-For": "198.51.100.42"})
            assert response.status_code == 403

        # Token protection enforces 401 when missing and 403 when invalid.
        monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "scrape-secret-token")
        get_settings.cache_clear()
        with _build_client(session_factory, client_host="127.0.0.1") as token_client:
            assert token_client.get("/metrics").status_code == 401
            assert (
                token_client.get(
                    "/metrics", headers={"Authorization": "Bearer wrong-token"}
                ).status_code
                == 403
            )
            assert (
                token_client.get(
                    "/metrics", headers={"Authorization": "Bearer scrape-secret-token"}
                ).status_code
                == 200
            )

        # Explicitly disabling metrics returns 503.
        monkeypatch.setenv("OGNIVAR_METRICS_ENABLED", "false")
        get_settings.cache_clear()
        with _build_client(session_factory, client_host="127.0.0.1") as disabled_client:
            disabled_resp = disabled_client.get("/metrics")
            assert disabled_resp.status_code == 503
            assert disabled_resp.json()["detail"] == "Operational metrics are disabled"
    finally:
        get_settings.cache_clear()


def test_metrics_settings_validation(monkeypatch):
    monkeypatch.setenv("OGNIVAR_METRICS_ALLOWED_HOSTS", "10.0.0.0/8, 127.0.0.1")
    monkeypatch.setenv("OGNIVAR_WORKER_METRICS_PORT", "9101")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.metrics_allowed_hosts == "10.0.0.0/8,127.0.0.1"
        assert settings.worker_metrics_port == 9101
    finally:
        get_settings.cache_clear()

    for bad_value in ("*", "0.0.0.0/0", "::/0", "not-an-ip", ""):
        monkeypatch.setenv("OGNIVAR_METRICS_ALLOWED_HOSTS", bad_value)
        get_settings.cache_clear()
        with pytest.raises(ValueError, match="OGNIVAR_METRICS_ALLOWED_HOSTS"):
            get_settings()
    get_settings.cache_clear()


def test_queue_diagnostics_accuracy_and_no_tenant_leakage(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    monkeypatch.setenv("WORKER_LEASE_SECONDS", "60")
    get_settings.cache_clear()
    try:
        now = datetime.now(UTC)
        with session_factory() as session:
            service = Service(
                id="svc-diag-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                name="SecretTenantServiceName",
                url="https://secret-tenant.example.com/internal-health",
                monitor_interval_seconds=60,
                timeout_seconds=5.0,
                monitor_enabled=True,
                next_check_at=now + timedelta(minutes=5),
                created_at=now,
                updated_at=now,
            )
            endpoint = WebhookEndpoint(
                id="wh-diag-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                name="SecretWebhookName",
                url="https://hooks.secret-tenant.example.com/receiver",
                event_types=["incident.opened"],
                enabled=True,
                created_at=now,
                updated_at=now,
            )
            user = User(
                id="user-diag-1",
                email="diag@secret-tenant.example.com",
                display_name="Diag User",
                password_hash="not-used",
                created_at=now,
            )
            incident = Incident(
                id="inc-diag-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                service_id=service.id,
                status="open",
                failure_count=2,
                started_at=now - timedelta(minutes=10),
                last_failure_at=now - timedelta(minutes=5),
                created_at=now - timedelta(minutes=10),
                updated_at=now - timedelta(minutes=5),
            )
            policy = IncidentEscalationPolicy(
                id="pol-diag-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                service_id=service.id,
                name="Diag Policy",
                enabled=True,
                created_at=now,
                updated_at=now,
            )
            session.add_all([service, endpoint, user, incident, policy])
            session.flush()

            from app.models import OrganizationMembership

            session.add(
                OrganizationMembership(
                    id="mem-diag-1",
                    organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                    user_id=user.id,
                    role="member",
                    created_at=now,
                )
            )
            session.flush()

            session.add_all(
                [
                    CheckJob(
                        id="job-queued",
                        service_id=service.id,
                        status="queued",
                        run_after=now - timedelta(seconds=30),
                        created_at=now - timedelta(seconds=120),
                    ),
                    CheckJob(
                        id="job-expired",
                        service_id=service.id,
                        status="running",
                        locked_at=now - timedelta(seconds=300),
                        run_after=now - timedelta(seconds=300),
                        created_at=now - timedelta(seconds=300),
                    ),
                    NotificationDelivery(
                        id="notif-queued",
                        organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                        endpoint_id=endpoint.id,
                        incident_id=incident.id,
                        event_type="incident.opened",
                        idempotency_key="k1",
                        payload={"secret_payload": "must-not-appear"},
                        status="queued",
                        available_at=now - timedelta(seconds=90),
                        created_at=now - timedelta(seconds=90),
                    ),
                    NotificationDelivery(
                        id="notif-dead",
                        organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                        endpoint_id=endpoint.id,
                        incident_id=incident.id,
                        event_type="incident.opened",
                        idempotency_key="k2",
                        payload={"secret_payload": "must-not-appear"},
                        status="dead",
                        available_at=now - timedelta(seconds=200),
                        created_at=now - timedelta(seconds=200),
                    ),
                    EmailNotificationDelivery(
                        id="email-expired",
                        organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                        recipient_user_id=user.id,
                        event_type="incident.opened",
                        idempotency_key="ek1",
                        payload={"subject": "s", "text": "t"},
                        status="delivering",
                        available_at=now - timedelta(seconds=200),
                        locked_at=now - timedelta(seconds=150),
                        created_at=now - timedelta(seconds=200),
                    ),
                    EmailNotificationDelivery(
                        id="email-dead",
                        organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                        recipient_user_id=user.id,
                        event_type="incident.opened",
                        idempotency_key="ek2",
                        payload={"subject": "s", "text": "t"},
                        status="dead",
                        available_at=now - timedelta(seconds=200),
                        created_at=now - timedelta(seconds=200),
                    ),
                    IncidentEscalation(
                        id="esc-due",
                        organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                        incident_id=incident.id,
                        policy_id=policy.id,
                        status="active",
                        current_step_number=1,
                        next_escalation_at=now - timedelta(seconds=45),
                        created_at=now - timedelta(seconds=60),
                        updated_at=now - timedelta(seconds=60),
                    ),
                ]
            )
            session.commit()

        with _build_client(session_factory, client_host="127.0.0.1") as client:
            resp = client.get("/metrics")
            assert resp.status_code == 200
            body = resp.text

        assert DEFAULT_TEST_ORGANIZATION_ID not in body
        assert "SecretTenantServiceName" not in body
        assert "secret-tenant.example.com" not in body
        assert "must-not-appear" not in body

        parsed = _parse_metrics(body)
        assert parsed["ognivar_queue_diagnostics_available"] == [({}, 1.0)]
        assert ({"category": "check_job"}, 1.0) in parsed["ognivar_queue_pending_jobs"]
        assert ({"category": "webhook_notification"}, 1.0) in parsed["ognivar_queue_pending_jobs"]
        assert ({"category": "email_notification"}, 0.0) in parsed["ognivar_queue_pending_jobs"]
        assert ({"category": "escalation"}, 1.0) in parsed["ognivar_queue_pending_jobs"]

        assert ({"category": "check_job"}, 1.0) in parsed["ognivar_queue_expired_leases"]
        assert ({"category": "webhook_notification"}, 0.0) in parsed["ognivar_queue_expired_leases"]
        assert ({"category": "email_notification"}, 1.0) in parsed["ognivar_queue_expired_leases"]

        assert ({"channel": "webhook"}, 1.0) in parsed["ognivar_notification_deliveries_dead"]
        assert ({"channel": "email"}, 1.0) in parsed["ognivar_notification_deliveries_dead"]

        ages = dict(
            (labels["category"], val)
            for labels, val in parsed["ognivar_queue_oldest_pending_age_seconds"]
        )
        assert ages["check_job"] >= 115.0
        assert ages["webhook_notification"] >= 85.0
        assert ages["email_notification"] == 0.0
        assert ages["escalation"] >= 40.0
    finally:
        get_settings.cache_clear()


def test_queue_diagnostics_failure_handling(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:

        def failing_diagnostics(*_args, **_kwargs):
            raise RuntimeError("simulated database failure with secret://user:pass@host")

        monkeypatch.setattr("app.metrics.collect_queue_diagnostics", failing_diagnostics)
        with _build_client(session_factory, client_host="127.0.0.1") as client:
            assert client.get("/health").status_code == 200
            resp = client.get("/metrics")
            assert resp.status_code == 200
            body = resp.text

        assert "secret://user:pass@host" not in body
        parsed = _parse_metrics(body)
        assert parsed["ognivar_queue_diagnostics_available"] == [({}, 0.0)]
        assert "ognivar_queue_pending_jobs" not in parsed
        assert "ognivar_http_requests_total" in parsed
    finally:
        get_settings.cache_clear()


def test_worker_metrics_record_success_failure_and_liveness(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        metrics = WorkerMetrics()
        # A brand-new worker that has not completed any cycle must not report healthy.
        assert metrics.refresh_health(staleness_seconds=30.0) is False
        initial = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert initial["ognivar_worker_healthy"] == [({}, 0.0)]
        assert initial["ognivar_worker_last_success_timestamp_seconds"] == [({}, 0.0)]

        now = datetime.now(UTC)
        with session_factory() as session:
            service = Service(
                id="svc-w-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                name="Worker Metrics Svc",
                url="https://example.com/health",
                monitor_interval_seconds=60,
                timeout_seconds=5.0,
                monitor_enabled=True,
                next_check_at=now - timedelta(seconds=5),
                created_at=now,
                updated_at=now,
            )
            endpoint = WebhookEndpoint(
                id="wh-w-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                name="Worker Webhook",
                url="https://hooks.example.com/events",
                event_types=["incident.opened"],
                enabled=True,
                created_at=now,
                updated_at=now,
            )
            incident = Incident(
                id="inc-w-1",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                service_id=service.id,
                status="open",
                failure_count=1,
                started_at=now,
                last_failure_at=now,
                created_at=now,
                updated_at=now,
            )
            session.add_all([service, endpoint, incident])
            session.flush()
            session.add(
                NotificationDelivery(
                    id="notif-w-1",
                    organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                    endpoint_id=endpoint.id,
                    incident_id=incident.id,
                    event_type="incident.opened",
                    idempotency_key="wk1",
                    payload={"event": "incident.opened"},
                    status="queued",
                    available_at=now - timedelta(seconds=1),
                    created_at=now - timedelta(seconds=1),
                )
            )
            session.commit()

        monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_kw: False)
        summary = run_once(
            session_factory,
            checker=lambda _url, _timeout: CheckResult(
                status="up", status_code=200, latency_ms=10, error_message=None
            ),
            metrics=metrics,
        )
        assert summary.scheduled_checks == 1
        assert summary.processed_check_jobs == 1

        # Simulate a failed webhook notification attempt and a broken check job.
        monkeypatch.undo()
        assert (
            process_one_notification(session_factory, sender=lambda *_args: 503, max_attempts=2)
            is True
        )
        # Note: process_one_notification outside run_once uses module worker_metrics;
        # test run_forever failure handling with the explicit WorkerMetrics instance.
        stop_event = Event()

        def fail_once(*_args, **_kwargs):
            stop_event.set()
            raise RuntimeError("transient db hiccup")

        monkeypatch.setattr("app.worker.schedule_due_checks", fail_once)
        run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)

        parsed = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert ({"mode": "one_shot", "outcome": "success"}, 1.0) in parsed[
            "ognivar_worker_cycles_total"
        ]
        assert ({"mode": "continuous", "outcome": "error"}, 1.0) in parsed[
            "ognivar_worker_cycles_total"
        ]
        assert ({"category": "check_schedule", "outcome": "success"}, 1.0) in parsed[
            "ognivar_worker_jobs_total"
        ]
        assert ({"category": "check_job", "outcome": "success"}, 1.0) in parsed[
            "ognivar_worker_jobs_total"
        ]
        assert parsed["ognivar_worker_consecutive_failures"] == [({}, 1.0)]
        assert parsed["ognivar_worker_healthy"] == [({}, 0.0)]

        # Also verify process_one_job failure recording on broken checker.
        with session_factory() as session:
            session.add(
                CheckJob(
                    id="job-broken",
                    service_id="svc-w-1",
                    status="queued",
                    run_after=now - timedelta(seconds=1),
                    created_at=now - timedelta(seconds=1),
                )
            )
            session.commit()

        from app.metrics import active_worker_metrics

        token = active_worker_metrics.set(metrics)
        try:
            assert (
                process_one_job(
                    session_factory,
                    checker=lambda _u, _t: (_ for _ in ()).throw(RuntimeError("boom")),
                )
                is True
            )
        finally:
            active_worker_metrics.reset(token)

        after_broken = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert ({"category": "check_job", "outcome": "failed"}, 1.0) in after_broken[
            "ognivar_worker_jobs_total"
        ]
    finally:
        get_settings.cache_clear()


def test_multiprocess_isolation_keeps_process_local_metrics_separate(session_factory):
    # Two separate API instances (simulating two API replicas) have independent HTTP registries,
    # and worker process metrics are not aggregated into API /metrics.
    replica_a = HttpMetrics()
    replica_b = HttpMetrics()
    replica_a.observe_request(method="GET", route="/health", status_code=200, duration_seconds=0.01)

    parsed_a = _parse_metrics(generate_latest(replica_a.registry).decode("utf-8"))
    parsed_b = _parse_metrics(generate_latest(replica_b.registry).decode("utf-8"))
    assert len(parsed_a.get("ognivar_http_requests_total", [])) == 1
    assert parsed_b.get("ognivar_http_requests_total", []) == []

    with _build_client(session_factory, client_host="127.0.0.1") as api_client:
        api_metrics = _parse_metrics(api_client.get("/metrics").text)
    assert "ognivar_worker_cycles_total" not in api_metrics
