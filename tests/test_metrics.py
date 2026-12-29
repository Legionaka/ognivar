from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from urllib.error import HTTPError
from urllib.request import Request as UrlRequest
from urllib.request import urlopen

import pytest
from conftest import DEFAULT_TEST_KEY, DEFAULT_TEST_ORGANIZATION_ID
from fastapi.testclient import TestClient
from prometheus_client.exposition import generate_latest
from prometheus_client.parser import text_string_to_metric_families
from sqlalchemy.orm import sessionmaker

from app.api import create_app
from app.config import get_settings
from app.database import get_session
from app.metrics import (
    HttpMetrics,
    WorkerMetrics,
    active_worker_metrics,
    start_worker_metrics_server,
)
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
from app.observability import request_id_var
from app.worker import main as worker_main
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
        assert ({"category": "check_job", "outcome": "retryable_failure"}, 1.0) in after_broken[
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


def test_metrics_authorization_runs_before_database_acquisition(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    db_acquisitions = 0
    try:
        application = create_app()
        application.state.rate_limit_session_factory = session_factory

        def counting_override():
            nonlocal db_acquisitions
            db_acquisitions += 1
            with session_factory() as session:
                yield session

        application.dependency_overrides[get_session] = counting_override

        # 1. External host rejected with 403 before DB acquisition.
        with TestClient(application, client=("203.0.113.5", 50000)) as ext_client:
            assert ext_client.get("/metrics").status_code == 403
        assert db_acquisitions == 0

        # 2. Token missing (401) and invalid token (403) rejected before DB acquisition.
        monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "expected-token")
        get_settings.cache_clear()
        with TestClient(application, client=("127.0.0.1", 50000)) as local_client:
            assert local_client.get("/metrics").status_code == 401
            assert (
                local_client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code
                == 403
            )
        assert db_acquisitions == 0

        # 3. Disabled metrics (503) rejected before DB acquisition.
        monkeypatch.setenv("OGNIVAR_METRICS_ENABLED", "false")
        get_settings.cache_clear()
        with TestClient(application, client=("127.0.0.1", 50000)) as disabled_client:
            assert (
                disabled_client.get(
                    "/metrics", headers={"Authorization": "Bearer expected-token"}
                ).status_code
                == 503
            )
        assert db_acquisitions == 0

        # 4. Authorized request acquires DB once and succeeds.
        monkeypatch.setenv("OGNIVAR_METRICS_ENABLED", "true")
        get_settings.cache_clear()
        with TestClient(application, client=("127.0.0.1", 50000)) as auth_client:
            assert (
                auth_client.get(
                    "/metrics", headers={"Authorization": "Bearer expected-token"}
                ).status_code
                == 200
            )
        assert db_acquisitions == 1
    finally:
        get_settings.cache_clear()


def test_worker_modes_idle_stale_and_persistent_job_failure_semantics(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        metrics = WorkerMetrics(max_consecutive_job_failures=3)
        stop_event = Event()

        def idle_last_step(*_args, **_kwargs):
            stop_event.set()
            return False

        monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_kw: 0)
        monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_a, **_kw: 0)
        monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_kw: False)
        monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_kw: False)
        monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_kw: False)
        monkeypatch.setattr("app.worker.process_one_email_notification", idle_last_step)

        # Idle continuous cycle: healthy=1, last_success > 0, last_progress stays 0.
        run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)
        parsed = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert ({"mode": "continuous", "outcome": "success"}, 1.0) in parsed[
            "ognivar_worker_cycles_total"
        ]
        assert parsed["ognivar_worker_healthy"] == [({}, 1.0)]
        assert parsed["ognivar_worker_last_success_timestamp_seconds"][0][1] > 0.0
        assert parsed["ognivar_worker_last_progress_timestamp_seconds"] == [({}, 0.0)]

        # Stale worker: becomes unhealthy when time advances past staleness_seconds.
        future_unix = parsed["ognivar_worker_last_success_timestamp_seconds"][0][1] + 60.0
        assert metrics.refresh_health(staleness_seconds=30.0, now_unix=future_unix) is False

        # Persistent job failures mark worker unhealthy even if polling cycles succeed.
        for _ in range(3):
            metrics.record_job("check_job", "retryable_failure")
        # Scheduling, SLO evaluation, cancelled, and stale outcomes must NOT mask job failures.
        metrics.record_job("check_schedule", "success")
        metrics.record_job("slo_alert_evaluation", "success")
        metrics.record_job("webhook_notification", "cancelled")
        metrics.record_job("check_job", "stale")
        metrics.record_cycle_success(
            mode="continuous", duration_seconds=0.01, made_progress=True, staleness_seconds=30.0
        )
        after_persistent_fail = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert after_persistent_fail["ognivar_worker_healthy"] == [({}, 0.0)]
        assert after_persistent_fail["ognivar_worker_consecutive_job_failures"] == [({}, 3.0)]

        # A successful job resets consecutive job failures and restores health on next cycle.
        metrics.record_job("check_job", "success")
        metrics.record_cycle_success(
            mode="continuous", duration_seconds=0.01, made_progress=True, staleness_seconds=30.0
        )
        recovered = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
        assert recovered["ognivar_worker_healthy"] == [({}, 1.0)]
        assert recovered["ognivar_worker_consecutive_job_failures"] == [({}, 0.0)]

        # Verify main() --once and continuous entry points dispatch to expected functions.
        called_modes: list[str] = []
        monkeypatch.setattr("sys.argv", ["app.worker", "--once"])
        monkeypatch.setattr(
            "app.worker.run_once",
            lambda **_kw: (
                called_modes.append("one_shot")
                or type(
                    "Summary",
                    (),
                    {
                        "scheduled_checks": 0,
                        "processed_check_jobs": 0,
                        "processed_notifications": 0,
                        "processed_email_notifications": 0,
                        "processed_escalations": 0,
                        "evaluated_slo_alert_policies": 0,
                        "pruned_mfa_challenges": 0,
                        "pruned_mfa_pending_enrollments": 0,
                        "elapsed_seconds": 0.01,
                        "time_budget_exhausted": False,
                    },
                )()
            ),
        )
        worker_main()
        monkeypatch.setattr("sys.argv", ["app.worker"])
        monkeypatch.setattr(
            "app.worker.run_forever", lambda *_a, **_kw: called_modes.append("continuous")
        )
        worker_main()
        assert called_modes == ["one_shot", "continuous"]
    finally:
        get_settings.cache_clear()


def test_worker_job_outcomes_permanent_cancelled_and_stale(session_factory):
    metrics = WorkerMetrics()
    now = datetime.now(UTC)
    with session_factory() as session:
        service = Service(
            id="svc-out-1",
            organization_id=DEFAULT_TEST_ORGANIZATION_ID,
            name="Outcome Svc",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5.0,
            monitor_enabled=True,
            next_check_at=now,
            created_at=now,
            updated_at=now,
        )
        endpoint = WebhookEndpoint(
            id="wh-out-1",
            organization_id=DEFAULT_TEST_ORGANIZATION_ID,
            name="Disabled Endpoint",
            url="https://hooks.example.com/disabled",
            event_types=["incident.opened"],
            enabled=False,
            created_at=now,
            updated_at=now,
        )
        incident = Incident(
            id="inc-out-1",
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
        session.add_all(
            [
                CheckJob(
                    id="job-perm-fail",
                    service_id=service.id,
                    status="queued",
                    attempt_count=2,
                    run_after=now - timedelta(seconds=1),
                    created_at=now - timedelta(seconds=1),
                ),
                NotificationDelivery(
                    id="notif-cancelled",
                    organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                    endpoint_id=endpoint.id,
                    incident_id=incident.id,
                    event_type="incident.opened",
                    idempotency_key="cancelled-1",
                    payload={"event": "incident.opened"},
                    status="queued",
                    available_at=now - timedelta(seconds=1),
                    created_at=now - timedelta(seconds=1),
                ),
                NotificationDelivery(
                    id="notif-dead-lease",
                    organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                    endpoint_id=endpoint.id,
                    incident_id=incident.id,
                    event_type="incident.opened",
                    idempotency_key="dead-lease-1",
                    payload={"event": "incident.opened"},
                    status="delivering",
                    attempt_count=8,
                    available_at=now - timedelta(seconds=120),
                    locked_at=now - timedelta(seconds=120),
                    created_at=now - timedelta(seconds=120),
                ),
            ]
        )
        session.commit()

    token = active_worker_metrics.set(metrics)
    try:
        # 3rd attempt failure -> permanent_failure
        assert (
            process_one_job(
                session_factory,
                checker=lambda _u, _t: (_ for _ in ()).throw(RuntimeError("boom")),
            )
            is True
        )
        # Disabled endpoint -> cancelled; expired max-attempt lease -> permanent_failure
        assert process_one_notification(session_factory) is True
        assert process_one_notification(session_factory) is True
    finally:
        active_worker_metrics.reset(token)

    parsed = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
    assert ({"category": "check_job", "outcome": "permanent_failure"}, 1.0) in parsed[
        "ognivar_worker_jobs_total"
    ]
    assert ({"category": "webhook_notification", "outcome": "cancelled"}, 1.0) in parsed[
        "ognivar_worker_jobs_total"
    ]
    assert ({"category": "webhook_notification", "outcome": "permanent_failure"}, 1.0) in parsed[
        "ognivar_worker_jobs_total"
    ]


def test_worker_metrics_http_server_security_methods_and_shutdown():
    metrics = WorkerMetrics()
    server = start_worker_metrics_server(
        host="127.0.0.1",
        port=0,
        metrics=metrics,
        staleness_seconds=30.0,
        allowed_hosts="127.0.0.1,::1",
        metrics_token="worker-secret",
    )
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    try:
        # Missing token -> 401
        with pytest.raises(HTTPError) as exc_401:
            urlopen(f"{base_url}/metrics", timeout=3)
        assert exc_401.value.code == 401

        # Wrong token -> 403
        with pytest.raises(HTTPError) as exc_403:
            urlopen(
                UrlRequest(f"{base_url}/metrics", headers={"Authorization": "Bearer nope"}),
                timeout=3,
            )
        assert exc_403.value.code == 403

        # Wrong path -> 404
        with pytest.raises(HTTPError) as exc_404:
            urlopen(
                UrlRequest(f"{base_url}/other", headers={"Authorization": "Bearer worker-secret"}),
                timeout=3,
            )
        assert exc_404.value.code == 404

        # POST -> 405
        with pytest.raises(HTTPError) as exc_405:
            urlopen(
                UrlRequest(
                    f"{base_url}/metrics",
                    method="POST",
                    headers={"Authorization": "Bearer worker-secret"},
                ),
                timeout=3,
            )
        assert exc_405.value.code == 405

        # Valid GET (with query string stripped) -> 200
        with urlopen(
            UrlRequest(
                f"{base_url}/metrics?ignored=1",
                headers={"Authorization": "Bearer worker-secret"},
            ),
            timeout=3,
        ) as resp:
            assert resp.status == 200
            assert resp.headers.get("Cache-Control") == "no-store"
            parsed = _parse_metrics(resp.read())
            assert "ognivar_worker_healthy" in parsed

        # Valid HEAD -> 200 with empty body
        with urlopen(
            UrlRequest(
                f"{base_url}/metrics",
                method="HEAD",
                headers={"Authorization": "Bearer worker-secret"},
            ),
            timeout=3,
        ) as head_resp:
            assert head_resp.status == 200
            assert head_resp.read() == b""
    finally:
        server.shutdown()
        server.server_close()


def test_unsafe_worker_metrics_host_rejected(monkeypatch):
    monkeypatch.delenv("OGNIVAR_METRICS_TOKEN", raising=False)
    for bad_host in ("0.0.0.0", "::", "not-an-ip"):
        monkeypatch.setenv("OGNIVAR_WORKER_METRICS_HOST", bad_host)
        get_settings.cache_clear()
        with pytest.raises(ValueError, match="OGNIVAR_WORKER_METRICS_HOST"):
            get_settings()

    # Wildcard container bind is permitted when OGNIVAR_METRICS_TOKEN is configured.
    monkeypatch.setenv("OGNIVAR_WORKER_METRICS_HOST", "0.0.0.0")
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "container-scrape-secret")
    get_settings.cache_clear()
    assert get_settings().worker_metrics_host == "0.0.0.0"
    get_settings.cache_clear()


def test_api_metrics_ipv6_head_and_unsupported_methods(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        with _build_client(session_factory, client_host="::1") as ipv6_local:
            head_resp = ipv6_local.head("/metrics?token=ignored")
            assert head_resp.status_code == 200
            assert head_resp.headers["Cache-Control"] == "no-store"
            assert ipv6_local.post("/metrics").status_code == 405

        with _build_client(session_factory, client_host="2001:db8::1") as ipv6_ext:
            assert ipv6_ext.get("/metrics").status_code == 403
    finally:
        get_settings.cache_clear()


def test_worker_metrics_concurrent_updates_are_thread_safe():
    metrics = WorkerMetrics(max_consecutive_job_failures=5)

    def worker_thread(idx: int) -> None:
        for _ in range(20):
            metrics.record_job("check_job", "retryable_failure" if idx % 2 == 0 else "success")
            metrics.record_cycle_success(
                mode="continuous",
                duration_seconds=0.005,
                made_progress=True,
                staleness_seconds=30.0,
            )

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker_thread, range(4)))

    parsed = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
    assert ({"mode": "continuous", "outcome": "success"}, 80.0) in parsed[
        "ognivar_worker_cycles_total"
    ]
    assert ({"category": "check_job", "outcome": "retryable_failure"}, 40.0) in parsed[
        "ognivar_worker_jobs_total"
    ]
    assert ({"category": "check_job", "outcome": "success"}, 40.0) in parsed[
        "ognivar_worker_jobs_total"
    ]


def test_worker_category_failures_not_masked_by_other_category_success():
    metrics = WorkerMetrics(max_consecutive_job_failures=3)
    metrics.record_job("webhook_notification", "retryable_failure")
    metrics.record_job("webhook_notification", "retryable_failure")
    metrics.record_job("webhook_notification", "permanent_failure")
    # Unrelated check_job success resets global counter only; webhook category stays at 3.
    metrics.record_job("check_job", "success")
    metrics.record_cycle_success(
        mode="continuous", duration_seconds=0.01, made_progress=True, staleness_seconds=30.0
    )

    parsed = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
    assert parsed["ognivar_worker_healthy"] == [({}, 0.0)]
    assert ({"category": "webhook_notification"}, 3.0) in parsed[
        "ognivar_worker_category_consecutive_job_failures"
    ]
    assert ({"category": "check_job"}, 0.0) in parsed[
        "ognivar_worker_category_consecutive_job_failures"
    ]

    # Recovery of webhook_notification resets its category counter and restores health.
    metrics.record_job("webhook_notification", "success")
    metrics.record_cycle_success(
        mode="continuous", duration_seconds=0.01, made_progress=True, staleness_seconds=30.0
    )
    recovered = _parse_metrics(metrics.render_prometheus(staleness_seconds=30.0))
    assert recovered["ognivar_worker_healthy"] == [({}, 1.0)]
    assert ({"category": "webhook_notification"}, 0.0) in recovered[
        "ognivar_worker_category_consecutive_job_failures"
    ]


def test_database_ready_gauge_reflects_readiness_endpoint(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    try:
        with _build_client(session_factory, client_host="127.0.0.1") as client:
            assert client.get("/ready").status_code == 200
            parsed_ok = _parse_metrics(client.get("/metrics").text)
            assert parsed_ok["ognivar_database_ready"] == [({}, 1.0)]
            first_ts = parsed_ok["ognivar_database_ready_last_checked_timestamp_seconds"][0][1]
            assert first_ts > 0.0

            def broken_ready():
                raise RuntimeError("db down")

            class FailingSession:
                def execute(self, *_a, **_kw):
                    broken_ready()

            client.app.dependency_overrides[get_session] = lambda: FailingSession()
            assert client.get("/ready").status_code == 503

        # Restore working session so /metrics can render http_metrics.database_ready = 0.0.
        def ok_session():
            with session_factory() as s:
                yield s

        client.app.dependency_overrides[get_session] = ok_session
        parsed_down = _parse_metrics(client.get("/metrics").text)
        assert parsed_down["ognivar_database_ready"] == [({}, 0.0)]
        assert (
            parsed_down["ognivar_database_ready_last_checked_timestamp_seconds"][0][1] >= first_ts
        )
    finally:
        get_settings.cache_clear()


def test_narrow_prometheus_ip_allowlist_rejects_neighbor_hosts(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    monkeypatch.setenv("OGNIVAR_METRICS_ALLOWED_HOSTS", "127.0.0.1,::1,172.30.10.10")
    get_settings.cache_clear()
    try:
        with _build_client(session_factory, client_host="172.30.10.10") as prom_client:
            assert prom_client.get("/metrics").status_code == 200
        with _build_client(session_factory, client_host="172.30.10.11") as neighbor_client:
            assert neighbor_client.get("/metrics").status_code == 403
    finally:
        get_settings.cache_clear()


def test_metrics_failure_isolation_and_concurrent_scrapes(tmp_path, monkeypatch):
    from sqlalchemy import create_engine

    from app.database import Base

    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    get_settings.cache_clear()
    engine = create_engine(
        f"sqlite:///{tmp_path / 'concurrent_metrics.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    local_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        application = create_app()
        application.state.rate_limit_session_factory = local_factory

        def override_session():
            with local_factory() as session:
                yield session

        application.dependency_overrides[get_session] = override_session

        # Concurrent /metrics scrapes all return valid, duplicate-free Prometheus exposition.
        with TestClient(application, client=("127.0.0.1", 50000)) as client:

            def scrape():
                r = client.get("/metrics")
                assert r.status_code == 200
                families = list(text_string_to_metric_families(r.text))
                names = [f.name for f in families]
                assert len(names) == len(set(names))
                return r.status_code

            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _: scrape(), range(8)))
            assert results == [200] * 8

        # Failure in http_metrics must not break request handling or request_id_var cleanup.
        def broken_observe(**_kwargs):
            raise RuntimeError("metric sink failure")

        monkeypatch.setattr(application.state.http_metrics, "observe_request", broken_observe)
        with TestClient(application, client=("127.0.0.1", 50000)) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert request_id_var.get() == "-"
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()
        get_settings.cache_clear()
