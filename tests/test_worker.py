from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace

from app.models import CheckJob, Service, ServiceCheck
from app.monitor import CheckResult
from app.worker import process_one_job, run_forever, run_once, schedule_due_checks

TEST_ORGANIZATION_ID = "test-default-organization"


def _service(session_factory, *, due=True):
    with session_factory() as session:
        now = datetime.now(UTC)
        service = Service(
            organization_id=TEST_ORGANIZATION_ID,
            name="Example API",
            url="https://example.com/health",
            monitor_interval_seconds=60,
            timeout_seconds=5,
            monitor_enabled=True,
            current_status="unknown",
            next_check_at=now - timedelta(seconds=1) if due else now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        )
        session.add(service)
        session.commit()
        session.refresh(service)
        return service.id


def test_scheduler_enqueues_only_due_enabled_services(session_factory):
    due_id = _service(session_factory, due=True)
    _service(session_factory, due=False)
    count = schedule_due_checks(session_factory)
    assert count == 1
    with session_factory() as session:
        jobs = list(session.query(CheckJob).all())
        assert len(jobs) == 1
        assert jobs[0].service_id == due_id
        assert jobs[0].status == "queued"
        assert session.get(Service, due_id).next_check_at.replace(tzinfo=UTC) > datetime.now(UTC)


def test_worker_processes_successful_check(session_factory):
    service_id = _service(session_factory, due=False)
    with session_factory() as session:
        job = CheckJob(service_id=service_id, status="queued", run_after=datetime.now(UTC))
        session.add(job)
        session.commit()

    def checker(_url, _timeout):
        return CheckResult("up", 200, 12.5, None)

    assert process_one_job(session_factory, checker=checker) is True
    with session_factory() as session:
        service = session.get(Service, service_id)
        job = session.query(CheckJob).one()
        check = session.query(ServiceCheck).one()
        assert service.current_status == "up"
        assert service.last_latency_ms == 12.5
        assert job.status == "completed"
        assert check.status_code == 200


def test_worker_records_unhealthy_response(session_factory):
    service_id = _service(session_factory, due=False)
    with session_factory() as session:
        session.add(CheckJob(service_id=service_id, status="queued", run_after=datetime.now(UTC)))
        session.commit()

    def checker(_url, _timeout):
        return CheckResult("down", 503, 8.0, "HTTP 503")

    assert process_one_job(session_factory, checker=checker) is True
    with session_factory() as session:
        assert session.get(Service, service_id).current_status == "down"
        check = session.query(ServiceCheck).one()
        assert check.status == "down"
        assert check.error_message == "HTTP 503"


def test_worker_returns_false_when_no_job_is_available(session_factory):
    assert process_one_job(session_factory) is False


def test_worker_requeues_unexpected_failure(session_factory):
    service_id = _service(session_factory, due=False)
    with session_factory() as session:
        session.add(CheckJob(service_id=service_id, status="queued", run_after=datetime.now(UTC)))
        session.commit()

    def broken_checker(_url, _timeout):
        raise RuntimeError("worker dependency failed")

    assert process_one_job(session_factory, checker=broken_checker) is True
    with session_factory() as session:
        job = session.query(CheckJob).one()
        assert job.status == "queued"
        assert job.attempt_count == 1
        assert job.last_error == "RuntimeError"
        assert job.locked_at is None


def test_scheduler_skips_paused_services(session_factory):
    service_id = _service(session_factory, due=True)
    with session_factory() as session:
        service = session.get(Service, service_id)
        service.monitor_enabled = False
        session.commit()

    assert schedule_due_checks(session_factory) == 0


def test_continuous_worker_repeats_scheduling_and_processes_both_queues(
    session_factory, monkeypatch
):
    stop_event = Event()
    calls = {
        "schedule": 0,
        "check": 0,
        "notification": 0,
        "email_notification": 0,
        "escalation": 0,
    }

    def schedule(_session_factory, _batch_size):
        calls["schedule"] += 1
        return 0

    def process_check(_session_factory, *, lease_seconds):
        calls["check"] += 1
        return True

    def process_notification(_session_factory, *, lease_seconds):
        calls["notification"] += 1
        return True

    def process_email_notification(_session_factory, *, lease_seconds):
        calls["email_notification"] += 1
        if calls["email_notification"] == 2:
            stop_event.set()
        return True

    def process_escalation(_session_factory):
        calls["escalation"] += 1
        return True

    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            worker_poll_seconds=2,
            telemetry_retention_days=90,
        ),
    )
    monkeypatch.setattr("app.worker.schedule_due_checks", schedule)
    monkeypatch.setattr("app.worker.process_one_job", process_check)
    monkeypatch.setattr("app.worker.process_one_notification", process_notification)
    monkeypatch.setattr("app.worker.process_one_email_notification", process_email_notification)
    monkeypatch.setattr("app.worker.process_one_escalation", process_escalation)

    run_forever(stop_event, session_factory)

    assert calls == {
        "schedule": 2,
        "check": 2,
        "notification": 2,
        "email_notification": 2,
        "escalation": 2,
    }


def test_continuous_worker_waits_when_idle_and_retries_cycle_errors(session_factory, monkeypatch):
    class StopAfterTwoWaits:
        def __init__(self):
            self.waits = []

        def is_set(self):
            return len(self.waits) >= 2

        def wait(self, timeout):
            self.waits.append(timeout)
            return self.is_set()

    stop_event = StopAfterTwoWaits()
    schedule_calls = 0

    def schedule(_session_factory, _batch_size):
        nonlocal schedule_calls
        schedule_calls += 1
        if schedule_calls == 1:
            raise RuntimeError("temporary database connectivity failure")
        return 0

    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            worker_poll_seconds=3.5,
            telemetry_retention_days=90,
        ),
    )
    monkeypatch.setattr("app.worker.schedule_due_checks", schedule)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_args, **_kwargs: False)

    run_forever(stop_event, session_factory)

    assert schedule_calls == 2
    assert stop_event.waits == [3.5, 3.5]


def test_one_shot_worker_runs_one_bounded_telemetry_cleanup_batch(session_factory, monkeypatch):
    cleanup_calls = []

    def cleanup(_session_factory, *, retention_days, batch_size):
        cleanup_calls.append((retention_days, batch_size))
        return 7

    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            telemetry_retention_days=45,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", cleanup)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_args: 0)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(
        "app.worker.process_one_notification",
        lambda *_args, **_kwargs: False,
    )
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_args, **_kwargs: False)

    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_escalation_jobs=0,
    )

    assert cleanup_calls == [(45, 1000)]
    assert summary.scheduled_checks == 0
    assert summary.processed_check_jobs == 0
    assert summary.processed_notifications == 0
    assert summary.processed_escalations == 0
