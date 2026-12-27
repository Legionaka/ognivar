from datetime import UTC, datetime, timedelta

import pytest

from app.models import CheckJob, Service
from app.monitor import CheckResult
from app.worker import run_once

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


def test_run_once_schedules_and_processes_due_checks(session_factory, monkeypatch):
    service_id = _service(session_factory, due=True)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_args, **_kwargs: False)

    def checker(_url, _timeout):
        return CheckResult("up", 200, 12.5, None)

    summary = run_once(
        session_factory,
        max_check_jobs=1,
        max_notification_jobs=1,
        max_runtime_seconds=5,
        checker=checker,
    )

    assert summary.scheduled_checks == 1
    assert summary.processed_check_jobs == 1
    assert summary.processed_notifications == 0
    assert summary.time_budget_exhausted is False
    with session_factory() as session:
        job = session.query(CheckJob).one()
        assert job.service_id == service_id
        assert job.status == "completed"
        assert session.get(Service, service_id).current_status == "up"


def test_run_once_respects_check_job_limit(session_factory, monkeypatch):
    for _ in range(3):
        _service(session_factory, due=True)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_args, **_kwargs: False)

    summary = run_once(
        session_factory,
        max_check_jobs=1,
        max_notification_jobs=0,
        max_runtime_seconds=5,
        checker=lambda _url, _timeout: CheckResult("up", 200, 1.0, None),
    )

    assert summary.scheduled_checks == 3
    assert summary.processed_check_jobs == 1
    with session_factory() as session:
        statuses = sorted(job.status for job in session.query(CheckJob).all())
    assert statuses == ["completed", "queued", "queued"]


def test_run_once_respects_notification_limit(session_factory, monkeypatch):
    notification_calls = 0

    def process_notification(*_args, **_kwargs):
        nonlocal notification_calls
        notification_calls += 1
        return True

    monkeypatch.setattr("app.worker.process_one_job", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_notification", process_notification)

    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=2,
        max_runtime_seconds=5,
    )

    assert summary.processed_check_jobs == 0
    assert summary.processed_notifications == 2
    assert notification_calls == 2


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"max_check_jobs": -1}, "Worker job limits must be zero or greater"),
        ({"max_notification_jobs": -1}, "Worker job limits must be zero or greater"),
        ({"max_runtime_seconds": 0}, "Worker runtime budget must be greater than zero"),
    ],
)
def test_run_once_rejects_invalid_limits(session_factory, options, message):
    with pytest.raises(ValueError, match=message):
        run_once(session_factory, **options)


def test_run_once_evaluates_a_bounded_number_of_due_slo_policies(session_factory, monkeypatch):
    calls = []

    def evaluate(_session_factory, *, batch_size):
        calls.append(batch_size)
        return 3

    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", evaluate)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_args, **_kwargs: False)

    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_slo_alert_policies=4,
        max_runtime_seconds=5,
    )

    assert calls == [4]
    assert summary.evaluated_slo_alert_policies == 3


def test_run_once_rejects_a_negative_slo_alert_policy_limit(session_factory):
    with pytest.raises(ValueError, match="Worker job limits must be zero or greater"):
        run_once(session_factory, max_slo_alert_policies=-1)
