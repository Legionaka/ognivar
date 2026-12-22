from datetime import UTC, datetime, timedelta

from app.models import CheckJob, Service, ServiceCheck
from app.monitor import CheckResult
from app.worker import process_one_job, schedule_due_checks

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
