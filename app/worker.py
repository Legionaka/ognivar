import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import SessionLocal
from app.models import CheckJob, Service, ServiceCheck
from app.monitor import CheckResult, check_url

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("ognivar_monitor.worker")


def schedule_due_checks(session_factory: sessionmaker, batch_size: int = 50) -> int:
    now = datetime.now(UTC)
    with session_factory() as session:
        statement = (
            select(Service)
            .where(Service.monitor_enabled.is_(True), Service.next_check_at <= now)
            .order_by(Service.next_check_at)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
        services = list(session.scalars(statement))
        for service in services:
            session.add(CheckJob(service_id=service.id, status="queued", run_after=now))
            service.next_check_at = now + timedelta(seconds=service.monitor_interval_seconds)
            service.updated_at = now
        session.commit()
        return len(services)


def process_one_job(
    session_factory: sessionmaker,
    checker: Callable[[str, float], CheckResult] = check_url,
    lease_seconds: int = 90,
) -> bool:
    now = datetime.now(UTC)
    lease_expired = CheckJob.locked_at < now - timedelta(seconds=lease_seconds)
    with session_factory() as session:
        job = session.scalar(
            select(CheckJob)
            .where(
                CheckJob.run_after <= now,
                or_(CheckJob.status == "queued", (CheckJob.status == "running") & lease_expired),
            )
            .order_by(CheckJob.created_at)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if job is None:
            return False
        service = session.get(Service, job.service_id)
        if service is None:
            job.status = "failed"
            job.last_error = "Service no longer exists"
            job.completed_at = now
            session.commit()
            return True
        job_id = job.id
        job.status = "running"
        job.locked_at = now
        job.attempt_count += 1
        service_id = service.id
        target_url = service.url
        timeout = service.timeout_seconds
        session.commit()

    try:
        result = checker(target_url, timeout)
        finished_at = datetime.now(UTC)
        with session_factory() as session:
            job = session.get(CheckJob, job_id)
            service = session.get(Service, service_id)
            if job is None:
                return True
            if service is None:
                job.status = "failed"
                job.last_error = "Service no longer exists"
            else:
                session.add(
                    ServiceCheck(
                        service_id=service_id,
                        status=result.status,
                        status_code=result.status_code,
                        latency_ms=result.latency_ms,
                        error_message=result.error_message,
                        created_at=finished_at,
                    )
                )
                service.current_status = result.status
                service.last_checked_at = finished_at
                service.last_latency_ms = result.latency_ms
                service.updated_at = finished_at
                job.status = "completed"
                job.last_error = None
            job.completed_at = finished_at
            job.locked_at = None
            session.commit()
        logger.info(
            "Processed monitor job %s for service %s: %s",
            job_id,
            service_id,
            result.status,
        )
    except Exception as exc:  # worker crash recovery; never log target URL or secrets
        logger.exception("Monitor job %s failed unexpectedly", job_id)
        with session_factory() as session:
            job = session.get(CheckJob, job_id)
            if job is not None:
                if job.attempt_count >= 3:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                else:
                    job.status = "queued"
                    job.run_after = datetime.now(UTC) + timedelta(seconds=job.attempt_count * 15)
                job.last_error = type(exc).__name__
                job.locked_at = None
                session.commit()
    return True


def run_forever() -> None:
    settings = get_settings()
    logger.info("OGNIVAR Monitor worker started")
    while True:
        scheduled = schedule_due_checks(SessionLocal, settings.max_check_batch)
        processed = process_one_job(SessionLocal, lease_seconds=settings.worker_lease_seconds)
        if not scheduled and not processed:
            time.sleep(settings.worker_poll_seconds)


if __name__ == "__main__":
    run_forever()
