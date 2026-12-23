import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import SessionLocal
from app.models import AuditEvent, CheckJob, Incident, IncidentEvent, Service, ServiceCheck
from app.monitor import CheckResult, check_url
from app.notification_worker import process_one_notification
from app.notifications import enqueue_incident_event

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
        attempt_number = job.attempt_count
        service_id = service.id
        target_url = service.url
        timeout = service.timeout_seconds
        session.commit()

    try:
        result = checker(target_url, timeout)
        finished_at = datetime.now(UTC)
        with session_factory() as session:
            job = session.scalar(select(CheckJob).where(CheckJob.id == job_id).with_for_update())
            if job is None or job.status != "running" or job.attempt_count != attempt_number:
                # A newer worker reclaimed this lease; discard this stale result.
                return True

            service = session.scalar(
                select(Service).where(Service.id == service_id).with_for_update()
            )
            if service is None:
                job.status = "failed"
                job.last_error = "Service no longer exists"
                job.completed_at = finished_at
                job.locked_at = None
            else:
                check = ServiceCheck(
                    service_id=service_id,
                    status=result.status,
                    status_code=result.status_code,
                    latency_ms=result.latency_ms,
                    error_message=result.error_message,
                    created_at=finished_at,
                )
                session.add(check)
                session.flush()

                service.current_status = result.status
                service.last_checked_at = finished_at
                service.last_latency_ms = result.latency_ms
                service.updated_at = finished_at

                active_incident = session.scalar(
                    select(Incident)
                    .where(
                        Incident.service_id == service_id,
                        Incident.status.in_(("open", "acknowledged")),
                    )
                    .with_for_update()
                )

                if result.status == "down":
                    if active_incident is None:
                        active_incident = Incident(
                            organization_id=service.organization_id,
                            service_id=service.id,
                            status="open",
                            failure_count=1,
                            started_at=finished_at,
                            last_failure_at=finished_at,
                            last_check_id=check.id,
                            created_at=finished_at,
                            updated_at=finished_at,
                        )
                        session.add(active_incident)
                        session.flush()
                        enqueue_incident_event(
                            session,
                            active_incident,
                            service.name,
                            "incident.opened",
                            finished_at,
                        )
                        session.add(
                            IncidentEvent(
                                organization_id=service.organization_id,
                                incident_id=active_incident.id,
                                service_check_id=check.id,
                                event_type="opened",
                                message="Service failed its health check.",
                                details={"status_code": result.status_code},
                                created_at=finished_at,
                            )
                        )
                        session.add(
                            AuditEvent(
                                organization_id=service.organization_id,
                                action="incident.opened",
                                target_type="incident",
                                target_id=active_incident.id,
                                details={
                                    "service_id": service.id,
                                    "failure_count": 1,
                                    "status_code": result.status_code,
                                },
                                created_at=finished_at,
                            )
                        )
                    else:
                        active_incident.failure_count += 1
                        active_incident.last_failure_at = finished_at
                        active_incident.last_check_id = check.id
                        active_incident.updated_at = finished_at
                elif active_incident is not None:
                    active_incident.status = "resolved"
                    active_incident.resolved_at = finished_at
                    active_incident.resolution_check_id = check.id
                    active_incident.updated_at = finished_at
                    enqueue_incident_event(
                        session,
                        active_incident,
                        service.name,
                        "incident.resolved",
                        finished_at,
                    )
                    session.add(
                        IncidentEvent(
                            organization_id=service.organization_id,
                            incident_id=active_incident.id,
                            service_check_id=check.id,
                            event_type="resolved",
                            message="Service passed its health check; incident resolved.",
                            details={"status_code": result.status_code},
                            created_at=finished_at,
                        )
                    )
                    session.add(
                        AuditEvent(
                            organization_id=service.organization_id,
                            action="incident.resolved",
                            target_type="incident",
                            target_id=active_incident.id,
                            details={"service_id": service.id},
                            created_at=finished_at,
                        )
                    )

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
            job = session.scalar(select(CheckJob).where(CheckJob.id == job_id).with_for_update())
            if job is not None and job.status == "running" and job.attempt_count == attempt_number:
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
        notification_processed = process_one_notification(
            SessionLocal, lease_seconds=settings.worker_lease_seconds
        )
        if not scheduled and not processed and not notification_processed:
            time.sleep(settings.worker_poll_seconds)


if __name__ == "__main__":
    run_forever()
