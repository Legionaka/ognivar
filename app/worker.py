import argparse
import logging
import signal
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Event

from sqlalchemy import or_, select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import SessionLocal
from app.deployment_correlation import correlate_recent_deployments_to_incident
from app.email_notification_worker import process_one_email_notification
from app.escalation import (
    cancel_incident_escalation,
    process_one_escalation,
    start_incident_escalation,
)
from app.metrics import (
    WorkerMetrics,
    active_worker_metrics,
    start_worker_metrics_server,
    worker_metrics,
)
from app.mfa_maintenance import (
    prune_expired_mfa_challenges,
    prune_pending_mfa_enrollments,
)
from app.models import AuditEvent, CheckJob, Incident, IncidentEvent, Service, ServiceCheck
from app.monitor import CheckResult, check_url
from app.notification_worker import process_one_notification
from app.notifications import enqueue_incident_event
from app.observability import configure_logging
from app.rate_limiting import prune_expired_rate_limits
from app.slo_alerts import evaluate_due_slo_alerts
from app.telemetry import prune_expired_telemetry

configure_logging("worker")
logger = logging.getLogger("ognivar_monitor.worker")


@dataclass(frozen=True)
class WorkerRunSummary:
    scheduled_checks: int
    processed_check_jobs: int
    processed_notifications: int
    processed_email_notifications: int
    processed_escalations: int
    evaluated_slo_alert_policies: int
    pruned_mfa_challenges: int
    pruned_mfa_pending_enrollments: int
    elapsed_seconds: float
    time_budget_exhausted: bool
    scheduled_backups: int = 0


def _prune_mfa_maintenance(session_factory: sessionmaker, settings) -> tuple[int, int]:
    challenge_retention = getattr(settings, "mfa_challenge_retention_hours", 24)
    pending_retention = getattr(settings, "mfa_pending_enrollment_retention_hours", 24)
    batch_size = getattr(settings, "mfa_maintenance_batch_size", 500)
    pruned_challenges = 0
    pruned_pending = 0
    try:
        pruned_challenges = prune_expired_mfa_challenges(
            session_factory,
            retention_hours=challenge_retention,
            batch_size=batch_size,
        )
        if pruned_challenges:
            logger.info("Pruned %s unusable MFA login challenges", pruned_challenges)
    except Exception as exc:
        logger.warning(
            "MFA login challenge cleanup failed",
            extra={
                "event": "mfa.maintenance.failed",
                "task": "challenges",
                "error_type": type(exc).__name__,
            },
        )
    try:
        pruned_pending = prune_pending_mfa_enrollments(
            session_factory,
            retention_hours=pending_retention,
            batch_size=batch_size,
        )
        if pruned_pending:
            logger.info("Pruned %s abandoned pending MFA enrollments", pruned_pending)
    except Exception as exc:
        logger.warning(
            "Pending MFA enrollment cleanup failed",
            extra={
                "event": "mfa.maintenance.failed",
                "task": "pending_enrollments",
                "error_type": type(exc).__name__,
            },
        )
    return pruned_challenges, pruned_pending


def _safe_record_job(category: str, outcome: str, count: int = 1) -> None:
    try:
        active_worker_metrics.get().record_job(category, outcome, count)
    except Exception as exc:
        logger.warning(
            "worker_metrics_record_failed",
            extra={"event": "metrics.worker.record_failed", "error_type": type(exc).__name__},
        )


def _run_scheduled_backup_safely(
    session_factory: sessionmaker,
    metrics: WorkerMetrics,
    stop_event: Event | None = None,
) -> dict:
    try:
        from app.backup_service import run_backup_scheduler_cycle

        return run_backup_scheduler_cycle(session_factory, metrics, stop_event=stop_event)
    except Exception as exc:  # noqa: BLE001 - backup scheduler failures must not stop worker
        logger.error(
            "backup_scheduling_failed",
            extra={
                "event": "backup.scheduling.failed",
                "error_code": "backup_scheduling_failed",
                "error_type": type(exc).__name__,
            },
        )
        try:
            metrics.record_backup_event("scheduling_failed")
        except Exception:  # noqa: BLE001
            pass
        return {"status": "failed", "executed": False, "due": True}


def _update_flapping_state(session, service: Service, observed_at: datetime) -> None:
    """Update a service's bounded recent-transition flapping indicator and audit state changes."""
    transition_count = 0
    if service.flapping_detection_enabled:
        cutoff = observed_at - timedelta(seconds=service.flapping_window_seconds)
        recent_statuses = list(
            session.scalars(
                select(ServiceCheck.status)
                .where(
                    ServiceCheck.service_id == service.id,
                    ServiceCheck.created_at >= cutoff,
                )
                .order_by(ServiceCheck.created_at.desc(), ServiceCheck.id.desc())
                .limit(50)
            )
        )
        recent_statuses.reverse()
        transition_count = sum(
            previous != current
            for previous, current in zip(recent_statuses, recent_statuses[1:], strict=False)
        )

    should_be_flapping = (
        service.flapping_detection_enabled
        and transition_count >= service.flapping_transition_threshold
    )
    if should_be_flapping == service.is_flapping:
        return

    service.is_flapping = should_be_flapping
    service.flapping_since = observed_at if should_be_flapping else None
    session.add(
        AuditEvent(
            organization_id=service.organization_id,
            action="service.flapping_started" if should_be_flapping else "service.flapping_stopped",
            target_type="service",
            target_id=service.id,
            details={
                "transition_count": transition_count,
                "window_seconds": service.flapping_window_seconds,
                "transition_threshold": service.flapping_transition_threshold,
                "reason": None if service.flapping_detection_enabled else "detection_disabled",
            },
            created_at=observed_at,
        )
    )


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
        _safe_record_job("check_schedule", "success", len(services))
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
            _safe_record_job("check_job", "permanent_failure")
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
                _safe_record_job("check_job", "stale")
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

                if result.status == "down":
                    service.consecutive_failure_count += 1
                    service.consecutive_success_count = 0
                else:
                    service.consecutive_success_count += 1
                    service.consecutive_failure_count = 0

                _update_flapping_state(session, service, finished_at)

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
                        if service.consecutive_failure_count >= service.failure_threshold:
                            active_incident = Incident(
                                organization_id=service.organization_id,
                                service_id=service.id,
                                status="open",
                                failure_count=service.consecutive_failure_count,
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
                                    message=(
                                        "Service failed the configured number of consecutive "
                                        "health checks."
                                    ),
                                    details={
                                        "status_code": result.status_code,
                                        "consecutive_failures": service.consecutive_failure_count,
                                        "failure_threshold": service.failure_threshold,
                                        "is_flapping": service.is_flapping,
                                    },
                                    created_at=finished_at,
                                )
                            )
                            correlate_recent_deployments_to_incident(
                                session,
                                active_incident,
                                finished_at,
                            )
                            start_incident_escalation(session, active_incident, finished_at)
                            session.add(
                                AuditEvent(
                                    organization_id=service.organization_id,
                                    action="incident.opened",
                                    target_type="incident",
                                    target_id=active_incident.id,
                                    details={
                                        "service_id": service.id,
                                        "failure_count": active_incident.failure_count,
                                        "failure_threshold": service.failure_threshold,
                                        "status_code": result.status_code,
                                        "is_flapping": service.is_flapping,
                                    },
                                    created_at=finished_at,
                                )
                            )
                    else:
                        active_incident.failure_count += 1
                        active_incident.last_failure_at = finished_at
                        active_incident.last_check_id = check.id
                        active_incident.updated_at = finished_at
                elif (
                    active_incident is not None
                    and service.consecutive_success_count >= service.recovery_threshold
                ):
                    active_incident.status = "resolved"
                    active_incident.resolved_at = finished_at
                    active_incident.resolution_check_id = check.id
                    active_incident.updated_at = finished_at
                    cancel_incident_escalation(
                        session,
                        active_incident,
                        finished_at,
                        "incident_resolved",
                    )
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
                            message=(
                                "Service passed the configured number of consecutive "
                                "recovery checks; incident resolved."
                            ),
                            details={
                                "status_code": result.status_code,
                                "consecutive_successes": service.consecutive_success_count,
                                "recovery_threshold": service.recovery_threshold,
                            },
                            created_at=finished_at,
                        )
                    )
                    session.add(
                        AuditEvent(
                            organization_id=service.organization_id,
                            action="incident.resolved",
                            target_type="incident",
                            target_id=active_incident.id,
                            details={
                                "service_id": service.id,
                                "recovery_threshold": service.recovery_threshold,
                                "consecutive_successes": service.consecutive_success_count,
                            },
                            created_at=finished_at,
                        )
                    )
                job.status = "completed"
                job.last_error = None
                job.completed_at = finished_at
                job.locked_at = None
            session.commit()
        if service is not None:
            _safe_record_job("check_job", "success")
        else:
            _safe_record_job("check_job", "permanent_failure")
        logger.info(
            "Processed monitor job %s for service %s: %s",
            job_id,
            service_id,
            result.status,
        )
    except Exception as exc:  # worker crash recovery; never log target URL or secrets
        logger.exception("Monitor job %s failed unexpectedly", job_id)
        outcome = "retryable_failure"
        with session_factory() as session:
            job = session.scalar(select(CheckJob).where(CheckJob.id == job_id).with_for_update())
            if job is not None and job.status == "running" and job.attempt_count == attempt_number:
                if job.attempt_count >= 3:
                    job.status = "failed"
                    job.completed_at = datetime.now(UTC)
                    outcome = "permanent_failure"
                else:
                    job.status = "queued"
                    job.run_after = datetime.now(UTC) + timedelta(seconds=job.attempt_count * 15)
                job.last_error = type(exc).__name__
                job.locked_at = None
                session.commit()
        _safe_record_job("check_job", outcome)
    return True


def run_once(
    session_factory: sessionmaker = SessionLocal,
    *,
    max_check_jobs: int = 10,
    max_notification_jobs: int = 10,
    max_email_notification_jobs: int = 10,
    max_escalation_jobs: int = 10,
    max_slo_alert_policies: int = 10,
    max_runtime_seconds: float = 45.0,
    checker: Callable[[str, float], CheckResult] = check_url,
    metrics: WorkerMetrics | None = None,
    enable_backup_scheduling: bool = True,
) -> WorkerRunSummary:
    """Schedule due checks and process bounded batches without entering a polling loop."""
    if (
        max_check_jobs < 0
        or max_notification_jobs < 0
        or max_email_notification_jobs < 0
        or max_escalation_jobs < 0
        or max_slo_alert_policies < 0
    ):
        raise ValueError("Worker job limits must be zero or greater")
    if max_runtime_seconds <= 0:
        raise ValueError("Worker runtime budget must be greater than zero")

    settings = get_settings()
    active_metrics = metrics or worker_metrics
    staleness_seconds = max(
        float(settings.worker_lease_seconds),
        float(getattr(settings, "worker_poll_seconds", 2.0)) * 5.0,
    )
    token = active_worker_metrics.set(active_metrics)
    started_at = time.monotonic()
    deadline = started_at + max_runtime_seconds
    try:
        pruned_telemetry_points = prune_expired_telemetry(
            session_factory,
            retention_days=settings.telemetry_retention_days,
            batch_size=1000,
        )
        if pruned_telemetry_points:
            logger.info("Pruned %s expired telemetry points", pruned_telemetry_points)
        pruned_rate_limit_buckets = prune_expired_rate_limits(session_factory, batch_size=1000)
        if pruned_rate_limit_buckets:
            logger.info("Pruned %s expired rate-limit buckets", pruned_rate_limit_buckets)
        pruned_mfa_challenges, pruned_mfa_pending = _prune_mfa_maintenance(
            session_factory, settings
        )
        evaluated_slo_alert_policies = evaluate_due_slo_alerts(
            session_factory,
            batch_size=max_slo_alert_policies,
        )
        if evaluated_slo_alert_policies:
            _safe_record_job("slo_alert_evaluation", "success", evaluated_slo_alert_policies)
        scheduled_checks = schedule_due_checks(session_factory, settings.max_check_batch)
        processed_check_jobs = 0
        processed_notifications = 0
        processed_email_notifications = 0
        processed_escalations = 0

        while time.monotonic() < deadline:
            made_progress = False

            if processed_check_jobs < max_check_jobs:
                processed = process_one_job(
                    session_factory,
                    checker=checker,
                    lease_seconds=settings.worker_lease_seconds,
                )
                if processed:
                    processed_check_jobs += 1
                    made_progress = True

            if time.monotonic() >= deadline:
                break

            if processed_escalations < max_escalation_jobs:
                processed = process_one_escalation(session_factory)
                if processed:
                    processed_escalations += 1
                    made_progress = True

            if time.monotonic() >= deadline:
                break

            if processed_notifications < max_notification_jobs:
                processed = process_one_notification(
                    session_factory,
                    lease_seconds=settings.worker_lease_seconds,
                )
                if processed:
                    processed_notifications += 1
                    made_progress = True

            if time.monotonic() >= deadline:
                break

            if processed_email_notifications < max_email_notification_jobs:
                processed = process_one_email_notification(
                    session_factory,
                    lease_seconds=settings.worker_lease_seconds,
                )
                if processed:
                    processed_email_notifications += 1
                    made_progress = True

            if not made_progress:
                break

        scheduled_backups = 0
        if enable_backup_scheduling:
            backup_result = _run_scheduled_backup_safely(session_factory, active_metrics)
            if backup_result.get("executed"):
                scheduled_backups = 1
        elapsed_seconds = time.monotonic() - started_at
        any_work = bool(
            scheduled_checks
            or evaluated_slo_alert_policies
            or processed_check_jobs
            or processed_notifications
            or processed_email_notifications
            or processed_escalations
            or scheduled_backups
        )
        try:
            active_metrics.record_cycle_success(
                mode="one_shot",
                duration_seconds=elapsed_seconds,
                made_progress=any_work,
                staleness_seconds=staleness_seconds,
            )
        except Exception as exc:
            logger.warning(
                "worker_metrics_record_failed",
                extra={"event": "metrics.worker.record_failed", "error_type": type(exc).__name__},
            )
        return WorkerRunSummary(
            scheduled_checks=scheduled_checks,
            processed_check_jobs=processed_check_jobs,
            processed_notifications=processed_notifications,
            processed_email_notifications=processed_email_notifications,
            processed_escalations=processed_escalations,
            evaluated_slo_alert_policies=evaluated_slo_alert_policies,
            pruned_mfa_challenges=pruned_mfa_challenges,
            pruned_mfa_pending_enrollments=pruned_mfa_pending,
            elapsed_seconds=elapsed_seconds,
            time_budget_exhausted=elapsed_seconds >= max_runtime_seconds,
            scheduled_backups=scheduled_backups,
        )
    except Exception:
        try:
            active_metrics.record_cycle_failure(
                mode="one_shot",
                duration_seconds=time.monotonic() - started_at,
                staleness_seconds=staleness_seconds,
            )
        except Exception as exc:
            logger.warning(
                "worker_metrics_record_failed",
                extra={"event": "metrics.worker.record_failed", "error_type": type(exc).__name__},
            )
        raise
    finally:
        active_worker_metrics.reset(token)


def run_forever(
    stop_event: Event | None = None,
    session_factory: sessionmaker = SessionLocal,
    metrics: WorkerMetrics | None = None,
) -> None:
    """Poll and process durable work until a shutdown signal is requested."""
    settings = get_settings()
    stop_event = stop_event or Event()
    active_metrics = metrics or worker_metrics
    staleness_seconds = max(
        float(settings.worker_lease_seconds),
        float(getattr(settings, "worker_poll_seconds", 2.0)) * 5.0,
    )
    token = active_worker_metrics.set(active_metrics)
    logger.info("OGNIVAR Monitor worker started")
    last_telemetry_cleanup = 0.0
    last_rate_limit_cleanup = 0.0
    last_mfa_cleanup = 0.0
    try:
        while not stop_event.is_set():
            cycle_started = time.monotonic()
            try:
                now_monotonic = cycle_started
                if now_monotonic - last_telemetry_cleanup >= 300:
                    pruned = prune_expired_telemetry(
                        session_factory,
                        retention_days=settings.telemetry_retention_days,
                        batch_size=1000,
                    )
                    last_telemetry_cleanup = time.monotonic()
                    if pruned:
                        logger.info("Pruned %s expired telemetry points", pruned)
                if now_monotonic - last_rate_limit_cleanup >= 300:
                    pruned_rate_limits = prune_expired_rate_limits(session_factory, batch_size=1000)
                    last_rate_limit_cleanup = now_monotonic
                    if pruned_rate_limits:
                        logger.info("Pruned %s expired rate-limit buckets", pruned_rate_limits)
                if now_monotonic - last_mfa_cleanup >= 300:
                    last_mfa_cleanup = now_monotonic
                    _prune_mfa_maintenance(session_factory, settings)
                scheduled = schedule_due_checks(session_factory, settings.max_check_batch)
                evaluated = evaluate_due_slo_alerts(
                    session_factory,
                    batch_size=settings.max_check_batch,
                )
                if evaluated:
                    _safe_record_job("slo_alert_evaluation", "success", evaluated)
                if stop_event.is_set():
                    break
                processed = process_one_job(
                    session_factory, lease_seconds=settings.worker_lease_seconds
                )
                if stop_event.is_set():
                    break
                escalation_processed = process_one_escalation(session_factory)
                if stop_event.is_set():
                    break
                notification_processed = process_one_notification(
                    session_factory, lease_seconds=settings.worker_lease_seconds
                )
                if stop_event.is_set():
                    break
                email_notification_processed = process_one_email_notification(
                    session_factory, lease_seconds=settings.worker_lease_seconds
                )
                backup_result: dict = {"status": "disabled", "executed": False}
                if not stop_event.is_set():
                    backup_result = _run_scheduled_backup_safely(
                        session_factory, active_metrics, stop_event=stop_event
                    )
            except Exception:
                # Keep polling after temporary failures, but retain the traceback and
                # cycle context so operators can diagnose the failure without exposing
                # request payloads, target URLs or credential values.
                try:
                    active_metrics.record_cycle_failure(
                        mode="continuous",
                        duration_seconds=time.monotonic() - cycle_started,
                        staleness_seconds=staleness_seconds,
                    )
                except Exception as exc:
                    logger.warning(
                        "worker_metrics_record_failed",
                        extra={
                            "event": "metrics.worker.record_failed",
                            "error_type": type(exc).__name__,
                        },
                    )
                logger.exception(
                    "Worker cycle failed; retrying in %.1f seconds",
                    settings.worker_poll_seconds,
                )
                stop_event.wait(settings.worker_poll_seconds)
                continue

            elapsed_seconds = time.monotonic() - cycle_started
            made_progress = bool(
                scheduled
                or evaluated
                or processed
                or notification_processed
                or email_notification_processed
                or escalation_processed
                or backup_result.get("executed")
            )
            try:
                active_metrics.record_cycle_success(
                    mode="continuous",
                    duration_seconds=elapsed_seconds,
                    made_progress=made_progress,
                    staleness_seconds=staleness_seconds,
                )
            except Exception as exc:
                logger.warning(
                    "worker_metrics_record_failed",
                    extra={
                        "event": "metrics.worker.record_failed",
                        "error_type": type(exc).__name__,
                    },
                )

            if made_progress:
                logger.info(
                    "worker_cycle_completed",
                    extra={
                        "event": "worker.cycle.completed",
                        "worker_cycle": "continuous",
                        "scheduled_checks": scheduled,
                        "processed_check_jobs": int(processed),
                        "processed_notifications": int(notification_processed),
                        "processed_email_notifications": int(email_notification_processed),
                        "processed_escalations": int(escalation_processed),
                        "evaluated_slo_alert_policies": evaluated,
                        "scheduled_backups": int(backup_result.get("executed", False)),
                        "elapsed_seconds": round(elapsed_seconds, 3),
                        "time_budget_exhausted": False,
                    },
                )
            else:
                stop_event.wait(settings.worker_poll_seconds)

        logger.info("OGNIVAR Monitor worker stopped")
    finally:
        active_worker_metrics.reset(token)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the OGNIVAR Monitor background worker.")
    parser.add_argument(
        "--once",
        action="store_true",
        help="process one bounded batch and exit instead of polling continuously",
    )
    parser.add_argument("--max-check-jobs", type=int, default=10)
    parser.add_argument("--max-notification-jobs", type=int, default=10)
    parser.add_argument("--max-email-notification-jobs", type=int, default=10)
    parser.add_argument("--max-escalation-jobs", type=int, default=10)
    parser.add_argument("--max-slo-alert-policies", type=int, default=10)
    parser.add_argument("--max-runtime-seconds", type=float, default=45.0)
    args = parser.parse_args()

    if not args.once:
        settings = get_settings()
        stop_event = Event()
        metrics_server = None
        if settings.worker_metrics_port > 0:
            staleness_seconds = max(
                float(settings.worker_lease_seconds), settings.worker_poll_seconds * 5.0
            )
            metrics_server = start_worker_metrics_server(
                host=settings.worker_metrics_host,
                port=settings.worker_metrics_port,
                metrics=worker_metrics,
                staleness_seconds=staleness_seconds,
                allowed_hosts=settings.metrics_allowed_hosts,
                metrics_token=settings.metrics_token,
            )

        def request_shutdown(signum: int, _frame: object) -> None:
            logger.info("Received signal %s; finishing the current worker operation", signum)
            stop_event.set()

        previous_sigint = signal.signal(signal.SIGINT, request_shutdown)
        previous_sigterm = signal.signal(signal.SIGTERM, request_shutdown)
        try:
            run_forever(stop_event)
        finally:
            if metrics_server is not None:
                metrics_server.shutdown()
                metrics_server.server_close()
            signal.signal(signal.SIGINT, previous_sigint)
            signal.signal(signal.SIGTERM, previous_sigterm)
        return

    summary = run_once(
        max_check_jobs=args.max_check_jobs,
        max_notification_jobs=args.max_notification_jobs,
        max_email_notification_jobs=args.max_email_notification_jobs,
        max_escalation_jobs=args.max_escalation_jobs,
        max_slo_alert_policies=args.max_slo_alert_policies,
        max_runtime_seconds=args.max_runtime_seconds,
    )
    logger.info(
        "worker_cycle_completed",
        extra={
            "event": "worker.cycle.completed",
            "worker_cycle": "one_shot",
            "scheduled_checks": summary.scheduled_checks,
            "processed_check_jobs": summary.processed_check_jobs,
            "processed_notifications": summary.processed_notifications,
            "processed_email_notifications": summary.processed_email_notifications,
            "processed_escalations": summary.processed_escalations,
            "evaluated_slo_alert_policies": summary.evaluated_slo_alert_policies,
            "pruned_mfa_challenges": summary.pruned_mfa_challenges,
            "pruned_mfa_pending_enrollments": summary.pruned_mfa_pending_enrollments,
            "scheduled_backups": getattr(summary, "scheduled_backups", 0),
            "elapsed_seconds": round(summary.elapsed_seconds, 3),
            "time_budget_exhausted": summary.time_budget_exhausted,
        },
    )


if __name__ == "__main__":
    main()
