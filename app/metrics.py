"""Vendor-neutral Prometheus operational metrics and bounded queue diagnostics."""

from __future__ import annotations

import contextvars
import hmac
import ipaddress
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from urllib.parse import urlsplit

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram
from prometheus_client.exposition import generate_latest
from sqlalchemy import and_, func, select, text
from sqlalchemy.orm import Session

from app.models import (
    CheckJob,
    EmailNotificationDelivery,
    IdentityEmailDelivery,
    IncidentEscalation,
    NotificationDelivery,
)

logger = logging.getLogger("ognivar.metrics")

ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
SUPPORTED_JOB_CATEGORIES = frozenset(
    {
        "check_schedule",
        "check_job",
        "escalation",
        "webhook_notification",
        "email_notification",
        "slo_alert_evaluation",
    }
)
EXECUTION_HEALTH_CATEGORIES = frozenset(
    {
        "check_job",
        "escalation",
        "webhook_notification",
        "email_notification",
    }
)
ALLOWED_JOB_OUTCOMES = frozenset(
    {
        "success",
        "retryable_failure",
        "permanent_failure",
        "cancelled",
        "stale",
    }
)
ALLOWED_BACKUP_EVENTS = frozenset(
    {
        "started",
        "completed",
        "verification_failed",
        "upload_failed",
        "scheduling_failed",
        "retention_completed",
        "retention_failed",
        "encryption_failed",
        "decryption_failed",
        "recovery_validation_failed",
        "storage_unavailable",
        "failed",
        "other",
    }
)
DEFAULT_MAX_CONSECUTIVE_JOB_FAILURES = 5
QUEUE_DIAGNOSTICS_STATEMENT_TIMEOUT_MS = 2000
HTTP_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
WORKER_DURATION_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)
LIFECYCLE_STATES = ("starting", "ready", "draining", "stopped", "failed")


def normalize_http_method(method: str | None) -> str:
    """Bound HTTP method labels to standard verbs."""
    normalized = (method or "").upper()
    if normalized in ALLOWED_HTTP_METHODS:
        return normalized
    return "OTHER"


def classify_status_code(status_code: int) -> str:
    """Map numeric HTTP status codes to bounded status-class labels."""
    if 100 <= status_code < 600:
        return f"{status_code // 100}xx"
    return "other"


def is_metrics_client_allowed(client_host: str | None, allowed_hosts_csv: str) -> bool:
    """Return whether client_host matches any configured IP or CIDR in allowed_hosts_csv."""
    if not client_host:
        return False
    try:
        client_ip = ipaddress.ip_address(client_host.strip())
    except ValueError:
        return False

    for entry in allowed_hosts_csv.split(","):
        candidate = entry.strip()
        if not candidate:
            continue
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if client_ip in network:
            return True
    return False


def verify_metrics_bearer_token(authorization_header: str | None, expected_token: str) -> bool:
    """Constant-time verification for optional metrics bearer authentication."""
    if not expected_token:
        return True
    if not authorization_header:
        return False
    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    return hmac.compare_digest(token, expected_token)


class HttpMetrics:
    """Process-local HTTP metrics backed by an isolated Prometheus CollectorRegistry."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry(auto_describe=True)
        self.requests_total = Counter(
            "ognivar_http_requests_total",
            "Total HTTP requests handled by this API process.",
            labelnames=("method", "route", "status_class"),
            registry=self.registry,
        )
        self.request_duration_seconds = Histogram(
            "ognivar_http_request_duration_seconds",
            "HTTP request duration in seconds for this API process.",
            labelnames=("method", "route", "status_class"),
            buckets=HTTP_DURATION_BUCKETS,
            registry=self.registry,
        )
        self.requests_in_progress = Gauge(
            "ognivar_http_requests_in_progress",
            "Number of HTTP requests currently in progress in this API process.",
            registry=self.registry,
        )
        self.database_ready = Gauge(
            "ognivar_database_ready",
            "Result of the latest /ready DB check in this API process (1=ready, 0=unavailable).",
            registry=self.registry,
        )
        self.database_ready_last_checked_timestamp_seconds = Gauge(
            "ognivar_database_ready_last_checked_timestamp_seconds",
            "Unix timestamp of the latest /ready DB check in this API process.",
            registry=self.registry,
        )
        self.schema_compatible = Gauge(
            "ognivar_database_schema_compatible",
            "Latest schema compatibility result (1=current or check disabled, 0=incompatible).",
            registry=self.registry,
        )
        self.startup_total = Counter(
            "ognivar_api_startup_total",
            "Total API startup attempts by outcome in this process.",
            labelnames=("outcome",),
            registry=self.registry,
        )
        self.startup_duration_seconds = Histogram(
            "ognivar_api_startup_duration_seconds",
            "Duration of API startup attempts in seconds.",
            labelnames=("outcome",),
            buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
            registry=self.registry,
        )
        self.lifecycle_state = Gauge(
            "ognivar_api_lifecycle_state",
            "Current API process lifecycle state (one state gauge is 1).",
            labelnames=("state",),
            registry=self.registry,
        )
        self.ready = Gauge(
            "ognivar_api_ready",
            "Whether the API process lifecycle is ready (1=ready, 0=not ready).",
            registry=self.registry,
        )
        self.uptime_seconds = Gauge(
            "ognivar_api_uptime_seconds",
            "Seconds since this API process initialized its lifecycle.",
            registry=self.registry,
        )
        for state_name in LIFECYCLE_STATES:
            self.lifecycle_state.labels(state=state_name).set(
                1.0 if state_name == "starting" else 0.0
            )
        for outcome in ("success", "failure"):
            self.startup_total.labels(outcome=outcome).inc(0)
        self.ready.set(0.0)
        self.schema_compatible.set(0.0)

    def record_startup(self, *, outcome: str, duration_seconds: float) -> None:
        bounded_outcome = outcome if outcome in {"success", "failure"} else "failure"
        self.startup_total.labels(outcome=bounded_outcome).inc()
        self.startup_duration_seconds.labels(outcome=bounded_outcome).observe(
            max(0.0, duration_seconds)
        )

    def set_lifecycle_state(self, state: str) -> None:
        bounded_state = state if state in LIFECYCLE_STATES else "failed"
        for state_name in LIFECYCLE_STATES:
            self.lifecycle_state.labels(state=state_name).set(
                1.0 if state_name == bounded_state else 0.0
            )
        self.ready.set(1.0 if bounded_state == "ready" else 0.0)

    def set_schema_status(self, status: str) -> None:
        self.schema_compatible.set(1.0 if status in {"current", "not_checked"} else 0.0)

    def observe_request(
        self,
        *,
        method: str,
        route: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        bounded_method = normalize_http_method(method)
        bounded_route = route or "unmatched"
        status_class = classify_status_code(status_code)
        self.requests_total.labels(
            method=bounded_method,
            route=bounded_route,
            status_class=status_class,
        ).inc()
        self.request_duration_seconds.labels(
            method=bounded_method,
            route=bounded_route,
            status_class=status_class,
        ).observe(max(0.0, duration_seconds))


class WorkerMetrics:
    """Process-local worker cycle, job and progress metrics."""

    def __init__(
        self,
        *,
        max_consecutive_job_failures: int = DEFAULT_MAX_CONSECUTIVE_JOB_FAILURES,
    ) -> None:
        self._lock = Lock()
        self._last_success_unix: float = 0.0
        self._consecutive_failures: int = 0
        self._consecutive_job_failures: int = 0
        self._category_consecutive_job_failures: dict[str, int] = {
            category: 0 for category in sorted(EXECUTION_HEALTH_CATEGORIES)
        }
        self.max_consecutive_job_failures = max_consecutive_job_failures
        self.registry = CollectorRegistry(auto_describe=True)
        self.cycles_total = Counter(
            "ognivar_worker_cycles_total",
            "Total worker polling cycles executed by this worker process.",
            labelnames=("mode", "outcome"),
            registry=self.registry,
        )
        self.cycle_duration_seconds = Histogram(
            "ognivar_worker_cycle_duration_seconds",
            "Duration of worker cycles in seconds in this worker process.",
            labelnames=("mode", "outcome"),
            buckets=WORKER_DURATION_BUCKETS,
            registry=self.registry,
        )
        self.jobs_total = Counter(
            "ognivar_worker_jobs_total",
            "Total background work items processed by this worker process.",
            labelnames=("category", "outcome"),
            registry=self.registry,
        )
        self.last_success_timestamp_seconds = Gauge(
            "ognivar_worker_last_success_timestamp_seconds",
            "Unix timestamp of the last successful worker cycle in this worker process.",
            registry=self.registry,
        )
        self.last_progress_timestamp_seconds = Gauge(
            "ognivar_worker_last_progress_timestamp_seconds",
            "Unix timestamp of the last worker cycle that processed or scheduled work.",
            registry=self.registry,
        )
        self.consecutive_failures = Gauge(
            "ognivar_worker_consecutive_failures",
            "Number of consecutive failed worker cycles in this worker process.",
            registry=self.registry,
        )
        self.consecutive_job_failures = Gauge(
            "ognivar_worker_consecutive_job_failures",
            "Number of consecutive failed jobs without a successful job in this worker process.",
            registry=self.registry,
        )
        self.category_consecutive_job_failures = Gauge(
            "ognivar_worker_category_consecutive_job_failures",
            "Consecutive failed jobs per execution category without a success in that category.",
            labelnames=("category",),
            registry=self.registry,
        )
        for category in sorted(EXECUTION_HEALTH_CATEGORIES):
            self.category_consecutive_job_failures.labels(category=category).set(0)
        self.healthy = Gauge(
            "ognivar_worker_healthy",
            "Whether this worker process has recent successful cycles without persistent failures.",
            registry=self.registry,
        )
        self.backup_events_total = Counter(
            "ognivar_backup_events_total",
            "Total backup lifecycle events observed by this worker process.",
            labelnames=("event",),
            registry=self.registry,
        )
        for event in sorted(ALLOWED_BACKUP_EVENTS):
            self.backup_events_total.labels(event=event).inc(0)
        self.backup_enabled = Gauge(
            "ognivar_backup_enabled",
            "Whether scheduled backups are enabled in this worker process (1=enabled, 0=disabled).",
            registry=self.registry,
        )
        self.backup_schedule_interval_seconds = Gauge(
            "ognivar_backup_schedule_interval_seconds",
            "Configured scheduled backup interval in seconds.",
            registry=self.registry,
        )
        self.backup_last_attempt_timestamp_seconds = Gauge(
            "ognivar_backup_last_attempt_timestamp_seconds",
            "Unix timestamp of the last scheduled backup attempt in this worker process.",
            registry=self.registry,
        )
        self.backup_last_success_timestamp_seconds = Gauge(
            "ognivar_backup_last_success_timestamp_seconds",
            "Unix timestamp of the last successful scheduled backup in this worker process.",
            registry=self.registry,
        )
        self.backup_last_failure_timestamp_seconds = Gauge(
            "ognivar_backup_last_failure_timestamp_seconds",
            "Unix timestamp of the last failed scheduled backup in this worker process.",
            registry=self.registry,
        )
        self.backup_consecutive_failures = Gauge(
            "ognivar_backup_consecutive_failures",
            "Number of consecutive failed scheduled backups in this worker process.",
            registry=self.registry,
        )
        self.backup_last_duration_seconds = Gauge(
            "ognivar_backup_last_duration_seconds",
            "Duration in seconds of the last scheduled backup attempt.",
            registry=self.registry,
        )
        self.backup_last_run_success = Gauge(
            "ognivar_backup_last_run_success",
            "Whether the last scheduled backup attempt succeeded (1=success, 0=failure).",
            registry=self.registry,
        )
        self.startup_total = Counter(
            "ognivar_worker_startup_total",
            "Total worker startup attempts by outcome in this process.",
            labelnames=("outcome",),
            registry=self.registry,
        )
        for outcome in ("success", "failure"):
            self.startup_total.labels(outcome=outcome).inc(0)
        self.lifecycle_state = Gauge(
            "ognivar_worker_lifecycle_state",
            "Current worker process lifecycle state (one state gauge is 1).",
            labelnames=("state",),
            registry=self.registry,
        )
        for state_name in LIFECYCLE_STATES:
            self.lifecycle_state.labels(state=state_name).set(
                1.0 if state_name == "starting" else 0.0
            )
        self.ready = Gauge(
            "ognivar_worker_ready",
            "Whether the worker process lifecycle is ready (1=ready, 0=not ready).",
            registry=self.registry,
        )
        self.ready.set(0.0)
        self.uptime_seconds = Gauge(
            "ognivar_worker_uptime_seconds",
            "Seconds since this worker process began its lifecycle.",
            registry=self.registry,
        )
        self._lifecycle_started_monotonic = time.monotonic()

    def record_startup(self, *, outcome: str) -> None:
        bounded_outcome = outcome if outcome in {"success", "failure"} else "failure"
        self.startup_total.labels(outcome=bounded_outcome).inc()

    def set_lifecycle_state(self, state: str) -> None:
        bounded_state = state if state in LIFECYCLE_STATES else "failed"
        for state_name in LIFECYCLE_STATES:
            self.lifecycle_state.labels(state=state_name).set(
                1.0 if state_name == bounded_state else 0.0
            )
        self.ready.set(1.0 if bounded_state == "ready" else 0.0)

    def record_backup_event(self, event: str, count: int = 1) -> None:
        if count <= 0:
            return
        bounded_event = event if event in ALLOWED_BACKUP_EVENTS else "other"
        self.backup_events_total.labels(event=bounded_event).inc(count)

    def update_backup_status(
        self,
        *,
        enabled: bool | None = None,
        interval_seconds: float | None = None,
        last_success_unix: float | None = None,
        last_attempt_unix: float | None = None,
        last_failure_unix: float | None = None,
        consecutive_failures: int | None = None,
        last_duration_seconds: float | None = None,
        last_run_success: bool | None = None,
    ) -> None:
        with self._lock:
            if enabled is not None:
                self.backup_enabled.set(1.0 if enabled else 0.0)
            if interval_seconds is not None:
                self.backup_schedule_interval_seconds.set(max(0.0, float(interval_seconds)))
            if last_success_unix is not None:
                self.backup_last_success_timestamp_seconds.set(max(0.0, float(last_success_unix)))
            if last_attempt_unix is not None:
                self.backup_last_attempt_timestamp_seconds.set(max(0.0, float(last_attempt_unix)))
            if last_failure_unix is not None:
                self.backup_last_failure_timestamp_seconds.set(max(0.0, float(last_failure_unix)))
            if consecutive_failures is not None:
                self.backup_consecutive_failures.set(max(0, int(consecutive_failures)))
            if last_duration_seconds is not None:
                self.backup_last_duration_seconds.set(max(0.0, float(last_duration_seconds)))
            if last_run_success is not None:
                self.backup_last_run_success.set(1.0 if last_run_success else 0.0)

    def record_job(self, category: str, outcome: str, count: int = 1) -> None:
        if count <= 0:
            return
        bounded_category = category if category in SUPPORTED_JOB_CATEGORIES else "other"
        bounded_outcome = outcome if outcome in ALLOWED_JOB_OUTCOMES else "permanent_failure"
        self.jobs_total.labels(category=bounded_category, outcome=bounded_outcome).inc(count)
        with self._lock:
            if bounded_outcome == "success" and bounded_category in EXECUTION_HEALTH_CATEGORIES:
                self._consecutive_job_failures = 0
                self._category_consecutive_job_failures[bounded_category] = 0
                self.category_consecutive_job_failures.labels(category=bounded_category).set(0)
            elif bounded_outcome in {"retryable_failure", "permanent_failure"}:
                self._consecutive_job_failures += count
                if bounded_category in EXECUTION_HEALTH_CATEGORIES:
                    new_count = (
                        self._category_consecutive_job_failures.get(bounded_category, 0) + count
                    )
                    self._category_consecutive_job_failures[bounded_category] = new_count
                    self.category_consecutive_job_failures.labels(category=bounded_category).set(
                        new_count
                    )
            self.consecutive_job_failures.set(self._consecutive_job_failures)

    def record_cycle_success(
        self,
        *,
        mode: str,
        duration_seconds: float,
        made_progress: bool,
        staleness_seconds: float,
        now_unix: float | None = None,
    ) -> None:
        bounded_mode = "one_shot" if mode == "one_shot" else "continuous"
        timestamp = time.time() if now_unix is None else now_unix
        self.cycles_total.labels(mode=bounded_mode, outcome="success").inc()
        self.cycle_duration_seconds.labels(mode=bounded_mode, outcome="success").observe(
            max(0.0, duration_seconds)
        )
        with self._lock:
            self._last_success_unix = timestamp
            self._consecutive_failures = 0
            self.last_success_timestamp_seconds.set(timestamp)
            if made_progress:
                self.last_progress_timestamp_seconds.set(timestamp)
            self.consecutive_failures.set(0)
            self._update_health_unlocked(staleness_seconds=staleness_seconds, now_unix=timestamp)

    def record_cycle_failure(
        self,
        *,
        mode: str,
        duration_seconds: float,
        staleness_seconds: float,
        now_unix: float | None = None,
    ) -> None:
        bounded_mode = "one_shot" if mode == "one_shot" else "continuous"
        timestamp = time.time() if now_unix is None else now_unix
        self.cycles_total.labels(mode=bounded_mode, outcome="error").inc()
        self.cycle_duration_seconds.labels(mode=bounded_mode, outcome="error").observe(
            max(0.0, duration_seconds)
        )
        with self._lock:
            self._consecutive_failures += 1
            self.consecutive_failures.set(self._consecutive_failures)
            self._update_health_unlocked(staleness_seconds=staleness_seconds, now_unix=timestamp)

    def record_cycle_cancelled(
        self,
        *,
        mode: str,
        duration_seconds: float,
        staleness_seconds: float,
        now_unix: float | None = None,
    ) -> None:
        bounded_mode = "one_shot" if mode == "one_shot" else "continuous"
        timestamp = time.time() if now_unix is None else now_unix
        self.cycles_total.labels(mode=bounded_mode, outcome="cancelled").inc()
        self.cycle_duration_seconds.labels(mode=bounded_mode, outcome="cancelled").observe(
            max(0.0, duration_seconds)
        )
        with self._lock:
            self._update_health_unlocked(staleness_seconds=staleness_seconds, now_unix=timestamp)

    def refresh_health(self, *, staleness_seconds: float, now_unix: float | None = None) -> bool:
        timestamp = time.time() if now_unix is None else now_unix
        with self._lock:
            return self._update_health_unlocked(
                staleness_seconds=staleness_seconds, now_unix=timestamp
            )

    def _update_health_unlocked(self, *, staleness_seconds: float, now_unix: float) -> bool:
        persistent_category_failure = any(
            count >= self.max_consecutive_job_failures
            for count in self._category_consecutive_job_failures.values()
        )
        is_healthy = (
            self._last_success_unix > 0.0
            and self._consecutive_failures == 0
            and self._consecutive_job_failures < self.max_consecutive_job_failures
            and not persistent_category_failure
            and (now_unix - self._last_success_unix) <= staleness_seconds
        )
        self.healthy.set(1.0 if is_healthy else 0.0)
        return is_healthy

    def render_prometheus(self, *, staleness_seconds: float) -> bytes:
        self.refresh_health(staleness_seconds=staleness_seconds)
        self.uptime_seconds.set(max(0.0, time.monotonic() - self._lifecycle_started_monotonic))
        return generate_latest(self.registry)


worker_metrics = WorkerMetrics()
active_worker_metrics: contextvars.ContextVar[WorkerMetrics] = contextvars.ContextVar(
    "ognivar_active_worker_metrics", default=worker_metrics
)


@dataclass(frozen=True)
class QueueDiagnosticsSnapshot:
    pending_counts: dict[str, int]
    oldest_pending_age_seconds: dict[str, float]
    expired_leases: dict[str, int]
    dead_notifications: dict[str, int]


def _age_seconds(oldest: datetime | str | None, now: datetime) -> float:
    if oldest is None:
        return 0.0
    if isinstance(oldest, str):
        oldest = datetime.fromisoformat(oldest)
    if oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=UTC)
    return max(0.0, (now - oldest).total_seconds())


def collect_queue_diagnostics(
    db: Session,
    *,
    lease_seconds: int,
    now: datetime | None = None,
) -> QueueDiagnosticsSnapshot:
    """Query bounded queue depth, oldest pending age, expired leases and dead deliveries."""
    current_time = now or datetime.now(UTC)
    lease_cutoff = current_time - timedelta(seconds=lease_seconds)

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(text(f"SET LOCAL statement_timeout = {QUEUE_DIAGNOSTICS_STATEMENT_TIMEOUT_MS}"))

    check_pending_row = db.execute(
        select(func.count(CheckJob.id), func.min(CheckJob.created_at)).where(
            CheckJob.status == "queued"
        )
    ).one()
    check_expired = (
        db.scalar(
            select(func.count(CheckJob.id)).where(
                and_(
                    CheckJob.status == "running",
                    CheckJob.locked_at.is_not(None),
                    CheckJob.locked_at < lease_cutoff,
                )
            )
        )
        or 0
    )

    webhook_pending_row = db.execute(
        select(
            func.count(NotificationDelivery.id),
            func.min(NotificationDelivery.available_at),
        ).where(NotificationDelivery.status == "queued")
    ).one()
    webhook_expired = (
        db.scalar(
            select(func.count(NotificationDelivery.id)).where(
                and_(
                    NotificationDelivery.status == "delivering",
                    NotificationDelivery.locked_at.is_not(None),
                    NotificationDelivery.locked_at < lease_cutoff,
                )
            )
        )
        or 0
    )
    webhook_dead = (
        db.scalar(
            select(func.count(NotificationDelivery.id)).where(NotificationDelivery.status == "dead")
        )
        or 0
    )

    email_pending_row = db.execute(
        select(
            func.count(EmailNotificationDelivery.id),
            func.min(EmailNotificationDelivery.available_at),
        ).where(EmailNotificationDelivery.status == "queued")
    ).one()
    email_expired = (
        db.scalar(
            select(func.count(EmailNotificationDelivery.id)).where(
                and_(
                    EmailNotificationDelivery.status == "delivering",
                    EmailNotificationDelivery.locked_at.is_not(None),
                    EmailNotificationDelivery.locked_at < lease_cutoff,
                )
            )
        )
        or 0
    )
    email_dead = (
        db.scalar(
            select(func.count(EmailNotificationDelivery.id)).where(
                EmailNotificationDelivery.status == "dead"
            )
        )
        or 0
    )
    identity_email_pending_row = db.execute(
        select(
            func.count(IdentityEmailDelivery.id),
            func.min(IdentityEmailDelivery.available_at),
        ).where(IdentityEmailDelivery.status == "queued")
    ).one()
    identity_email_expired = (
        db.scalar(
            select(func.count(IdentityEmailDelivery.id)).where(
                and_(
                    IdentityEmailDelivery.status == "delivering",
                    IdentityEmailDelivery.locked_at.is_not(None),
                    IdentityEmailDelivery.locked_at < lease_cutoff,
                )
            )
        )
        or 0
    )
    identity_email_dead = (
        db.scalar(
            select(func.count(IdentityEmailDelivery.id)).where(
                IdentityEmailDelivery.status == "dead"
            )
        )
        or 0
    )
    email_pending_candidates = [
        value
        for value in (email_pending_row[1], identity_email_pending_row[1])
        if value is not None
    ]
    combined_email_pending_oldest = (
        min(email_pending_candidates) if email_pending_candidates else None
    )

    escalation_pending_row = db.execute(
        select(
            func.count(IncidentEscalation.id),
            func.min(IncidentEscalation.next_escalation_at),
        ).where(
            and_(
                IncidentEscalation.status == "active",
                IncidentEscalation.next_escalation_at.is_not(None),
                IncidentEscalation.next_escalation_at <= current_time,
            )
        )
    ).one()

    return QueueDiagnosticsSnapshot(
        pending_counts={
            "check_job": int(check_pending_row[0] or 0),
            "webhook_notification": int(webhook_pending_row[0] or 0),
            "email_notification": int(email_pending_row[0] or 0)
            + int(identity_email_pending_row[0] or 0),
            "escalation": int(escalation_pending_row[0] or 0),
        },
        oldest_pending_age_seconds={
            "check_job": _age_seconds(check_pending_row[1], current_time),
            "webhook_notification": _age_seconds(webhook_pending_row[1], current_time),
            "email_notification": _age_seconds(combined_email_pending_oldest, current_time),
            "escalation": _age_seconds(escalation_pending_row[1], current_time),
        },
        expired_leases={
            "check_job": int(check_expired),
            "webhook_notification": int(webhook_expired),
            "email_notification": int(email_expired) + int(identity_email_expired),
        },
        dead_notifications={
            "webhook": int(webhook_dead),
            "email": int(email_dead) + int(identity_email_dead),
        },
    )


def build_queue_diagnostics_registry(
    db: Session,
    *,
    lease_seconds: int,
) -> CollectorRegistry:
    """Build a per-scrape Prometheus registry for queue diagnostics, failing safely on DB error."""
    registry = CollectorRegistry(auto_describe=True)
    available_gauge = Gauge(
        "ognivar_queue_diagnostics_available",
        "Whether database-backed queue diagnostic queries succeeded (1=available, 0=unavailable).",
        registry=registry,
    )
    try:
        snapshot = collect_queue_diagnostics(db, lease_seconds=lease_seconds)
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning(
            "queue_diagnostics_unavailable",
            extra={
                "event": "metrics.queue_diagnostics.unavailable",
                "error_type": type(exc).__name__,
            },
        )
        available_gauge.set(0.0)
        return registry

    available_gauge.set(1.0)
    pending_gauge = Gauge(
        "ognivar_queue_pending_jobs",
        "Number of pending work items currently queued or due in PostgreSQL.",
        labelnames=("category",),
        registry=registry,
    )
    oldest_gauge = Gauge(
        "ognivar_queue_oldest_pending_age_seconds",
        "Age in seconds of the oldest pending work item per category (0 when empty).",
        labelnames=("category",),
        registry=registry,
    )
    expired_gauge = Gauge(
        "ognivar_queue_expired_leases",
        "Number of claimed work items whose worker lease has expired.",
        labelnames=("category",),
        registry=registry,
    )
    dead_gauge = Gauge(
        "ognivar_notification_deliveries_dead",
        "Number of notification deliveries currently in dead status.",
        labelnames=("channel",),
        registry=registry,
    )

    for category, count in snapshot.pending_counts.items():
        pending_gauge.labels(category=category).set(count)
    for category, age in snapshot.oldest_pending_age_seconds.items():
        oldest_gauge.labels(category=category).set(age)
    for category, expired in snapshot.expired_leases.items():
        expired_gauge.labels(category=category).set(expired)
    for channel, dead_count in snapshot.dead_notifications.items():
        dead_gauge.labels(channel=channel).set(dead_count)

    return registry


def start_worker_metrics_server(
    *,
    host: str,
    port: int,
    metrics: WorkerMetrics,
    staleness_seconds: float,
    allowed_hosts: str = "127.0.0.1,::1",
    metrics_token: str = "",
) -> ThreadingHTTPServer:
    """Start an internal-only HTTP server exposing worker process metrics."""

    class WorkerMetricsHandler(BaseHTTPRequestHandler):
        def _send_error_response(
            self,
            status_code: int,
            detail: str,
            *,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = detail.encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _authorize_request(self) -> bool:
            client_host = self.client_address[0] if self.client_address else None
            if not is_metrics_client_allowed(client_host, allowed_hosts):
                self._send_error_response(403, "Forbidden")
                return False
            if metrics_token:
                auth_header = self.headers.get("Authorization")
                if not auth_header:
                    self._send_error_response(
                        401,
                        "Unauthorized",
                        extra_headers={"WWW-Authenticate": "Bearer"},
                    )
                    return False
                if not verify_metrics_bearer_token(auth_header, metrics_token):
                    self._send_error_response(403, "Forbidden")
                    return False
            return True

        def _handle_read(self, *, send_body: bool) -> None:
            if not self._authorize_request():
                return
            if urlsplit(self.path).path != "/metrics":
                self._send_error_response(404, "Not Found")
                return
            try:
                payload = metrics.render_prometheus(staleness_seconds=staleness_seconds)
            except Exception as exc:
                logger.warning(
                    "worker_metrics_render_failed",
                    extra={
                        "event": "metrics.worker.render_failed",
                        "error_type": type(exc).__name__,
                    },
                )
                self._send_error_response(500, "Metrics unavailable")
                return
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE_LATEST)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if send_body:
                self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            self._handle_read(send_body=True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle_read(send_body=False)

        def _method_not_allowed(self) -> None:
            self._send_error_response(
                405,
                "Method Not Allowed",
                extra_headers={"Allow": "GET, HEAD"},
            )

        def do_POST(self) -> None:  # noqa: N802
            self._method_not_allowed()

        def do_PUT(self) -> None:  # noqa: N802
            self._method_not_allowed()

        def do_DELETE(self) -> None:  # noqa: N802
            self._method_not_allowed()

        def do_PATCH(self) -> None:  # noqa: N802
            self._method_not_allowed()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((host, port), WorkerMetricsHandler)
    thread = Thread(target=server.serve_forever, name="worker-metrics-http", daemon=True)
    thread.start()
    return server
