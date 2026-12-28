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

from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Counter, Gauge, Histogram
from prometheus_client.exposition import generate_latest
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.models import (
    CheckJob,
    EmailNotificationDelivery,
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
HTTP_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
WORKER_DURATION_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0)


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

    def __init__(self) -> None:
        self._lock = Lock()
        self._last_success_unix: float = 0.0
        self._consecutive_failures: int = 0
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
        self.healthy = Gauge(
            "ognivar_worker_healthy",
            "Whether this worker process has recent successful cycles without consecutive errors.",
            registry=self.registry,
        )

    def record_job(self, category: str, outcome: str, count: int = 1) -> None:
        if count <= 0:
            return
        bounded_category = category if category in SUPPORTED_JOB_CATEGORIES else "other"
        bounded_outcome = "success" if outcome == "success" else "failed"
        self.jobs_total.labels(category=bounded_category, outcome=bounded_outcome).inc(count)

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

    def refresh_health(self, *, staleness_seconds: float, now_unix: float | None = None) -> bool:
        timestamp = time.time() if now_unix is None else now_unix
        with self._lock:
            return self._update_health_unlocked(
                staleness_seconds=staleness_seconds, now_unix=timestamp
            )

    def _update_health_unlocked(self, *, staleness_seconds: float, now_unix: float) -> bool:
        is_healthy = (
            self._last_success_unix > 0.0
            and self._consecutive_failures == 0
            and (now_unix - self._last_success_unix) <= staleness_seconds
        )
        self.healthy.set(1.0 if is_healthy else 0.0)
        return is_healthy

    def render_prometheus(self, *, staleness_seconds: float) -> bytes:
        self.refresh_health(staleness_seconds=staleness_seconds)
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
            "email_notification": int(email_pending_row[0] or 0),
            "escalation": int(escalation_pending_row[0] or 0),
        },
        oldest_pending_age_seconds={
            "check_job": _age_seconds(check_pending_row[1], current_time),
            "webhook_notification": _age_seconds(webhook_pending_row[1], current_time),
            "email_notification": _age_seconds(email_pending_row[1], current_time),
            "escalation": _age_seconds(escalation_pending_row[1], current_time),
        },
        expired_leases={
            "check_job": int(check_expired),
            "webhook_notification": int(webhook_expired),
            "email_notification": int(email_expired),
        },
        dead_notifications={
            "webhook": int(webhook_dead),
            "email": int(email_dead),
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
) -> ThreadingHTTPServer:
    """Start an internal-only HTTP server exposing worker process metrics."""

    class WorkerMetricsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/metrics":
                self.send_response(404)
                self.end_headers()
                return
            payload = metrics.render_prometheus(staleness_seconds=staleness_seconds)
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE_LATEST)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer((host, port), WorkerMetricsHandler)
    thread = Thread(target=server.serve_forever, name="worker-metrics-http", daemon=True)
    thread.start()
    return server
