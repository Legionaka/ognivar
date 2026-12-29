"""Structured logging and request correlation helpers."""

import contextvars
import json
import logging
import sys
from datetime import UTC, datetime
from uuid import UUID, uuid4

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "ognivar_request_id", default="-"
)


class JsonLogFormatter(logging.Formatter):
    """Emit stable JSON records with a deliberately small, safe field allowlist."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", request_id_var.get()),
        }
        for key in (
            "event",
            "service",
            "method",
            "path",
            "status_code",
            "duration_ms",
            "worker_cycle",
            "scheduled_checks",
            "processed_check_jobs",
            "processed_notifications",
            "processed_email_notifications",
            "processed_escalations",
            "evaluated_slo_alert_policies",
            "elapsed_seconds",
            "time_budget_exhausted",
            "error_type",
            "task",
            "pruned_mfa_challenges",
            "pruned_mfa_pending_enrollments",
            "role",
            "lifecycle",
            "outcome",
            "status",
            "error_code",
            "app_version",
            "git_revision",
            "release_id",
            "build_timestamp",
            "migration_status",
            "current_revision",
            "repository_head",
            "check",
            "case_name",
        ):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            # Keep diagnostic classification without serialising exception text that
            # may contain a connection URL, remote target or provider response.
            payload["error_type"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def configure_logging(service: str, *, level: str = "INFO") -> None:
    """Configure process-wide JSON stdout logging without adding duplicate handlers."""
    normalized_level = getattr(logging, level.strip().upper(), None)
    if not isinstance(normalized_level, int):
        normalized_level = logging.INFO
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stdout)
        root.addHandler(handler)
    for handler in root.handlers:
        handler.setFormatter(JsonLogFormatter())
    root.setLevel(normalized_level)
    # Explicitly enable the application logger namespace. A host or test runner may
    # have configured these loggers with a restrictive level or disabled flag; the
    # root logger level alone does not override either setting on child loggers.
    application_logger = logging.getLogger("ognivar")
    application_logger.setLevel(normalized_level)
    application_logger.disabled = False
    api_logger = logging.getLogger("ognivar.api")
    api_logger.setLevel(normalized_level)
    api_logger.disabled = False
    api_logger.propagate = True
    logging.getLogger("uvicorn.access").setLevel(max(logging.WARNING, normalized_level))
    logging.getLogger("ognivar").info(
        "logging_configured",
        extra={"event": "logging.configured", "service": service, "status": "ok"},
    )


def normalize_request_id(value: str | None) -> str:
    """Accept only UUID request identifiers; otherwise create an unguessable identifier."""
    if value:
        try:
            return str(UUID(value))
        except (ValueError, AttributeError):
            pass
    return str(uuid4())
