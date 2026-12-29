"""Bounded database and schema dependency probes for startup, readiness and diagnostics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.database import get_session_factory
from app.migrations import inspect_schema_from_session

STATEMENT_TIMEOUT_SQL = "SET LOCAL statement_timeout = {}"


class DependencyProbeError(RuntimeError):
    """Sanitized dependency failure raised when a required runtime dependency is unusable."""

    def __init__(self, code: str, detail: str, *, error_type: str | None = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.error_type = error_type


@dataclass(frozen=True)
class ReadinessResult:
    ready: bool
    database: str
    schema: str
    detail: str | None = None


def _apply_statement_timeout(session: Session, timeout_seconds: int) -> None:
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        session.execute(text(STATEMENT_TIMEOUT_SQL.format(int(timeout_seconds * 1000))))


def probe_database_session(session: Session, *, timeout_seconds: int = 5) -> None:
    try:
        _apply_statement_timeout(session, timeout_seconds)
        session.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - sanitized dependency classification
        raise DependencyProbeError(
            "database_unavailable",
            "Database is unavailable",
            error_type=type(exc).__name__,
        ) from None


def probe_database(
    session_factory: sessionmaker | None = None,
    *,
    timeout_seconds: int = 5,
) -> None:
    factory = session_factory or get_session_factory()
    try:
        with factory() as session:
            probe_database_session(session, timeout_seconds=timeout_seconds)
            session.rollback()
    except DependencyProbeError:
        raise
    except Exception as exc:  # noqa: BLE001 - connection or session acquisition failure
        raise DependencyProbeError(
            "database_unavailable",
            "Database is unavailable",
            error_type=type(exc).__name__,
        ) from None


def check_readiness(
    session: Session,
    settings: Settings,
    *,
    timeout_seconds: int | None = None,
) -> ReadinessResult:
    """Run bounded dependency probes and classify schema compatibility."""
    effective_timeout = timeout_seconds or int(getattr(settings, "readiness_timeout_seconds", 5))
    try:
        probe_database_session(session, timeout_seconds=effective_timeout)
    except DependencyProbeError as exc:
        return ReadinessResult(
            ready=False,
            database="unavailable",
            schema="unknown",
            detail=exc.detail,
        )
    schema_enabled = bool(getattr(settings, "schema_compatibility_check", False))
    if not schema_enabled:
        return ReadinessResult(ready=True, database="ok", schema="not_checked")
    compatible, schema_status = inspect_schema_from_session(session)
    if not compatible:
        return ReadinessResult(
            ready=False,
            database="ok",
            schema=schema_status,
            detail="Database schema is not compatible",
        )
    return ReadinessResult(ready=True, database="ok", schema="current")


def startup_dependency_probe(settings: Settings, session_factory: Any | None = None) -> None:
    """Fail startup when required database connectivity or schema compatibility is missing."""
    probe_database(
        session_factory,
        timeout_seconds=int(getattr(settings, "readiness_timeout_seconds", 5)),
    )
    if not getattr(settings, "schema_compatibility_check", False):
        return
    factory = session_factory or get_session_factory()
    try:
        with factory() as session:
            compatible, schema_status = inspect_schema_from_session(session)
            session.rollback()
    except Exception as exc:  # noqa: BLE001 - sanitized startup failure
        raise DependencyProbeError(
            "schema_inspection_failed",
            "Database schema could not be inspected",
            error_type=type(exc).__name__,
        ) from None
    if not compatible:
        raise DependencyProbeError(
            f"schema_{schema_status}",
            "Database schema is not compatible",
            error_type="SchemaCompatibilityError",
        )
