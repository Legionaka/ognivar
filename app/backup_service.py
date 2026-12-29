"""Scheduled backup orchestration, locking, state tracking and operational alerts."""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event, Lock
from typing import Any
from weakref import WeakKeyDictionary

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.backup_common import BackupError
from app.backup_config import BackupSettings, load_backup_settings, validate_backup_settings
from app.backup_crypto import BackupKeyRing
from app.backup_storage import BackupStorage, build_backup_storage
from app.metrics import WorkerMetrics, active_worker_metrics, worker_metrics

logger = logging.getLogger("ognivar_monitor.worker")

BACKUP_ADVISORY_LOCK_KEY = 0x4F474E4956415242
STATE_FORMAT_VERSION = 1
DEFAULT_LOCK_STALE_SECONDS = 3600
_CONFIG_FAILURE_BACKOFF_BASE_SECONDS = 60.0
_CONFIG_FAILURE_BACKOFF_MAX_SECONDS = 3600.0
_scheduler_backoff_lock = Lock()
_scheduler_backoff_states: WeakKeyDictionary[WorkerMetrics, dict[str, Any]] = WeakKeyDictionary()


def _iso_now(now: datetime) -> str:
    return now.astimezone(UTC).isoformat()


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _state_defaults(settings: BackupSettings) -> dict[str, Any]:
    return {
        "state_format_version": STATE_FORMAT_VERSION,
        "updated_at": None,
        "status": "idle",
        "current_run_id": None,
        "last_run_id": None,
        "last_attempt_at": None,
        "last_success_at": None,
        "last_failure_at": None,
        "consecutive_failures": 0,
        "last_error_code": None,
        "last_error_message": None,
        "last_duration_seconds": None,
        "last_artifact_name": None,
        "last_manifest_name": None,
        "last_storage_backend": None,
        "last_encrypted": None,
        "last_encryption_key_id": None,
        "last_artifact_sha256": None,
        "last_artifact_byte_size": None,
        "last_retention": None,
        "last_alert_at": None,
        "last_alert_event": None,
        "last_alert_error_code": None,
        "schedule_interval_seconds": settings.schedule_interval_seconds,
    }


def _prepare_state_directory(directory: Path) -> Path:
    if directory.is_symlink():
        raise BackupError(
            "backup_state_directory_rejected", "Backup state directory must not be a symlink"
        )
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        raise BackupError(
            "backup_state_directory_unavailable", "Backup state directory could not be created"
        ) from None
    if directory.is_symlink() or not directory.is_dir():
        raise BackupError(
            "backup_state_directory_unavailable", "Backup state path is not a directory"
        )
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


class BackupStateStore:
    def __init__(self, settings: BackupSettings) -> None:
        self.settings = settings
        self.state_dir = Path(settings.effective_state_dir)
        self.state_path = self.state_dir / "state.json"
        self.ledger_path = self.state_dir / "runs.jsonl"

    def initialize(self) -> None:
        _prepare_state_directory(self.state_dir)

    def read_state(self) -> dict[str, Any]:
        if self.state_path.is_symlink():
            raise BackupError("backup_state_invalid", "Backup state file must not be a symlink")
        if not self.state_path.exists():
            return _state_defaults(self.settings)
        if not self.state_path.is_file():
            raise BackupError("backup_state_invalid", "Backup state path is not a regular file")
        try:
            raw = self.state_path.read_text(encoding="utf-8")
        except OSError:
            raise BackupError(
                "backup_state_unreadable", "Backup state file could not be read"
            ) from None
        try:
            state = json.loads(raw)
        except json.JSONDecodeError:
            raise BackupError(
                "backup_state_invalid", "Backup state file is not valid JSON"
            ) from None
        if not isinstance(state, dict) or state.get("state_format_version") != STATE_FORMAT_VERSION:
            raise BackupError("backup_state_invalid", "Backup state file format is not supported")
        defaults = _state_defaults(self.settings)
        merged = {**defaults, **state}
        return merged

    def write_state(self, state: dict[str, Any]) -> None:
        self.initialize()
        if self.state_path.is_symlink():
            raise BackupError("backup_state_invalid", "Backup state file must not be a symlink")
        payload = (
            json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        temp_path = self.state_dir / f".state-{secrets.token_hex(8)}.partial"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        descriptor = None
        try:
            descriptor = os.open(temp_path, flags, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = None
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(temp_path, 0o600)
            except OSError:
                pass
            os.replace(temp_path, self.state_path)
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
        except OSError:
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            try:
                if temp_path.exists() or temp_path.is_symlink():
                    temp_path.unlink()
            except OSError:
                pass
            raise BackupError(
                "backup_state_write_failed", "Backup state file could not be written"
            ) from None

    def append_run(self, record: dict[str, Any]) -> None:
        self.initialize()
        payload = (
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        try:
            if self.ledger_path.is_symlink():
                raise BackupError(
                    "backup_ledger_rejected", "Backup run ledger must not be a symlink"
                )
            descriptor = os.open(self.ledger_path, flags, 0o600)
            try:
                with os.fdopen(descriptor, "ab") as handle:
                    descriptor = -1
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                if descriptor != -1:
                    os.close(descriptor)
            try:
                os.chmod(self.ledger_path, 0o600)
            except OSError:
                pass
        except BackupError:
            raise
        except OSError:
            raise BackupError(
                "backup_ledger_write_failed", "Backup run ledger could not be written"
            ) from None


def _resolve_engine(session_factory: sessionmaker | None) -> Any | None:
    if session_factory is None:
        return None
    bind = (
        getattr(session_factory, "kw", {}).get("bind") if hasattr(session_factory, "kw") else None
    )
    if bind is not None:
        return bind
    try:
        with session_factory() as session:
            return session.get_bind()
    except Exception:  # noqa: BLE001 - fall back to file lock if engine unavailable
        return None


class BackupExecutionLock:
    """Cross-worker lock using PostgreSQL advisory locks with a file-lock fallback."""

    def __init__(
        self,
        settings: BackupSettings,
        session_factory: sessionmaker | None = None,
        *,
        stale_seconds: float | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.stale_seconds = (
            float(stale_seconds)
            if stale_seconds is not None
            else max(
                float(settings.create_timeout_seconds) * 2.0 + 900.0, DEFAULT_LOCK_STALE_SECONDS
            )
        )
        self._engine: Any | None = None
        self._connection: Any | None = None
        self._mode: str | None = None
        self._file_token: str | None = None
        self._lock_path = Path(settings.lock_file)

    def _try_advisory_connection(self) -> bool | None:
        engine = _resolve_engine(self.session_factory)
        if engine is None:
            return None
        dialect = getattr(getattr(engine, "dialect", None), "name", None)
        if dialect != "postgresql":
            return None
        connection = None
        try:
            connection = engine.connect()
            acquired = bool(
                connection.execute(
                    text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": BACKUP_ADVISORY_LOCK_KEY},
                ).scalar()
            )
            connection.commit()
            if not acquired:
                connection.close()
                return False
            self._connection = connection
            self._engine = engine
            self._mode = "postgresql_advisory_lock"
            return True
        except (SQLAlchemyError, OSError):
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass
            raise BackupError(
                "backup_lock_unavailable", "PostgreSQL backup coordination lock could not be used"
            ) from None

    def _try_file_lock(self) -> bool:
        directory = _prepare_state_directory(self._lock_path.parent)
        _ = directory
        token = secrets.token_hex(16)
        payload = (
            json.dumps(
                {
                    "token": token,
                    "pid": os.getpid(),
                    "acquired_at": datetime.now(UTC).isoformat(),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY

        def _create() -> bool:
            try:
                descriptor = os.open(self._lock_path, flags, 0o600)
            except FileExistsError:
                return False
            except OSError:
                raise BackupError(
                    "backup_lock_unavailable", "Backup coordination lock file could not be created"
                ) from None
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(self._lock_path, 0o600)
                except OSError:
                    pass
                return True
            except OSError:
                try:
                    if self._lock_path.exists():
                        self._lock_path.unlink()
                except OSError:
                    pass
                raise BackupError(
                    "backup_lock_unavailable", "Backup coordination lock file could not be written"
                ) from None

        def _activate() -> bool:
            if _create():
                self._file_token = token
                self._mode = "file_lock"
                return True
            return False

        if _activate():
            return True
        if self._lock_path.is_symlink():
            raise BackupError(
                "backup_lock_unavailable", "Backup coordination lock path is a symlink"
            )
        stale = False
        try:
            lock_age = time.time() - self._lock_path.stat().st_mtime
            if lock_age > self.stale_seconds:
                stale = True
            else:
                try:
                    data = json.loads(self._lock_path.read_text(encoding="utf-8"))
                    acquired_at = _parse_iso(data.get("acquired_at"))
                    if acquired_at is not None:
                        if (datetime.now(UTC) - acquired_at).total_seconds() > self.stale_seconds:
                            stale = True
                except (OSError, json.JSONDecodeError, AttributeError):
                    pass
        except OSError:
            return False
        if stale:
            try:
                self._lock_path.unlink()
            except OSError:
                return False
            return _activate()
        return False

    def acquire(self) -> bool:
        advisory = self._try_advisory_connection()
        if advisory is not None:
            return advisory
        return self._try_file_lock()

    def release(self) -> None:
        if self._mode == "postgresql_advisory_lock" and self._connection is not None:
            connection = self._connection
            self._connection = None
            self._mode = None
            try:
                connection.execute(
                    text("SELECT pg_advisory_unlock(:key)"),
                    {"key": BACKUP_ADVISORY_LOCK_KEY},
                )
                connection.commit()
            except Exception:  # noqa: BLE001 - closing connection also releases lock
                pass
            finally:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass
        elif self._mode == "file_lock" and self._file_token is not None:
            token = self._file_token
            self._file_token = None
            self._mode = None
            try:
                if self._lock_path.is_symlink():
                    return
                try:
                    data = json.loads(self._lock_path.read_text(encoding="utf-8"))
                    if data.get("token") != token:
                        return
                except (OSError, json.JSONDecodeError, AttributeError):
                    return
                self._lock_path.unlink()
            except OSError:
                logger.warning(
                    "Backup coordination lock file could not be removed",
                    extra={"event": "backup.scheduling.lock_release_failed"},
                )


def _error_event_name(error_code: str) -> str:
    code = error_code.lower()
    if "decrypt" in code or "decryption" in code:
        return "decryption_failed"
    if "encrypt" in code or "key_missing" in code or "encryption" in code:
        return "encryption_failed"
    if code in {"backup_storage_unavailable"}:
        return "storage_unavailable"
    if "upload" in code or "backup_storage" in code or "s3" in code:
        return "upload_failed"
    if (
        "verification" in code
        or "checksum" in code
        or "archive" in code
        or code.endswith("_failed")
        and "retention" not in code
        and "scheduling" not in code
        and "state" not in code
        and "lock" not in code
    ):
        return "verification_failed"
    if "retention" in code:
        return "retention_failed"
    if "schedule" in code or "state" in code or "lock" in code:
        return "scheduling_failed"
    return "failed"


def _emit_structured_log(level: int, message: str, fields: dict[str, Any]) -> None:
    try:
        logger.log(level, message, extra=fields)
    except Exception:  # noqa: BLE001 - alert/log failures must never break backup worker
        pass


def _record_backup_metrics(
    metrics: WorkerMetrics,
    *,
    event: str | None = None,
    enabled: bool = True,
    interval_seconds: float | None = None,
    last_success_unix: float | None = None,
    last_attempt_unix: float | None = None,
    last_failure_unix: float | None = None,
    consecutive_failures: int | None = None,
    last_duration_seconds: float | None = None,
    last_run_success: bool | None = None,
) -> None:
    try:
        if event is not None:
            metrics.record_backup_event(event)
        metrics.update_backup_status(
            enabled=enabled,
            interval_seconds=interval_seconds,
            last_success_unix=last_success_unix,
            last_attempt_unix=last_attempt_unix,
            last_failure_unix=last_failure_unix,
            consecutive_failures=consecutive_failures,
            last_duration_seconds=last_duration_seconds,
            last_run_success=last_run_success,
        )
    except Exception as exc:  # noqa: BLE001
        _emit_structured_log(
            logging.WARNING,
            "backup_metric_record_failed",
            {"event": "backup.metrics.failed", "error_type": type(exc).__name__},
        )


def _state_timestamp(state: dict[str, Any], key: str) -> float:
    parsed = _parse_iso(state.get(key))
    return parsed.timestamp() if parsed is not None else 0.0


def _state_duration(state: dict[str, Any]) -> float:
    value = state.get("last_duration_seconds")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value >= 0:
            return float(value)
    return 0.0


def _state_failure_count(state: dict[str, Any]) -> int:
    value = state.get("consecutive_failures")
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return 0


def _hydrate_backup_metrics(
    metrics: WorkerMetrics,
    settings: BackupSettings,
    state: dict[str, Any],
    *,
    event: str | None = None,
) -> None:
    """Republish persisted backup state so restarts and skipped cycles stay observable."""
    _record_backup_metrics(
        metrics,
        event=event,
        enabled=True,
        interval_seconds=settings.schedule_interval_seconds,
        last_success_unix=_state_timestamp(state, "last_success_at"),
        last_attempt_unix=_state_timestamp(state, "last_attempt_at"),
        last_failure_unix=_state_timestamp(state, "last_failure_at"),
        consecutive_failures=_state_failure_count(state),
        last_duration_seconds=_state_duration(state),
        last_run_success=state.get("status") == "succeeded",
    )


def _reset_scheduler_backoff(metrics: WorkerMetrics) -> None:
    with _scheduler_backoff_lock:
        _scheduler_backoff_states.pop(metrics, None)


def _mark_alert_if_due(
    state: dict[str, Any],
    *,
    now: datetime,
    settings: BackupSettings,
    alert_event: str,
    error_code: str,
) -> bool:
    last_alert_at = _parse_iso(state.get("last_alert_at"))
    cooldown = float(settings.alert_cooldown_seconds)
    if last_alert_at is not None and cooldown > 0:
        elapsed = (now - last_alert_at).total_seconds()
        if elapsed < cooldown:
            return False
    state["last_alert_at"] = _iso_now(now)
    state["last_alert_event"] = alert_event
    state["last_alert_error_code"] = error_code
    return True


def _due_for_schedule(
    settings: BackupSettings,
    state: dict[str, Any],
    now: datetime,
    *,
    stale_seconds: float,
) -> bool:
    last_attempt = _parse_iso(state.get("last_attempt_at"))
    if last_attempt is None:
        return True
    if state.get("status") == "running":
        return (now - last_attempt).total_seconds() >= stale_seconds
    return (now - last_attempt).total_seconds() >= float(settings.schedule_interval_seconds)


def run_scheduled_backup(
    *,
    session_factory: sessionmaker | None = None,
    settings: BackupSettings | None = None,
    storage: BackupStorage | None = None,
    metrics: WorkerMetrics | None = None,
    now: datetime | None = None,
    stop_event: Event | None = None,
    backup_runner: Callable[..., dict[str, Any]] | None = None,
    retention_runner: Callable[..., dict[str, Any]] | None = None,
    key_ring: BackupKeyRing | None = None,
    force: bool = False,
    lock_stale_seconds: float | None = None,
) -> dict[str, Any]:
    """Execute one due scheduled backup attempt with locking, persistence and metrics."""
    caller_supplied_now = now is not None
    effective_settings = settings or load_backup_settings()
    validate_backup_settings(effective_settings)
    if not effective_settings.schedule_enabled and not force:
        return {"status": "disabled", "executed": False, "due": False}
    active_metrics = metrics
    if active_metrics is None:
        try:
            active_metrics = active_worker_metrics.get()
        except Exception:  # noqa: BLE001
            active_metrics = worker_metrics
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    else:
        current_time = current_time.astimezone(UTC)
    store = BackupStateStore(effective_settings)
    stale_seconds = (
        float(lock_stale_seconds)
        if lock_stale_seconds is not None
        else max(
            float(effective_settings.create_timeout_seconds) * 2.0 + 900.0,
            DEFAULT_LOCK_STALE_SECONDS,
        )
    )
    try:
        state = store.read_state()
    except BackupError as exc:
        _record_backup_metrics(
            active_metrics,
            event="scheduling_failed",
            enabled=True,
            interval_seconds=effective_settings.schedule_interval_seconds,
        )
        _emit_structured_log(
            logging.ERROR,
            "backup_scheduling_failed",
            {
                "event": "backup.scheduling.failed",
                "error_code": exc.code,
                "error_message": exc.message,
            },
        )
        return {
            "status": "failed",
            "executed": False,
            "due": True,
            "error_code": exc.code,
            "error_message": exc.message,
        }
    _hydrate_backup_metrics(active_metrics, effective_settings, state)
    if not _due_for_schedule(effective_settings, state, current_time, stale_seconds=stale_seconds):
        return {"status": "skipped", "executed": False, "due": False}
    if stop_event is not None and stop_event.is_set():
        return {"status": "stopped", "executed": False, "due": True}

    lock = BackupExecutionLock(effective_settings, session_factory, stale_seconds=stale_seconds)
    try:
        acquired = lock.acquire()
    except BackupError as exc:
        _hydrate_backup_metrics(
            active_metrics, effective_settings, state, event="scheduling_failed"
        )
        _emit_structured_log(
            logging.ERROR,
            "backup_scheduling_failed",
            {
                "event": "backup.scheduling.failed",
                "error_code": exc.code,
                "error_message": exc.message,
            },
        )
        return {
            "status": "failed",
            "executed": False,
            "due": True,
            "error_code": exc.code,
            "error_message": exc.message,
        }
    if not acquired:
        _hydrate_backup_metrics(active_metrics, effective_settings, state)
        _emit_structured_log(
            logging.INFO,
            "backup_scheduled_skipped_lock_held",
            {"event": "backup.scheduling.skipped_locked"},
        )
        return {"status": "locked", "executed": False, "due": True}

    active_storage: BackupStorage | None = None
    owns_storage = storage is None
    try:
        try:
            state = store.read_state()
        except BackupError as exc:
            _record_backup_metrics(
                active_metrics,
                event="scheduling_failed",
                enabled=True,
                interval_seconds=effective_settings.schedule_interval_seconds,
            )
            _emit_structured_log(
                logging.ERROR,
                "backup_scheduling_failed",
                {
                    "event": "backup.scheduling.failed",
                    "error_code": exc.code,
                    "error_message": exc.message,
                },
            )
            return {
                "status": "failed",
                "executed": False,
                "due": True,
                "error_code": exc.code,
                "error_message": exc.message,
            }
        _hydrate_backup_metrics(active_metrics, effective_settings, state)
        if not force and not _due_for_schedule(
            effective_settings, state, current_time, stale_seconds=stale_seconds
        ):
            return {"status": "skipped", "executed": False, "due": False}
        if stop_event is not None and stop_event.is_set():
            return {"status": "stopped", "executed": False, "due": True}

        if state.get("status") == "running":
            interrupted_state = dict(state)
            interrupted_state.update(
                {
                    "status": "failed",
                    "updated_at": _iso_now(current_time),
                    "last_failure_at": state.get("last_attempt_at") or _iso_now(current_time),
                    "consecutive_failures": int(state.get("consecutive_failures") or 0) + 1,
                    "last_error_code": "backup_interrupted",
                    "last_error_message": (
                        "Previous scheduled backup did not complete before restart"
                    ),
                    "current_run_id": None,
                }
            )
            alert_due = _mark_alert_if_due(
                interrupted_state,
                now=current_time,
                settings=effective_settings,
                alert_event="scheduling_failed",
                error_code="backup_interrupted",
            )
            try:
                store.write_state(interrupted_state)
            except BackupError as exc:
                _emit_structured_log(
                    logging.WARNING,
                    "backup_state_write_failed",
                    {
                        "event": "backup.state.write_failed",
                        "error_code": exc.code,
                    },
                )
            try:
                store.append_run(
                    {
                        "event": "backup_interrupted",
                        "run_id": state.get("current_run_id"),
                        "outcome": "failed",
                        "error_code": "backup_interrupted",
                        "recorded_at": _iso_now(current_time),
                    }
                )
            except BackupError as exc:
                _emit_structured_log(
                    logging.WARNING,
                    "backup_ledger_write_failed",
                    {"event": "backup.ledger.write_failed", "error_code": exc.code},
                )
            _hydrate_backup_metrics(
                active_metrics,
                effective_settings,
                interrupted_state,
                event="scheduling_failed",
            )
            _emit_structured_log(
                logging.ERROR,
                "backup_previous_run_interrupted",
                {
                    "event": "backup.scheduled.interrupted",
                    "error_code": "backup_interrupted",
                    "consecutive_failures": interrupted_state["consecutive_failures"],
                },
            )
            if alert_due:
                _emit_structured_log(
                    logging.ERROR,
                    "backup_alert_raised",
                    {
                        "event": "backup.alert.raised",
                        "alert_event": "scheduling_failed",
                        "error_code": "backup_interrupted",
                        "cooldown_seconds": effective_settings.alert_cooldown_seconds,
                    },
                )
            state = interrupted_state

        active_storage = (
            storage if storage is not None else build_backup_storage(effective_settings)
        )
        effective_ring = key_ring
        if effective_ring is None:
            effective_ring = effective_settings.key_ring
        run_id = secrets.token_hex(8)
        attempt_iso = _iso_now(current_time)
        now_unix = current_time.timestamp()
        previous_last_success = _parse_iso(state.get("last_success_at"))
        previous_success_unix = previous_last_success.timestamp() if previous_last_success else 0.0
        running_state = dict(state)
        running_state.update(
            {
                "status": "running",
                "updated_at": attempt_iso,
                "last_attempt_at": attempt_iso,
                "current_run_id": run_id,
                "schedule_interval_seconds": effective_settings.schedule_interval_seconds,
            }
        )
        try:
            store.write_state(running_state)
        except BackupError as exc:
            _record_backup_metrics(
                active_metrics,
                event="scheduling_failed",
                enabled=True,
                interval_seconds=effective_settings.schedule_interval_seconds,
                last_success_unix=previous_success_unix,
            )
            _emit_structured_log(
                logging.ERROR,
                "backup_state_write_failed",
                {"event": "backup.state.write_failed", "error_code": exc.code},
            )
            return {
                "status": "failed",
                "executed": False,
                "due": True,
                "error_code": exc.code,
                "error_message": exc.message,
            }
        _record_backup_metrics(
            active_metrics,
            event="started",
            enabled=True,
            interval_seconds=effective_settings.schedule_interval_seconds,
            last_success_unix=previous_success_unix,
            last_attempt_unix=now_unix,
        )
        _emit_structured_log(
            logging.INFO,
            "backup_scheduled_started",
            {
                "event": "backup.scheduled.started",
                "run_id": run_id,
                "storage_backend": active_storage.backend_name,
                "encrypted": effective_ring is not None,
            },
        )
        started_monotonic = time.monotonic()
        runner = backup_runner
        if runner is None:
            from app.backup import create_backup

            runner = create_backup
        try:
            backup_result = runner(
                source_env=effective_settings.source_env,
                output_dir=None,
                timeout_seconds=effective_settings.create_timeout_seconds,
                settings=effective_settings,
                storage=active_storage,
                encryption_key_ring=effective_ring,
            )
            duration = round(time.monotonic() - started_monotonic, 6)
            retention_result: dict[str, Any] | None = None
            retention_failure: dict[str, str] | None = None
            if effective_settings.retention_apply:
                retention_started = time.monotonic()
                try:
                    retention_callable = retention_runner
                    if retention_callable is None:
                        from app.backup import run_retention

                        retention_callable = run_retention
                    retention_raw = retention_callable(
                        backup_dir=None,
                        apply=True,
                        keep_newest=effective_settings.retention_keep_newest,
                        min_age_hours=effective_settings.retention_min_age_hours,
                        settings=effective_settings,
                        storage=active_storage,
                        key_ring=effective_ring,
                    )
                    retention_result = {
                        "status": "completed",
                        "duration_seconds": round(time.monotonic() - retention_started, 6),
                        "deleted_artifacts": list(retention_raw.get("deleted_artifacts", [])),
                        "deleted_manifests": list(retention_raw.get("deleted_manifests", [])),
                        "retained_count": len(retention_raw.get("retained", [])),
                        "protected_count": len(retention_raw.get("protected", [])),
                        "expired_count": len(retention_raw.get("expired", [])),
                        "audit_log_written": bool(retention_raw.get("audit_log_written", False)),
                    }
                    _record_backup_metrics(active_metrics, event="retention_completed")
                    _emit_structured_log(
                        logging.INFO,
                        "backup_retention_completed",
                        {
                            "event": "backup.retention.completed",
                            "run_id": run_id,
                            "deleted_artifacts": len(retention_result["deleted_artifacts"]),
                            "retained_count": retention_result["retained_count"],
                            "duration_seconds": retention_result["duration_seconds"],
                        },
                    )
                except BackupError as exc:
                    retention_failure = {"error_code": exc.code, "error_message": exc.message}
                    retention_result = {
                        "status": "failed",
                        "duration_seconds": round(time.monotonic() - retention_started, 6),
                        "error_code": exc.code,
                        "error_message": exc.message,
                    }
                    _record_backup_metrics(active_metrics, event="retention_failed")
                    _emit_structured_log(
                        logging.ERROR,
                        "backup_retention_failed",
                        {
                            "event": "backup.retention.failed",
                            "run_id": run_id,
                            "error_code": exc.code,
                            "error_message": exc.message,
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - retention must not fail the backup
                    retention_failure = {
                        "error_code": "retention_unexpected_error",
                        "error_message": "Backup retention failed unexpectedly",
                    }
                    retention_result = {
                        "status": "failed",
                        "duration_seconds": round(time.monotonic() - retention_started, 6),
                        "error_code": "retention_unexpected_error",
                        "error_message": "Backup retention failed unexpectedly",
                    }
                    _record_backup_metrics(active_metrics, event="retention_failed")
                    _emit_structured_log(
                        logging.ERROR,
                        "backup_retention_failed",
                        {
                            "event": "backup.retention.failed",
                            "run_id": run_id,
                            "error_code": "retention_unexpected_error",
                            "error_message": "Backup retention failed unexpectedly",
                            "error_type": type(exc).__name__,
                        },
                    )
            completed_at = current_time if caller_supplied_now else datetime.now(UTC)
            completed_iso = _iso_now(completed_at)
            completed_unix = completed_at.timestamp()
            success_state = dict(running_state)
            success_state.update(
                {
                    "status": "succeeded",
                    "updated_at": completed_iso,
                    "last_success_at": completed_iso,
                    "last_failure_at": state.get("last_failure_at"),
                    "consecutive_failures": 0,
                    "last_error_code": None,
                    "last_error_message": None,
                    "current_run_id": None,
                    "last_run_id": run_id,
                    "last_duration_seconds": duration,
                    "last_artifact_name": backup_result.get("artifact_name"),
                    "last_manifest_name": backup_result.get("manifest_name"),
                    "last_storage_backend": backup_result.get(
                        "storage_backend", active_storage.backend_name
                    ),
                    "last_encrypted": bool(backup_result.get("encrypted")),
                    "last_encryption_key_id": backup_result.get("encryption_key_id"),
                    "last_artifact_sha256": backup_result.get("artifact_sha256"),
                    "last_artifact_byte_size": backup_result.get("artifact_byte_size"),
                    "last_retention": retention_result,
                }
            )
            try:
                store.write_state(success_state)
            except BackupError as exc:
                _record_backup_metrics(
                    active_metrics,
                    event="scheduling_failed",
                    enabled=True,
                    interval_seconds=effective_settings.schedule_interval_seconds,
                    last_success_unix=previous_success_unix,
                    last_attempt_unix=completed_unix,
                    last_run_success=False,
                )
                _emit_structured_log(
                    logging.ERROR,
                    "backup_state_write_failed",
                    {"event": "backup.state.write_failed", "error_code": exc.code},
                )
                return {
                    "status": "failed",
                    "executed": True,
                    "due": True,
                    "error_code": exc.code,
                    "error_message": exc.message,
                    "artifact_name": backup_result.get("artifact_name"),
                }
            record = {
                "event": "backup_completed",
                "run_id": run_id,
                "outcome": "succeeded",
                "recorded_at": completed_iso,
                "duration_seconds": duration,
                "storage_backend": backup_result.get(
                    "storage_backend", active_storage.backend_name
                ),
                "artifact_name": backup_result.get("artifact_name"),
                "manifest_name": backup_result.get("manifest_name"),
                "artifact_byte_size": backup_result.get("artifact_byte_size"),
                "artifact_sha256": backup_result.get("artifact_sha256"),
                "encrypted": bool(backup_result.get("encrypted")),
                "encryption_key_id": backup_result.get("encryption_key_id"),
                "retention": retention_result,
            }
            try:
                store.append_run(record)
            except BackupError as exc:
                _emit_structured_log(
                    logging.WARNING,
                    "backup_ledger_write_failed",
                    {"event": "backup.ledger.write_failed", "error_code": exc.code},
                )
            _record_backup_metrics(
                active_metrics,
                event="completed",
                enabled=True,
                interval_seconds=effective_settings.schedule_interval_seconds,
                last_success_unix=completed_unix,
                last_attempt_unix=completed_unix,
                consecutive_failures=0,
                last_duration_seconds=duration,
                last_run_success=True,
            )
            _emit_structured_log(
                logging.INFO,
                "backup_scheduled_completed",
                {
                    "event": "backup.scheduled.completed",
                    "run_id": run_id,
                    "artifact_name": backup_result.get("artifact_name"),
                    "storage_backend": backup_result.get(
                        "storage_backend", active_storage.backend_name
                    ),
                    "encrypted": bool(backup_result.get("encrypted")),
                    "encryption_key_id": backup_result.get("encryption_key_id"),
                    "duration_seconds": duration,
                    "retention_status": retention_result.get("status")
                    if retention_result
                    else "not_enabled",
                    "retention_error_code": retention_failure.get("error_code")
                    if retention_failure
                    else None,
                },
            )
            return {
                "status": "succeeded",
                "executed": True,
                "due": True,
                "run_id": run_id,
                "artifact_name": backup_result.get("artifact_name"),
                "manifest_name": backup_result.get("manifest_name"),
                "storage_backend": backup_result.get(
                    "storage_backend", active_storage.backend_name
                ),
                "encrypted": bool(backup_result.get("encrypted")),
                "encryption_key_id": backup_result.get("encryption_key_id"),
                "duration_seconds": duration,
                "retention": retention_result,
            }
        except BackupError as exc:
            duration = round(time.monotonic() - started_monotonic, 6)
            error_code = exc.code
            error_message = exc.message
            error_type = "BackupError"
            failure_at = current_time if caller_supplied_now else datetime.now(UTC)
            return _record_schedule_failure(
                store=store,
                state=running_state,
                settings=effective_settings,
                metrics=active_metrics,
                run_id=run_id,
                now=failure_at,
                duration=duration,
                error_code=error_code,
                error_message=error_message,
                error_type=error_type,
                previous_success_unix=previous_success_unix,
                storage_backend=active_storage.backend_name,
                encrypted=effective_ring is not None,
                encryption_key_id=(
                    effective_ring.current.key_id if effective_ring is not None else None
                ),
            )
        except Exception as exc:  # noqa: BLE001 - unexpected backup errors are contained
            duration = round(time.monotonic() - started_monotonic, 6)
            failure_at = current_time if caller_supplied_now else datetime.now(UTC)
            return _record_schedule_failure(
                store=store,
                state=running_state,
                settings=effective_settings,
                metrics=active_metrics,
                run_id=run_id,
                now=failure_at,
                duration=duration,
                error_code="backup_unexpected_error",
                error_message="Scheduled backup failed unexpectedly",
                error_type=type(exc).__name__,
                previous_success_unix=previous_success_unix,
                storage_backend=active_storage.backend_name,
                encrypted=effective_ring is not None,
                encryption_key_id=(
                    effective_ring.current.key_id if effective_ring is not None else None
                ),
            )
        except BaseException:
            duration = round(time.monotonic() - started_monotonic, 6)
            interrupted_at = current_time if caller_supplied_now else datetime.now(UTC)
            interrupted = dict(running_state)
            interrupted.update(
                {
                    "status": "failed",
                    "updated_at": _iso_now(interrupted_at),
                    "last_failure_at": _iso_now(interrupted_at),
                    "consecutive_failures": int(state.get("consecutive_failures") or 0) + 1,
                    "last_error_code": "backup_interrupted",
                    "last_error_message": "Scheduled backup was interrupted",
                    "current_run_id": None,
                    "last_run_id": run_id,
                    "last_duration_seconds": duration,
                }
            )
            try:
                store.write_state(interrupted)
            except BackupError:
                pass
            _record_backup_metrics(
                active_metrics,
                event="failed",
                enabled=True,
                interval_seconds=effective_settings.schedule_interval_seconds,
                last_success_unix=previous_success_unix,
                last_attempt_unix=interrupted_at.timestamp(),
                last_failure_unix=interrupted_at.timestamp(),
                consecutive_failures=interrupted["consecutive_failures"],
                last_duration_seconds=duration,
                last_run_success=False,
            )
            _emit_structured_log(
                logging.ERROR,
                "backup_scheduled_interrupted",
                {
                    "event": "backup.scheduled.interrupted",
                    "run_id": run_id,
                    "error_code": "backup_interrupted",
                },
            )
            raise
    finally:
        try:
            lock.release()
        except Exception as exc:  # noqa: BLE001
            _emit_structured_log(
                logging.WARNING,
                "backup_lock_release_failed",
                {
                    "event": "backup.scheduling.lock_release_failed",
                    "error_type": type(exc).__name__,
                },
            )
        if owns_storage and active_storage is not None:
            try:
                active_storage.close()
            except Exception as exc:  # noqa: BLE001
                _emit_structured_log(
                    logging.WARNING,
                    "backup_storage_close_failed",
                    {
                        "event": "backup.storage.close_failed",
                        "error_type": type(exc).__name__,
                    },
                )


def _record_schedule_failure(
    *,
    store: BackupStateStore,
    state: dict[str, Any],
    settings: BackupSettings,
    metrics: WorkerMetrics,
    run_id: str,
    now: datetime,
    duration: float,
    error_code: str,
    error_message: str,
    error_type: str,
    previous_success_unix: float,
    storage_backend: str,
    encrypted: bool,
    encryption_key_id: str | None,
) -> dict[str, Any]:
    event = _error_event_name(error_code)
    failure_iso = _iso_now(now)
    failure_unix = now.timestamp()
    failed_state = dict(state)
    failed_state.update(
        {
            "status": "failed",
            "updated_at": failure_iso,
            "last_failure_at": failure_iso,
            "consecutive_failures": int(state.get("consecutive_failures") or 0) + 1,
            "last_error_code": error_code,
            "last_error_message": error_message,
            "current_run_id": None,
            "last_run_id": run_id,
            "last_duration_seconds": duration,
            "last_storage_backend": storage_backend,
            "last_encrypted": encrypted,
            "last_encryption_key_id": encryption_key_id,
        }
    )
    alert_due = _mark_alert_if_due(
        failed_state,
        now=now,
        settings=settings,
        alert_event=event,
        error_code=error_code,
    )
    state_write_error: str | None = None
    try:
        store.write_state(failed_state)
    except BackupError as exc:
        state_write_error = exc.code
        _record_backup_metrics(metrics, event="scheduling_failed")
        _emit_structured_log(
            logging.ERROR,
            "backup_state_write_failed",
            {"event": "backup.state.write_failed", "error_code": exc.code},
        )
    record = {
        "event": "backup_failed",
        "run_id": run_id,
        "outcome": "failed",
        "recorded_at": failure_iso,
        "duration_seconds": duration,
        "storage_backend": storage_backend,
        "encrypted": encrypted,
        "encryption_key_id": encryption_key_id,
        "error_code": error_code,
        "error_message": error_message,
        "error_type": error_type,
        "consecutive_failures": failed_state["consecutive_failures"],
    }
    try:
        store.append_run(record)
    except BackupError as exc:
        _emit_structured_log(
            logging.WARNING,
            "backup_ledger_write_failed",
            {"event": "backup.ledger.write_failed", "error_code": exc.code},
        )
    _record_backup_metrics(
        metrics,
        event=event if state_write_error is None else "scheduling_failed",
        enabled=True,
        interval_seconds=settings.schedule_interval_seconds,
        last_success_unix=previous_success_unix,
        last_attempt_unix=failure_unix,
        last_failure_unix=failure_unix,
        consecutive_failures=failed_state["consecutive_failures"],
        last_duration_seconds=duration,
        last_run_success=False,
    )
    _emit_structured_log(
        logging.ERROR,
        "backup_scheduled_failed",
        {
            "event": "backup.scheduled.failed",
            "run_id": run_id,
            "error_code": error_code,
            "error_message": error_message,
            "error_type": error_type,
            "duration_seconds": duration,
            "storage_backend": storage_backend,
            "encrypted": encrypted,
            "encryption_key_id": encryption_key_id,
            "consecutive_failures": failed_state["consecutive_failures"],
            "alert_raised": alert_due,
        },
    )
    if alert_due:
        _emit_structured_log(
            logging.ERROR,
            "backup_alert_raised",
            {
                "event": "backup.alert.raised",
                "alert_event": event,
                "error_code": error_code,
                "cooldown_seconds": settings.alert_cooldown_seconds,
            },
        )
    return {
        "status": "failed",
        "executed": True,
        "due": True,
        "run_id": run_id,
        "error_code": error_code,
        "error_message": error_message,
        "error_event": event,
        "consecutive_failures": failed_state["consecutive_failures"],
        "alert_raised": alert_due,
        "state_write_error": state_write_error,
        "duration_seconds": duration,
    }


def run_backup_scheduler_cycle(
    session_factory: sessionmaker | None,
    metrics: WorkerMetrics | None = None,
    *,
    stop_event: Event | None = None,
) -> dict[str, Any]:
    """Worker integration helper that contains configuration and scheduling failures."""
    active_metrics = metrics or worker_metrics
    try:
        settings = load_backup_settings()
        _reset_scheduler_backoff(active_metrics)
        if not settings.schedule_enabled:
            _record_backup_metrics(
                active_metrics,
                enabled=False,
                interval_seconds=settings.schedule_interval_seconds,
            )
            return {"status": "disabled", "executed": False, "due": False}
        return run_scheduled_backup(
            session_factory=session_factory,
            settings=settings,
            metrics=active_metrics,
            stop_event=stop_event,
        )
    except Exception as exc:  # noqa: BLE001 - backup scheduling must not crash worker
        error_code = exc.code if isinstance(exc, BackupError) else "backup_scheduling_failed"
        error_message = (
            exc.message
            if isinstance(exc, BackupError)
            else "Backup scheduling configuration or initialization failed"
        )
        now_monotonic = time.monotonic()
        with _scheduler_backoff_lock:
            backoff = _scheduler_backoff_states.setdefault(
                active_metrics,
                {
                    "failure_count": 0,
                    "last_error_code": None,
                    "next_attempt_monotonic": 0.0,
                    "suppressed_count": 0,
                },
            )
            if (
                backoff["failure_count"] > 0
                and backoff["last_error_code"] == error_code
                and now_monotonic < backoff["next_attempt_monotonic"]
            ):
                backoff["suppressed_count"] += 1
                suppressed = True
                failure_count = backoff["failure_count"]
                retry_after = max(0.0, backoff["next_attempt_monotonic"] - now_monotonic)
                suppressed_count = backoff["suppressed_count"]
            else:
                if backoff["last_error_code"] == error_code:
                    failure_count = backoff["failure_count"] + 1
                else:
                    failure_count = 1
                backoff["failure_count"] = failure_count
                backoff["last_error_code"] = error_code
                backoff["suppressed_count"] = 0
                delay = min(
                    _CONFIG_FAILURE_BACKOFF_MAX_SECONDS,
                    _CONFIG_FAILURE_BACKOFF_BASE_SECONDS * (2 ** min(failure_count - 1, 10)),
                )
                backoff["next_attempt_monotonic"] = now_monotonic + delay
                suppressed = False
                retry_after = delay
                suppressed_count = 0
        if not suppressed:
            _record_backup_metrics(active_metrics, event="scheduling_failed")
            _emit_structured_log(
                logging.ERROR,
                "backup_scheduling_failed",
                {
                    "event": "backup.scheduling.failed",
                    "error_code": error_code,
                    "error_message": error_message,
                    "error_type": type(exc).__name__,
                    "consecutive_failures": failure_count,
                    "retry_after_seconds": round(retry_after, 3),
                },
            )
        return {
            "status": "failed",
            "executed": False,
            "due": True,
            "error_code": error_code,
            "error_message": error_message,
            "throttled": suppressed,
            "config_failure_backoff_seconds": round(retry_after, 3),
            "suppressed_failure_count": suppressed_count,
        }
