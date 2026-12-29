from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import backup_service
from app.backup import BackupError
from app.backup_config import BackupSettings
from app.backup_service import (
    BACKUP_ADVISORY_LOCK_KEY,
    BackupExecutionLock,
    BackupStateStore,
    run_backup_scheduler_cycle,
    run_scheduled_backup,
)
from app.backup_storage import LocalBackupStorage
from app.metrics import WorkerMetrics
from app.worker import run_once


def _settings(tmp_path: Path, **overrides) -> BackupSettings:
    values = {
        "backup_dir": str(tmp_path / "backups"),
        "state_dir": str(tmp_path / "state"),
        "schedule_enabled": True,
        "schedule_interval_seconds": 60,
        "create_timeout_seconds": 10.0,
        "alert_cooldown_seconds": 3600,
        "retention_apply": False,
    }
    values.update(overrides)
    return BackupSettings(**values)


def _success_result(**overrides):
    result = {
        "status": "created",
        "artifact_name": "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        "manifest_name": "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump.manifest.json",
        "artifact_byte_size": 1234,
        "artifact_sha256": "a" * 64,
        "storage_backend": "local",
        "encrypted": False,
        "encryption_key_id": None,
    }
    result.update(overrides)
    return result


def test_state_store_reads_defaults_writes_privately_and_rejects_corruption(tmp_path):
    settings = _settings(tmp_path)
    store = BackupStateStore(settings)
    defaults = store.read_state()
    assert defaults["status"] == "idle"
    assert defaults["consecutive_failures"] == 0

    state = dict(defaults)
    state["status"] = "running"
    state["last_attempt_at"] = datetime.now(UTC).isoformat()
    store.write_state(state)
    assert json.loads(store.state_path.read_text(encoding="utf-8"))["status"] == "running"
    if os.name != "nt":
        assert store.state_path.stat().st_mode & 0o777 == 0o600
        assert store.state_dir.stat().st_mode & 0o777 == 0o700

    store.append_run({"event": "backup_completed", "outcome": "succeeded"})
    store.append_run({"event": "backup_failed", "outcome": "failed"})
    lines = store.ledger_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["outcome"] == "succeeded"

    store.state_path.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(BackupError) as exc_info:
        store.read_state()
    assert exc_info.value.code == "backup_state_invalid"

    store.state_path.unlink()
    try:
        store.state_path.symlink_to(tmp_path / "outside.json")
    except OSError:
        pytest.skip("Symlinks are not available in this environment.")
    with pytest.raises(BackupError) as exc_info:
        store.read_state()
    assert exc_info.value.code == "backup_state_invalid"


def test_file_lock_prevents_duplicates_stale_recovery_and_ownership_safe_release(tmp_path):
    settings = _settings(tmp_path)
    first = BackupExecutionLock(settings, stale_seconds=1.0)
    second = BackupExecutionLock(settings, stale_seconds=1.0)
    assert first.acquire() is True
    assert first._mode == "file_lock"
    assert second.acquire() is False
    first.release()
    assert second.acquire() is True
    second.release()
    assert not Path(settings.lock_file).exists()

    # Stale lock from a crashed worker is safely stolen; old owner cannot remove new lock.
    first = BackupExecutionLock(settings, stale_seconds=1.0)
    assert first.acquire() is True
    lock_path = Path(settings.lock_file)
    old_payload = json.loads(lock_path.read_text(encoding="utf-8"))
    old_payload["acquired_at"] = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    lock_path.write_text(json.dumps(old_payload), encoding="utf-8")
    old_time = time.time() - 7200
    os.utime(lock_path, (old_time, old_time))
    second = BackupExecutionLock(settings, stale_seconds=1.0)
    assert second.acquire() is True
    new_token = json.loads(lock_path.read_text(encoding="utf-8"))["token"]
    assert new_token != old_payload["token"]
    first.release()
    assert lock_path.exists()
    second.release()
    assert not lock_path.exists()


def test_postgresql_advisory_lock_acquire_and_release():
    class FakeDialect:
        name = "postgresql"

    class FakeScalarResult:
        def __init__(self, value):
            self.value = value

        def scalar(self):
            return self.value

    class FakeConnection:
        def __init__(self, owner):
            self.owner = owner
            self.calls = []
            self.closed = False
            self.commits = 0

        def execute(self, statement, params=None):
            self.calls.append((str(statement), params))
            value = self.owner.try_lock if "pg_try_advisory_lock" in str(statement) else True
            return FakeScalarResult(value)

        def commit(self):
            self.commits += 1

        def close(self):
            self.closed = True

    class FakeEngine:
        def __init__(self, *, try_lock=True):
            self.dialect = FakeDialect()
            self.try_lock = try_lock
            self.connections = []

        def connect(self):
            connection = FakeConnection(self)
            self.connections.append(connection)
            return connection

    class FakeFactory:
        def __init__(self, engine):
            self.kw = {"bind": engine}

    engine = FakeEngine(try_lock=True)
    lock = BackupExecutionLock(_settings(Path(".")), FakeFactory(engine))
    assert lock.acquire() is True
    assert lock._mode == "postgresql_advisory_lock"
    connection = engine.connections[0]
    assert connection.calls[0][0] == "SELECT pg_try_advisory_lock(:key)"
    assert connection.calls[0][1] == {"key": BACKUP_ADVISORY_LOCK_KEY}
    lock.release()
    assert any("pg_advisory_unlock" in call[0] for call in connection.calls)
    assert connection.commits == 2
    assert connection.closed is True

    busy_engine = FakeEngine(try_lock=False)
    busy_lock = BackupExecutionLock(_settings(Path(".")), FakeFactory(busy_engine))
    assert busy_lock.acquire() is False
    assert busy_engine.connections[0].closed is True


def test_scheduled_backup_disabled_by_default_and_due_interval(tmp_path):
    settings = _settings(tmp_path, schedule_enabled=False)
    storage = LocalBackupStorage(tmp_path / "backups")
    calls = []

    def runner(**kwargs):
        calls.append(kwargs)
        return _success_result()

    now = datetime(2026, 1, 1, tzinfo=UTC)
    disabled = run_scheduled_backup(
        settings=settings,
        storage=storage,
        now=now,
        backup_runner=runner,
    )
    assert disabled["status"] == "disabled"
    assert disabled["executed"] is False
    assert calls == []
    assert not (tmp_path / "state" / "state.json").exists()

    enabled = _settings(tmp_path)
    metrics = WorkerMetrics()
    first = run_scheduled_backup(
        settings=enabled,
        storage=storage,
        metrics=metrics,
        now=now,
        backup_runner=runner,
    )
    assert first["status"] == "succeeded"
    assert first["executed"] is True
    assert len(calls) == 1
    assert calls[0]["source_env"] == "DATABASE_URL_UNPOOLED"
    state = json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))
    assert state["status"] == "succeeded"
    assert state["consecutive_failures"] == 0
    assert state["last_artifact_name"] == _success_result()["artifact_name"]
    assert state["last_encrypted"] is False
    ledger = [
        json.loads(line)
        for line in (tmp_path / "state" / "runs.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [item["event"] for item in ledger] == ["backup_completed"]
    assert metrics.backup_events_total.labels(event="started")._value.get() == 1.0
    assert metrics.backup_events_total.labels(event="completed")._value.get() == 1.0
    assert metrics.backup_last_success_timestamp_seconds._value.get() == now.timestamp()
    assert metrics.backup_last_run_success._value.get() == 1.0
    assert metrics.backup_consecutive_failures._value.get() == 0.0

    not_due = run_scheduled_backup(
        settings=enabled,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=30),
        backup_runner=runner,
    )
    assert not_due["status"] == "skipped"
    assert not_due["due"] is False
    assert len(calls) == 1

    due = run_scheduled_backup(
        settings=enabled,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=61),
        backup_runner=runner,
    )
    assert due["status"] == "succeeded"
    assert len(calls) == 2


def test_scheduled_backup_failure_classification_cooldown_and_last_success_preservation(
    tmp_path, caplog
):
    settings = _settings(tmp_path, schedule_interval_seconds=1)
    storage = LocalBackupStorage(tmp_path / "backups")
    metrics = WorkerMetrics()
    now = datetime(2026, 1, 1, tzinfo=UTC)

    good = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert good["status"] == "succeeded"
    success_timestamp = metrics.backup_last_success_timestamp_seconds._value.get()

    def failing(**kwargs):
        raise BackupError(
            "backup_storage_unavailable",
            "Object storage request failed synthetic-secret-value",
        )

    caplog.set_level(logging.INFO, logger="ognivar_monitor.worker")
    first_failure = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=10),
        backup_runner=failing,
    )
    assert first_failure["status"] == "failed"
    assert first_failure["executed"] is True
    assert first_failure["error_code"] == "backup_storage_unavailable"
    assert first_failure["error_event"] == "storage_unavailable"
    assert first_failure["consecutive_failures"] == 1
    assert first_failure["alert_raised"] is True
    assert metrics.backup_last_success_timestamp_seconds._value.get() == success_timestamp
    assert metrics.backup_last_run_success._value.get() == 0.0
    assert metrics.backup_consecutive_failures._value.get() == 1.0
    assert metrics.backup_events_total.labels(event="storage_unavailable")._value.get() == 1.0
    assert "synthetic-secret-value" not in caplog.text

    second_failure = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=11),
        backup_runner=failing,
    )
    assert second_failure["status"] == "failed"
    assert second_failure["consecutive_failures"] == 2
    assert second_failure["alert_raised"] is False
    assert metrics.backup_consecutive_failures._value.get() == 2.0

    after_cooldown = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(hours=3),
        backup_runner=failing,
    )
    assert after_cooldown["consecutive_failures"] == 3
    assert after_cooldown["alert_raised"] is True

    state = json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))
    assert state["status"] == "failed"
    assert state["last_error_code"] == "backup_storage_unavailable"
    assert state["last_success_at"] is not None
    ledger = [
        json.loads(line)
        for line in (tmp_path / "state" / "runs.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [item["outcome"] for item in ledger] == [
        "succeeded",
        "failed",
        "failed",
        "failed",
    ]


def test_scheduled_backup_unexpected_error_is_sanitized_and_does_not_crash(tmp_path, caplog):
    settings = _settings(tmp_path)
    metrics = WorkerMetrics()

    def exploding(**_kwargs):
        raise RuntimeError("secret-db-password synthetic-secret-value")

    result = run_scheduled_backup(
        settings=settings,
        storage=LocalBackupStorage(tmp_path / "backups"),
        metrics=metrics,
        now=datetime(2026, 1, 1, tzinfo=UTC),
        backup_runner=exploding,
    )
    assert result["status"] == "failed"
    assert result["error_code"] == "backup_unexpected_error"
    assert result["error_message"] == "Scheduled backup failed unexpectedly"
    assert "synthetic-secret-value" not in json.dumps(result)
    assert "synthetic-secret-value" not in caplog.text

    # Metrics recording failures must not break scheduling.
    class BrokenMetrics:
        def record_backup_event(self, *args, **kwargs):
            raise RuntimeError("metric failure")

        def update_backup_status(self, *args, **kwargs):
            raise RuntimeError("metric failure")

    result_with_broken_metrics = run_scheduled_backup(
        settings=settings,
        storage=LocalBackupStorage(tmp_path / "backups"),
        metrics=BrokenMetrics(),
        now=datetime(2026, 1, 1, tzinfo=UTC),
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert result_with_broken_metrics["status"] in {"succeeded", "skipped"}


def test_scheduled_backup_retention_hook_runs_after_success_only(tmp_path):
    settings = _settings(tmp_path, retention_apply=True, retention_keep_newest=2)
    storage = LocalBackupStorage(tmp_path / "backups")
    metrics = WorkerMetrics()
    retention_calls = []
    now = datetime(2026, 1, 1, tzinfo=UTC)

    def retention_runner(**kwargs):
        retention_calls.append(kwargs)
        return {
            "deleted_artifacts": ["old.dump"],
            "deleted_manifests": ["old.dump.manifest.json"],
            "retained": ["keep.dump"],
            "protected": [{"artifact_name": "keep.dump", "reason": "newest_valid_backup"}],
            "expired": ["old.dump"],
            "audit_log_written": True,
        }

    result = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
        retention_runner=retention_runner,
    )
    assert result["status"] == "succeeded"
    assert result["retention"]["status"] == "completed"
    assert len(retention_calls) == 1
    assert retention_calls[0]["apply"] is True
    assert retention_calls[0]["keep_newest"] == 2
    state = json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))
    assert state["last_retention"]["status"] == "completed"
    assert state["last_retention"]["deleted_artifacts"] == ["old.dump"]

    def failing_retention(**kwargs):
        raise BackupError("retention_failed", "Retention failed")

    second = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=61),
        backup_runner=lambda **kwargs: _success_result(),
        retention_runner=failing_retention,
    )
    assert second["status"] == "succeeded"
    assert second["retention"]["status"] == "failed"
    assert metrics.backup_events_total.labels(event="retention_failed")._value.get() == 1.0

    third = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now + timedelta(seconds=122),
        backup_runner=lambda **kwargs: (_ for _ in ()).throw(
            BackupError("pg_dump_failed", "pg_dump failed")
        ),
        retention_runner=retention_runner,
    )
    assert third["status"] == "failed"
    assert len(retention_calls) == 1


def test_scheduled_backup_lock_contention_and_graceful_stop(tmp_path):
    settings = _settings(tmp_path)
    storage = LocalBackupStorage(tmp_path / "backups")
    started = threading.Event()
    release = threading.Event()
    calls = []

    def slow_runner(**kwargs):
        calls.append(kwargs)
        started.set()
        assert release.wait(timeout=5)
        return _success_result()

    now = datetime(2026, 1, 1, tzinfo=UTC)
    result_holder = {}

    def run_first():
        result_holder["first"] = run_scheduled_backup(
            settings=settings,
            storage=storage,
            now=now,
            backup_runner=slow_runner,
        )

    thread = threading.Thread(target=run_first)
    thread.start()
    assert started.wait(timeout=5)
    second = run_scheduled_backup(
        settings=settings,
        storage=storage,
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert second["status"] in {"locked", "skipped"}
    assert second["executed"] is False
    release.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert result_holder["first"]["status"] == "succeeded"
    assert len(calls) == 1

    # A due schedule is skipped as locked when another holder owns the coordination lock.
    fresh_settings = _settings(tmp_path / "fresh")
    external_lock = BackupExecutionLock(fresh_settings)
    assert external_lock.acquire() is True
    locked = run_scheduled_backup(
        settings=fresh_settings,
        storage=LocalBackupStorage(tmp_path / "fresh" / "backups"),
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert locked["status"] == "locked"
    assert locked["executed"] is False
    external_lock.release()

    stop_event = threading.Event()
    stop_event.set()
    stopped = run_scheduled_backup(
        settings=_settings(tmp_path / "other"),
        storage=LocalBackupStorage(tmp_path / "other" / "backups"),
        now=now,
        stop_event=stop_event,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert stopped["status"] == "stopped"
    assert stopped["executed"] is False
    assert not (tmp_path / "other" / "state" / "state.json").exists()


def test_interrupted_previous_run_is_recorded_and_retried(tmp_path):
    settings = _settings(tmp_path, schedule_interval_seconds=3600)
    storage = LocalBackupStorage(tmp_path / "backups")
    store = BackupStateStore(settings)
    now = datetime(2026, 1, 1, 12, tzinfo=UTC)
    interrupted_state = store.read_state()
    interrupted_state.update(
        {
            "status": "running",
            "current_run_id": "crashed-run",
            "last_attempt_at": (now - timedelta(hours=2)).isoformat(),
            "updated_at": (now - timedelta(hours=2)).isoformat(),
        }
    )
    store.write_state(interrupted_state)
    metrics = WorkerMetrics()
    result = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert result["status"] == "succeeded"
    ledger = [
        json.loads(line) for line in store.ledger_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [item["event"] for item in ledger] == ["backup_interrupted", "backup_completed"]
    assert ledger[0]["run_id"] == "crashed-run"
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0
    state = store.read_state()
    assert state["status"] == "succeeded"
    assert state["consecutive_failures"] == 0


def test_corrupt_state_fails_closed_and_records_scheduling_failure(tmp_path):
    settings = _settings(tmp_path)
    store = BackupStateStore(settings)
    store.initialize()
    store.state_path.write_text("{corrupt", encoding="utf-8")
    metrics = WorkerMetrics()
    result = run_scheduled_backup(
        settings=settings,
        storage=LocalBackupStorage(tmp_path / "backups"),
        metrics=metrics,
        now=datetime(2026, 1, 1, tzinfo=UTC),
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert result["status"] == "failed"
    assert result["error_code"] == "backup_state_invalid"
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0


def test_run_backup_scheduler_cycle_contains_configuration_errors(monkeypatch, tmp_path):
    metrics = WorkerMetrics()
    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "s3")
    for name in (
        "OGNIVAR_BACKUP_S3_ENDPOINT",
        "OGNIVAR_BACKUP_S3_BUCKET",
        "OGNIVAR_BACKUP_S3_ACCESS_KEY",
        "OGNIVAR_BACKUP_S3_SECRET_KEY",
        "OGNIVAR_BACKUP_ENCRYPTION_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    result = run_backup_scheduler_cycle(None, metrics)
    assert result["status"] == "failed"
    assert result["error_code"] == "invalid_backup_configuration"
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0

    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "false")
    disabled = run_backup_scheduler_cycle(None, metrics)
    assert disabled["status"] == "disabled"
    assert metrics.backup_enabled._value.get() == 0.0

    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("OGNIVAR_BACKUP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(
        backup_service,
        "run_scheduled_backup",
        lambda **kwargs: {"status": "succeeded", "executed": True, "due": True},
    )
    enabled = run_backup_scheduler_cycle(None, metrics)
    assert enabled["status"] == "succeeded"
    assert enabled["executed"] is True


def test_worker_run_once_invokes_scheduler_safely_and_can_disable_it(
    session_factory, monkeypatch, tmp_path
):
    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            telemetry_retention_days=90,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr("app.worker.prune_expired_rate_limits", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr("app.worker._prune_mfa_maintenance", lambda *_args, **_kwargs: (0, 0))
    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_args, **_kwargs: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(
        "app.worker.process_one_email_notification", lambda *_args, **_kwargs: False
    )

    calls = []

    def fake_cycle(session_factory, metrics, stop_event=None):
        calls.append((session_factory, metrics, stop_event))
        return {"status": "succeeded", "executed": True, "due": True}

    monkeypatch.setattr(backup_service, "run_backup_scheduler_cycle", fake_cycle)
    metrics = WorkerMetrics()
    summary = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_email_notification_jobs=0,
        max_escalation_jobs=0,
        max_slo_alert_policies=0,
        max_runtime_seconds=5,
        metrics=metrics,
    )
    assert summary.scheduled_backups == 1
    assert len(calls) == 1

    calls.clear()
    disabled = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_email_notification_jobs=0,
        max_escalation_jobs=0,
        max_slo_alert_policies=0,
        max_runtime_seconds=5,
        metrics=metrics,
        enable_backup_scheduling=False,
    )
    assert disabled.scheduled_backups == 0
    assert calls == []

    def exploding_cycle(*args, **kwargs):
        raise RuntimeError("scheduler explosion")

    monkeypatch.setattr(backup_service, "run_backup_scheduler_cycle", exploding_cycle)
    failed = run_once(
        session_factory,
        max_check_jobs=0,
        max_notification_jobs=0,
        max_email_notification_jobs=0,
        max_escalation_jobs=0,
        max_slo_alert_policies=0,
        max_runtime_seconds=5,
        metrics=metrics,
    )
    assert failed.scheduled_backups == 0
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0


def test_worker_metrics_expose_bounded_backup_events_and_freshness_without_affecting_health():
    metrics = WorkerMetrics()
    metrics.record_cycle_success(
        mode="continuous",
        duration_seconds=0.1,
        made_progress=True,
        staleness_seconds=60,
        now_unix=1000.0,
    )
    assert metrics.healthy._value.get() == 1.0
    metrics.record_backup_event("verification_failed")
    metrics.record_backup_event("unknown-secret-event")
    metrics.record_backup_event("completed", 2)
    metrics.update_backup_status(
        enabled=True,
        interval_seconds=3600,
        last_success_unix=990.0,
        last_attempt_unix=1000.0,
        last_failure_unix=1000.0,
        consecutive_failures=2,
        last_duration_seconds=4.5,
        last_run_success=False,
    )
    assert metrics.backup_events_total.labels(event="verification_failed")._value.get() == 1.0
    assert metrics.backup_events_total.labels(event="other")._value.get() == 1.0
    assert metrics.backup_events_total.labels(event="completed")._value.get() == 2.0
    assert metrics.backup_enabled._value.get() == 1.0
    assert metrics.backup_last_success_timestamp_seconds._value.get() == 990.0
    assert metrics.backup_consecutive_failures._value.get() == 2.0
    assert metrics.backup_last_run_success._value.get() == 0.0
    assert metrics.healthy._value.get() == 1.0
    rendered = metrics.render_prometheus(staleness_seconds=60).decode("utf-8")
    assert "ognivar_backup_events_total" in rendered
    assert "ognivar_backup_last_success_timestamp_seconds" in rendered
    assert "ognivar_backup_last_run_success" in rendered


def test_retention_unexpected_exception_does_not_fail_successful_backup(tmp_path):
    settings = _settings(tmp_path, retention_apply=True)
    storage = LocalBackupStorage(tmp_path / "backups")
    metrics = WorkerMetrics()
    now = datetime(2026, 1, 1, tzinfo=UTC)

    def exploding_retention(**kwargs):
        raise RuntimeError("synthetic-secret-retention-marker")

    result = run_scheduled_backup(
        settings=settings,
        storage=storage,
        metrics=metrics,
        now=now,
        backup_runner=lambda **kwargs: _success_result(),
        retention_runner=exploding_retention,
    )
    assert result["status"] == "succeeded"
    assert result["executed"] is True
    assert result["retention"]["status"] == "failed"
    assert result["retention"]["error_code"] == "retention_unexpected_error"
    assert result["retention"]["error_message"] == "Backup retention failed unexpectedly"
    assert "synthetic-secret-retention-marker" not in json.dumps(result)
    state = BackupStateStore(settings).read_state()
    assert state["status"] == "succeeded"
    assert state["consecutive_failures"] == 0
    assert state["last_retention"]["status"] == "failed"
    assert state["last_retention"]["error_code"] == "retention_unexpected_error"
    assert metrics.backup_events_total.labels(event="retention_failed")._value.get() == 1.0
    assert metrics.backup_last_run_success._value.get() == 1.0


def test_metrics_hydrate_from_persisted_state_on_restart_and_skipped_cycles(tmp_path):
    now = datetime(2026, 1, 1, 12, tzinfo=UTC)
    settings = _settings(tmp_path, schedule_interval_seconds=3600)
    store = BackupStateStore(settings)
    last_success = now - timedelta(seconds=10)
    state = store.read_state()
    state.update(
        {
            "status": "succeeded",
            "last_success_at": last_success.isoformat(),
            "last_attempt_at": last_success.isoformat(),
            "last_failure_at": None,
            "consecutive_failures": 0,
            "last_duration_seconds": 2.5,
        }
    )
    store.write_state(state)
    metrics = WorkerMetrics()
    result = run_scheduled_backup(
        settings=settings,
        storage=LocalBackupStorage(tmp_path / "backups"),
        metrics=metrics,
        now=now,
        backup_runner=lambda **kwargs: (_ for _ in ()).throw(AssertionError("not due")),
    )
    assert result["status"] == "skipped"
    assert metrics.backup_enabled._value.get() == 1.0
    assert metrics.backup_schedule_interval_seconds._value.get() == 3600.0
    assert metrics.backup_last_success_timestamp_seconds._value.get() == last_success.timestamp()
    assert metrics.backup_last_attempt_timestamp_seconds._value.get() == last_success.timestamp()
    assert metrics.backup_last_failure_timestamp_seconds._value.get() == 0.0
    assert metrics.backup_consecutive_failures._value.get() == 0.0
    assert metrics.backup_last_duration_seconds._value.get() == 2.5
    assert metrics.backup_last_run_success._value.get() == 1.0

    failed_settings = _settings(tmp_path / "failed", schedule_interval_seconds=3600)
    failed_store = BackupStateStore(failed_settings)
    failed_state = failed_store.read_state()
    last_failure = now - timedelta(hours=2)
    failed_state.update(
        {
            "status": "failed",
            "last_success_at": (now - timedelta(days=1)).isoformat(),
            "last_attempt_at": last_failure.isoformat(),
            "last_failure_at": last_failure.isoformat(),
            "consecutive_failures": 2,
            "last_duration_seconds": 3.5,
        }
    )
    failed_store.write_state(failed_state)
    external_lock = BackupExecutionLock(failed_settings)
    assert external_lock.acquire() is True
    try:
        failed_metrics = WorkerMetrics()
        locked = run_scheduled_backup(
            settings=failed_settings,
            storage=LocalBackupStorage(tmp_path / "failed" / "backups"),
            metrics=failed_metrics,
            now=now,
            backup_runner=lambda **kwargs: (_ for _ in ()).throw(AssertionError("locked")),
        )
    finally:
        external_lock.release()
    assert locked["status"] == "locked"
    assert failed_metrics.backup_enabled._value.get() == 1.0
    assert (
        failed_metrics.backup_last_success_timestamp_seconds._value.get()
        == (now - timedelta(days=1)).timestamp()
    )
    assert (
        failed_metrics.backup_last_failure_timestamp_seconds._value.get()
        == last_failure.timestamp()
    )
    assert failed_metrics.backup_consecutive_failures._value.get() == 2.0
    assert failed_metrics.backup_last_duration_seconds._value.get() == 3.5
    assert failed_metrics.backup_last_run_success._value.get() == 0.0


def test_production_completion_and_failure_timestamps_reflect_actual_end(tmp_path):
    settings = _settings(tmp_path, schedule_interval_seconds=1)
    metrics = WorkerMetrics()
    started_before = datetime.now(UTC)

    def slow_success(**kwargs):
        time.sleep(0.05)
        return _success_result()

    result = run_scheduled_backup(
        settings=settings,
        storage=LocalBackupStorage(tmp_path / "backups"),
        metrics=metrics,
        backup_runner=slow_success,
    )
    assert result["status"] == "succeeded"
    completed_at = metrics.backup_last_success_timestamp_seconds._value.get()
    assert completed_at > started_before.timestamp()
    state = BackupStateStore(settings).read_state()
    assert datetime.fromisoformat(state["last_success_at"]) > started_before

    failure_settings = _settings(tmp_path / "failure", schedule_interval_seconds=1)
    failure_metrics = WorkerMetrics()
    failure_started = datetime.now(UTC)

    def slow_failure(**kwargs):
        time.sleep(0.05)
        raise BackupError("pg_dump_failed", "pg_dump failed")

    failed = run_scheduled_backup(
        settings=failure_settings,
        storage=LocalBackupStorage(tmp_path / "failure" / "backups"),
        metrics=failure_metrics,
        backup_runner=slow_failure,
    )
    assert failed["status"] == "failed"
    assert failure_metrics.backup_last_failure_timestamp_seconds._value.get() > (
        failure_started.timestamp()
    )
    failed_state = BackupStateStore(failure_settings).read_state()
    assert datetime.fromisoformat(failed_state["last_failure_at"]) > failure_started


def test_internally_built_storage_is_closed_and_caller_storage_is_not(tmp_path, monkeypatch):
    class ClosableStorage(LocalBackupStorage):
        def __init__(self, directory):
            super().__init__(directory)
            self.closed = False

        def close(self):
            self.closed = True

    created: list[ClosableStorage] = []

    def build(settings):
        storage = ClosableStorage(settings.effective_state_dir.parent / "backups")
        created.append(storage)
        return storage

    monkeypatch.setattr(backup_service, "build_backup_storage", build)
    settings = _settings(tmp_path, schedule_interval_seconds=1)
    metrics = WorkerMetrics()
    success = run_scheduled_backup(
        settings=settings,
        metrics=metrics,
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert success["status"] == "succeeded"
    assert created[-1].closed is True

    failure_settings = _settings(tmp_path / "failure", schedule_interval_seconds=1)
    failure = run_scheduled_backup(
        settings=failure_settings,
        metrics=WorkerMetrics(),
        backup_runner=lambda **kwargs: (_ for _ in ()).throw(
            BackupError("pg_dump_failed", "pg_dump failed")
        ),
    )
    assert failure["status"] == "failed"
    assert created[-1].closed is True

    caller_storage = ClosableStorage(tmp_path / "caller-backups")
    caller_result = run_scheduled_backup(
        settings=_settings(tmp_path / "caller", schedule_interval_seconds=1),
        storage=caller_storage,
        metrics=WorkerMetrics(),
        backup_runner=lambda **kwargs: _success_result(),
    )
    assert caller_result["status"] == "succeeded"
    assert caller_storage.closed is False


def test_scheduler_config_failure_events_back_off_until_config_changes(monkeypatch):
    metrics = WorkerMetrics()
    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "s3")
    for name in (
        "OGNIVAR_BACKUP_S3_ENDPOINT",
        "OGNIVAR_BACKUP_S3_BUCKET",
        "OGNIVAR_BACKUP_S3_ACCESS_KEY",
        "OGNIVAR_BACKUP_S3_SECRET_KEY",
        "OGNIVAR_BACKUP_ENCRYPTION_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    first = run_backup_scheduler_cycle(None, metrics)
    assert first["status"] == "failed"
    assert first["error_code"] == "invalid_backup_configuration"
    assert first["throttled"] is False
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0

    second = run_backup_scheduler_cycle(None, metrics)
    assert second["status"] == "failed"
    assert second["error_code"] == "invalid_backup_configuration"
    assert second["throttled"] is True
    assert second["suppressed_failure_count"] == 1
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 1.0

    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "false")
    recovered = run_backup_scheduler_cycle(None, metrics)
    assert recovered["status"] == "disabled"
    assert metrics.backup_enabled._value.get() == 0.0

    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "s3")
    failed_again = run_backup_scheduler_cycle(None, metrics)
    assert failed_again["status"] == "failed"
    assert failed_again["throttled"] is False
    assert metrics.backup_events_total.labels(event="scheduling_failed")._value.get() == 2.0
