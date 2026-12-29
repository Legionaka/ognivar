import logging
from threading import Event
from types import SimpleNamespace

import pytest

from app.config import Settings
from app.health import DependencyProbeError
from app.metrics import WorkerMetrics, worker_metrics
from app.worker import WorkerRunSummary, run_forever, run_once
from app.worker import main as worker_main


def _summary(*, cancelled: bool = False) -> WorkerRunSummary:
    return WorkerRunSummary(
        scheduled_checks=0,
        processed_check_jobs=0,
        processed_notifications=0,
        processed_email_notifications=0,
        processed_escalations=0,
        evaluated_slo_alert_policies=0,
        pruned_mfa_challenges=0,
        pruned_mfa_pending_enrollments=0,
        elapsed_seconds=0.01,
        time_budget_exhausted=False,
        cancelled=cancelled,
    )


def _worker_settings(**overrides) -> Settings:
    values = {
        "app_env": "test",
        "database_url": "sqlite:///./worker-tests-unused.db",
        "schema_compatibility_check": False,
        "worker_metrics_port": 0,
    }
    values.update(overrides)
    return Settings(**values)


def _patch_idle_worker(monkeypatch):
    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(
            max_check_batch=50,
            worker_lease_seconds=90,
            worker_poll_seconds=2.0,
            telemetry_retention_days=90,
        ),
    )
    monkeypatch.setattr("app.worker.prune_expired_telemetry", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.prune_expired_rate_limits", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker._prune_mfa_maintenance", lambda *_a, **_k: (0, 0))
    monkeypatch.setattr("app.worker.evaluate_due_slo_alerts", lambda *_a, **_k: 0)


class _StopOnWait:
    def __init__(self) -> None:
        self.stopped = False
        self.waits: list[float] = []

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float) -> bool:
        self.waits.append(timeout)
        self.stopped = True
        return True


class _StopOnSecondWait:
    def __init__(self) -> None:
        self.stopped = False
        self.waits: list[float] = []

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float) -> bool:
        self.waits.append(timeout)
        if len(self.waits) >= 2:
            self.stopped = True
        return self.stopped


def test_run_once_returns_cancelled_without_touching_database_when_stop_preset(monkeypatch):
    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: SimpleNamespace(worker_poll_seconds=1.0, worker_lease_seconds=90),
    )

    def fail_session_factory():
        raise AssertionError("database should not be acquired for a cancelled cycle")

    stop_event = Event()
    stop_event.set()
    metrics = WorkerMetrics()
    summary = run_once(fail_session_factory, stop_event=stop_event, metrics=metrics)
    assert summary.cancelled is True
    assert summary.processed_check_jobs == 0
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "one_shot", "outcome": "cancelled"}
        )
        == 1.0
    )
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "one_shot", "outcome": "success"}
        )
        is None
    )


def test_run_once_cancellation_during_processing_stops_remaining_work(session_factory, monkeypatch):
    _patch_idle_worker(monkeypatch)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_k: 0)
    stop_event = Event()

    def process_job(*_args, **_kwargs):
        stop_event.set()
        return True

    monkeypatch.setattr("app.worker.process_one_job", process_job)
    monkeypatch.setattr(
        "app.worker.process_one_escalation",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("escalation should be skipped")),
    )
    monkeypatch.setattr(
        "app.worker.process_one_notification",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("notification should be skipped")),
    )
    monkeypatch.setattr(
        "app.worker._run_scheduled_backup_safely",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("backup should be skipped")),
    )
    metrics = WorkerMetrics()
    summary = run_once(
        session_factory,
        max_check_jobs=2,
        max_notification_jobs=2,
        stop_event=stop_event,
        metrics=metrics,
    )
    assert summary.cancelled is True
    assert summary.processed_check_jobs == 1
    assert summary.processed_escalations == 0
    assert summary.processed_notifications == 0
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "one_shot", "outcome": "cancelled"}
        )
        == 1.0
    )
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "one_shot", "outcome": "success"}
        )
        is None
    )


def test_run_forever_preset_stop_does_not_call_schedule_or_busy_loop(session_factory, monkeypatch):
    _patch_idle_worker(monkeypatch)
    monkeypatch.setattr(
        "app.worker.schedule_due_checks",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not schedule")),
    )
    stop_event = Event()
    stop_event.set()
    metrics = WorkerMetrics()
    run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "success"}
        )
        is None
    )


def test_run_forever_clean_idle_shutdown_records_success_then_stopped(
    session_factory, monkeypatch, caplog
):
    _patch_idle_worker(monkeypatch)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_k: 0)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_email_notification", lambda *_a, **_k: False)
    monkeypatch.setattr(
        "app.worker._run_scheduled_backup_safely",
        lambda *_a, **_k: {"status": "disabled", "executed": False},
    )
    stop_event = _StopOnWait()
    metrics = WorkerMetrics()
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)
    assert stop_event.waits == [2.0]
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "success"}
        )
        == 1.0
    )
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "cancelled"}
        )
        is None
    )
    assert any(getattr(record, "event", None) == "worker.stopped" for record in caplog.records)


def test_run_forever_cancellation_during_job_records_cancelled_not_success(
    session_factory, monkeypatch, caplog
):
    _patch_idle_worker(monkeypatch)
    monkeypatch.setattr("app.worker.schedule_due_checks", lambda *_a, **_k: 0)
    stop_event = Event()

    def process_job(*_args, **_kwargs):
        stop_event.set()
        return True

    monkeypatch.setattr("app.worker.process_one_job", process_job)
    monkeypatch.setattr(
        "app.worker.process_one_escalation",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should be skipped")),
    )
    monkeypatch.setattr(
        "app.worker._run_scheduled_backup_safely",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should be skipped")),
    )
    metrics = WorkerMetrics()
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "cancelled"}
        )
        == 1.0
    )
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "success"}
        )
        is None
    )
    assert any(
        getattr(record, "event", None) == "worker.cycle.cancelled" for record in caplog.records
    )


def test_run_forever_recovers_after_transient_cycle_failure(session_factory, monkeypatch, caplog):
    _patch_idle_worker(monkeypatch)
    monkeypatch.setattr("app.worker.process_one_job", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_escalation", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_notification", lambda *_a, **_k: False)
    monkeypatch.setattr("app.worker.process_one_email_notification", lambda *_a, **_k: False)
    monkeypatch.setattr(
        "app.worker._run_scheduled_backup_safely",
        lambda *_a, **_k: {"status": "disabled", "executed": False},
    )
    calls = 0

    def schedule(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("postgresql://user:secret-password@db.internal/ognivar")
        return 0

    monkeypatch.setattr("app.worker.schedule_due_checks", schedule)
    stop_event = _StopOnSecondWait()
    metrics = WorkerMetrics()
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        run_forever(stop_event=stop_event, session_factory=session_factory, metrics=metrics)
    assert calls == 2
    assert stop_event.waits == [2.0, 2.0]
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "error"}
        )
        == 1.0
    )
    assert (
        metrics.registry.get_sample_value(
            "ognivar_worker_cycles_total", {"mode": "continuous", "outcome": "success"}
        )
        == 1.0
    )
    assert metrics.registry.get_sample_value("ognivar_worker_healthy", {}) == 1.0
    assert "secret-password" not in caplog.text
    assert all(getattr(record, "path", None) is None for record in caplog.records)


def test_worker_main_invalid_configuration_failure_is_sanitized(monkeypatch, caplog):
    monkeypatch.setattr("app.worker.configure_logging", lambda *_a, **_k: None)
    monkeypatch.setattr(
        "app.worker.get_settings",
        lambda: _worker_settings(
            app_env="production",
            database_url="sqlite:///./production-secret.db",
            ognivar_webhook_signing_key="replace-with-webhook-secret",
        ),
    )
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        assert worker_main(["--once"]) == 1
    failed = [
        record
        for record in caplog.records
        if getattr(record, "event", None) == "worker.startup.failed"
    ]
    assert failed
    assert failed[-1].error_code == "configuration_invalid"
    assert "non_postgresql_in_production" in failed[-1].getMessage()
    assert "sqlite:///" not in caplog.text
    assert "replace-with-webhook-secret" not in caplog.text
    assert (
        worker_metrics.registry.get_sample_value(
            "ognivar_worker_lifecycle_state", {"state": "failed"}
        )
        == 1.0
    )
    assert (
        worker_metrics.registry.get_sample_value(
            "ognivar_worker_startup_total", {"outcome": "failure"}
        )
        >= 1.0
    )


def test_worker_main_settings_load_failure_is_sanitized(monkeypatch, caplog):
    monkeypatch.setattr("app.worker.configure_logging", lambda *_a, **_k: None)

    def broken_settings():
        raise ValueError("DATABASE_URL must be a valid database URL secret-value")

    monkeypatch.setattr("app.worker.get_settings", broken_settings)
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        assert worker_main(["--once"]) == 1
    assert any(
        getattr(record, "event", None) == "worker.startup.failed" for record in caplog.records
    )
    assert "secret-value" not in caplog.text
    assert any(
        getattr(record, "error_code", None) == "configuration_invalid" for record in caplog.records
    )


def test_worker_main_dependency_failure_returns_nonzero_and_disposes(monkeypatch, caplog):
    monkeypatch.setattr("app.worker.configure_logging", lambda *_a, **_k: None)
    monkeypatch.setattr("app.worker.get_settings", lambda: _worker_settings())
    disposed = []
    monkeypatch.setattr("app.worker.dispose_engine", lambda: disposed.append(True))

    def failing_probe(_settings):
        raise DependencyProbeError(
            "schema_upgrade_required", "Database schema is not compatible secret-url"
        )

    monkeypatch.setattr("app.worker.startup_dependency_probe", failing_probe)
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        assert worker_main(["--once"]) == 1
    assert disposed
    assert "secret-url" not in caplog.text
    assert any(
        getattr(record, "error_code", None) == "schema_upgrade_required"
        for record in caplog.records
    )
    assert (
        worker_metrics.registry.get_sample_value(
            "ognivar_worker_lifecycle_state", {"state": "failed"}
        )
        == 1.0
    )


@pytest.mark.parametrize("cancelled", [False, True])
def test_worker_main_one_shot_exit_and_shutdown_metrics(monkeypatch, caplog, cancelled):
    monkeypatch.setattr("app.worker.configure_logging", lambda *_a, **_k: None)
    monkeypatch.setattr("app.worker.get_settings", lambda: _worker_settings())
    monkeypatch.setattr("app.worker.startup_dependency_probe", lambda _settings: None)
    disposed = []
    monkeypatch.setattr("app.worker.dispose_engine", lambda: disposed.append(True))
    captured = {}

    def fake_run_once(**kwargs):
        captured.update(kwargs)
        return _summary(cancelled=cancelled)

    monkeypatch.setattr("app.worker.run_once", fake_run_once)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="ognivar_monitor.worker"):
        assert worker_main(["--once"]) == 0
    assert disposed
    assert "stop_event" in captured
    assert (
        worker_metrics.registry.get_sample_value(
            "ognivar_worker_lifecycle_state", {"state": "stopped"}
        )
        == 1.0
    )
    assert worker_metrics.registry.get_sample_value("ognivar_worker_ready", {}) == 0.0
    expected_event = "worker.cycle.cancelled" if cancelled else "worker.cycle.completed"
    assert any(getattr(record, "event", None) == expected_event for record in caplog.records)
    assert any(
        getattr(record, "event", None) == "worker.shutdown.completed" for record in caplog.records
    )
