from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app.config import Settings, get_settings
from app.health import (
    DependencyProbeError,
    check_readiness,
    probe_database,
    probe_database_session,
    startup_dependency_probe,
)
from app.lifecycle import LifecycleManager, LifecycleState


@pytest.fixture(autouse=True)
def clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_lifecycle_manager_states_request_accounting_and_snapshots():
    manager = LifecycleManager(role="api")
    assert manager.state == LifecycleState.STARTING
    assert not manager.is_ready
    assert manager.snapshot()["role"] == "api"
    assert manager.snapshot()["state"] == "starting"
    assert manager.snapshot()["uptime_seconds"] >= 0

    assert manager.try_enter_request() is False
    with manager.request_scope() as entered:
        assert entered is False
    assert manager.in_flight == 0

    manager.mark_ready()
    assert manager.is_ready
    with manager.request_scope() as entered:
        assert entered is True
        assert manager.in_flight == 1
    assert manager.in_flight == 0
    manager.leave_request()
    assert manager.in_flight == 0
    assert manager.wait_until_idle(0.0) is True

    assert manager.try_enter_request() is True
    assert manager.wait_until_idle(0.0) is False
    manager.leave_request()
    assert manager.wait_until_idle(0.0) is True

    manager.update_health(database="unavailable", schema="unknown")
    snapshot = manager.snapshot()
    assert snapshot["database"] == "unavailable"
    assert snapshot["schema"] == "unknown"
    assert snapshot["health_checked_at"].endswith("Z")

    manager.begin_draining()
    assert manager.is_draining
    assert manager.try_enter_request() is False
    manager.mark_stopped()
    assert manager.state == LifecycleState.STOPPED

    failed = LifecycleManager(role="worker")
    failed.mark_failed("configuration_invalid")
    assert failed.state == LifecycleState.FAILED
    assert failed.failure_code == "configuration_invalid"
    failed.begin_draining()
    assert failed.state == LifecycleState.FAILED
    failed.mark_ready()
    assert failed.failure_code is None


class _SqliteDialectSession:
    def __init__(self, error: Exception | None = None):
        self.error = error
        self.executed = []

    def get_bind(self):
        return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

    def execute(self, statement, *args, **kwargs):
        self.executed.append(str(statement))
        if self.error is not None:
            raise self.error
        return None


def test_database_probe_errors_are_sanitized_without_raw_exception_text():
    secret = "postgresql://user:super-secret-password@db.internal/ognivar"
    session = _SqliteDialectSession(error=RuntimeError(secret))
    with pytest.raises(DependencyProbeError) as exc_info:
        probe_database_session(session, timeout_seconds=3)
    error = exc_info.value
    assert error.code == "database_unavailable"
    assert error.detail == "Database is unavailable"
    assert error.error_type == "RuntimeError"
    assert secret not in str(error)
    assert "super-secret-password" not in str(error)

    def broken_factory():
        raise RuntimeError(secret)

    with pytest.raises(DependencyProbeError) as factory_exc:
        probe_database(broken_factory)
    assert factory_exc.value.detail == "Database is unavailable"
    assert secret not in str(factory_exc.value)


def test_readiness_probe_checks_schema_only_when_enabled(monkeypatch):
    session = _SqliteDialectSession()
    settings = Settings(readiness_timeout_seconds=4, schema_compatibility_check=False)
    result = check_readiness(session, settings)
    assert result.ready is True
    assert result.database == "ok"
    assert result.schema == "not_checked"
    assert result.detail is None

    monkeypatch.setattr(
        "app.health.inspect_schema_from_session",
        lambda _session: (True, "current"),
    )
    enabled = Settings(readiness_timeout_seconds=4, schema_compatibility_check=True)
    ready = check_readiness(session, enabled)
    assert ready.ready is True
    assert ready.schema == "current"

    monkeypatch.setattr(
        "app.health.inspect_schema_from_session",
        lambda _session: (False, "upgrade_required"),
    )
    incompatible = check_readiness(session, enabled)
    assert incompatible.ready is False
    assert incompatible.database == "ok"
    assert incompatible.schema == "upgrade_required"
    assert incompatible.detail == "Database schema is not compatible"

    failing = check_readiness(_SqliteDialectSession(RuntimeError("secret")), enabled)
    assert failing.ready is False
    assert failing.database == "unavailable"
    assert failing.schema == "unknown"
    assert failing.detail == "Database is unavailable"


def test_startup_probe_fails_closed_on_database_or_schema_failure(monkeypatch):
    settings = Settings(readiness_timeout_seconds=4, schema_compatibility_check=True)

    def probe_failure(_factory=None, *, timeout_seconds):
        raise DependencyProbeError("database_unavailable", "Database is unavailable")

    monkeypatch.setattr("app.health.probe_database", probe_failure)
    with pytest.raises(DependencyProbeError) as database_exc:
        startup_dependency_probe(settings)
    assert database_exc.value.code == "database_unavailable"

    monkeypatch.setattr("app.health.probe_database", lambda *_args, **_kwargs: None)

    class _SessionContext:
        def __enter__(self):
            return SimpleNamespace(rollback=lambda: None)

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(
        "app.health.inspect_schema_from_session", lambda _session: (False, "unversioned")
    )
    with pytest.raises(DependencyProbeError) as schema_exc:
        startup_dependency_probe(settings, session_factory=lambda: _SessionContext())
    assert schema_exc.value.code == "schema_unversioned"
    assert schema_exc.value.detail == "Database schema is not compatible"

    monkeypatch.setattr(
        "app.health.inspect_schema_from_session", lambda _session: (True, "current")
    )
    startup_dependency_probe(settings, session_factory=lambda: _SessionContext())

    disabled = Settings(readiness_timeout_seconds=4, schema_compatibility_check=False)
    monkeypatch.setattr(
        "app.health.inspect_schema_from_session",
        lambda _session: (_ for _ in ()).throw(AssertionError("should not inspect")),
    )
    startup_dependency_probe(disabled, session_factory=lambda: _SessionContext())

    monkeypatch.setattr(
        "app.health.inspect_schema_from_session",
        lambda _session: (_ for _ in ()).throw(RuntimeError("secret")),
    )
    with pytest.raises(DependencyProbeError) as inspection_exc:
        startup_dependency_probe(settings, session_factory=lambda: _SessionContext())
    assert inspection_exc.value.code == "schema_inspection_failed"
    assert "secret" not in str(inspection_exc.value)


def test_database_import_does_not_create_engine_and_create_app_is_lazy(monkeypatch):
    import app.database as database
    from app.api import create_app

    assert not hasattr(database, "engine")
    database.dispose_engine()

    def fail_build_engine(*_args, **_kwargs):
        raise AssertionError("database engine should not be built at import/create time")

    monkeypatch.setattr(database, "build_engine", fail_build_engine)
    settings = Settings(
        app_env="test",
        database_url="sqlite:///./never-opened.db",
        schema_compatibility_check=False,
    )
    application = create_app(settings, startup_probe=lambda _settings: None)
    assert application.state.lifecycle.state == LifecycleState.STARTING
    assert database._engine is None
    assert database._session_factory is None


def test_api_lifecycle_startup_readiness_status_and_shutdown(session_factory, monkeypatch):
    from dataclasses import replace

    from fastapi.testclient import TestClient

    from app.api import create_app
    from app.database import get_session

    disposed = []
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "metrics-secret-not-in-diagnostics")
    get_settings.cache_clear()
    monkeypatch.setattr("app.api.dispose_engine", lambda: disposed.append(True))
    settings = replace(
        Settings(
            app_env="test", database_url="sqlite:///./unused.db", schema_compatibility_check=False
        ),
        ognivar_mfa_encryption_key="mfa-secret-not-in-diagnostics",
        metrics_token="metrics-secret-not-in-diagnostics",
        ognivar_webhook_signing_key="webhook-secret-not-in-diagnostics",
    )
    application = create_app(settings, startup_probe=lambda _settings: None)

    def override_session():
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_session] = override_session
    with TestClient(application, client=("127.0.0.1", 50000)) as client:
        assert application.state.lifecycle.state == LifecycleState.READY
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok", "service": "ognivar-monitor-api"}

        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json() == {"status": "ready", "database": "ok"}

        status_response = client.get("/status")
        assert status_response.status_code == 200
        status_payload = status_response.json()
        assert status_payload["status"] == "ok"
        assert status_payload["role"] == "api"
        assert status_payload["environment"] == "test"
        assert status_payload["lifecycle"]["state"] == "ready"
        assert status_payload["lifecycle"]["database"] == "ok"
        assert status_payload["lifecycle"]["schema"] == "not_checked"
        assert set(status_payload["release"]) == {
            "app_version",
            "git_revision",
            "build_timestamp",
            "release_id",
        }
        assert set(status_payload["components"]) == {"api", "database", "schema"}
        serialized = str(status_payload)
        assert "mfa-secret-not-in-diagnostics" not in serialized
        assert "metrics-secret-not-in-diagnostics" not in serialized
        assert "webhook-secret-not-in-diagnostics" not in serialized
        assert "sqlite:///" not in serialized

        metrics = client.get("/metrics")
        assert metrics.status_code == 401

        application.state.lifecycle.begin_draining()
        assert application.state.lifecycle.is_draining
        rejected = client.get("/api/v1/services")
        assert rejected.status_code == 503
        assert rejected.json() == {"detail": "Service is not ready"}
        assert rejected.headers["Retry-After"] == "5"
        assert rejected.headers["Cache-Control"] == "no-store"
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 503
        assert client.get("/ready").json() == {"detail": "Service is not ready"}
        draining_status = client.get("/status")
        assert draining_status.status_code == 200
        assert draining_status.json()["status"] == "draining"
    assert application.state.lifecycle.state == LifecycleState.STOPPED
    assert disposed


def test_api_liveness_stays_healthy_when_database_probe_fails(session_factory):
    from fastapi.testclient import TestClient

    from app.api import create_app
    from app.database import get_session

    class _SecretFailureSession:
        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def execute(self, *_args, **_kwargs):
            raise RuntimeError("postgresql://user:secret-password@db.internal/ognivar")

        def rollback(self):
            pass

        def close(self):
            pass

    settings = Settings(
        app_env="test",
        database_url="sqlite:///./unused.db",
        schema_compatibility_check=False,
    )
    application = create_app(settings, startup_probe=lambda _settings: None)

    def failing_session():
        yield _SecretFailureSession()

    application.dependency_overrides[get_session] = failing_session
    with TestClient(application) as client:
        assert client.get("/health").status_code == 200
        ready = client.get("/ready")
        assert ready.status_code == 503
        assert ready.json() == {"detail": "Database is unavailable"}
        assert "secret-password" not in ready.text
        assert "db.internal" not in ready.text
        status_response = client.get("/status")
        assert status_response.status_code == 200
        assert status_response.json()["lifecycle"]["database"] == "unavailable"
        assert "secret-password" not in status_response.text


def test_api_readiness_requires_current_schema_when_schema_check_enabled(
    session_factory,
):
    from fastapi.testclient import TestClient

    from app.api import create_app
    from app.database import get_session
    from app.migrations import repository_heads

    head = repository_heads()[0]
    settings = Settings(
        app_env="test",
        database_url="sqlite:///./unused.db",
        schema_compatibility_check=True,
    )
    application = create_app(settings, startup_probe=lambda _settings: None)

    def override_session():
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_session] = override_session
    with session_factory() as session:
        session.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"))
        session.execute(
            text("INSERT INTO alembic_version (version_num) VALUES (:revision)"),
            {"revision": "0001_initial"},
        )
        session.commit()

    with TestClient(application) as client:
        incompatible = client.get("/ready")
        assert incompatible.status_code == 503
        assert incompatible.json() == {"detail": "Database schema is not compatible"}
        assert client.get("/status").json()["components"]["schema"] == "upgrade_required"

    with session_factory() as session:
        session.execute(
            text("UPDATE alembic_version SET version_num = :head"),
            {"head": head},
        )
        session.commit()

    with TestClient(application) as client:
        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json() == {"status": "ready", "database": "ok"}
        status_payload = client.get("/status").json()
        assert status_payload["lifecycle"]["schema"] == "current"
        assert status_payload["components"]["schema"] == "current"


def test_api_startup_invalid_configuration_fails_cleanly(session_factory, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api import create_app

    disposed = []
    monkeypatch.setattr("app.api.dispose_engine", lambda: disposed.append(True))
    settings = Settings(
        app_env="production",
        database_url="sqlite:///./bad-production.db",
        database_url_unpooled="sqlite:///./bad-production.db",
        schema_compatibility_check=False,
    )
    application = create_app(settings, startup_probe=lambda _settings: None)
    with pytest.raises(RuntimeError, match="API startup failed"):
        with TestClient(application):
            pass
    assert application.state.lifecycle.state == LifecycleState.FAILED
    assert application.state.lifecycle.failure_code == "configuration_invalid"
    assert disposed


def test_api_startup_dependency_failure_and_repeated_app_creation(session_factory, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api import create_app
    from app.database import get_session

    disposed = []
    monkeypatch.setattr("app.api.dispose_engine", lambda: disposed.append(True))

    def failing_probe(_settings):
        raise DependencyProbeError(
            "schema_upgrade_required",
            "Database schema is not compatible secret-detail",
        )

    settings = Settings(
        app_env="test",
        database_url="sqlite:///./unused.db",
        schema_compatibility_check=False,
    )
    failing_app = create_app(settings, startup_probe=failing_probe)
    with pytest.raises(RuntimeError, match="API startup failed"):
        with TestClient(failing_app):
            pass
    assert failing_app.state.lifecycle.state == LifecycleState.FAILED
    assert failing_app.state.lifecycle.failure_code == "schema_upgrade_required"
    assert disposed
    metrics_text = failing_app.state.http_metrics.registry.get_sample_value(
        "ognivar_api_startup_total", {"outcome": "failure"}
    )
    assert metrics_text is not None and metrics_text >= 1
    assert (
        failing_app.state.http_metrics.registry.get_sample_value(
            "ognivar_api_lifecycle_state", {"state": "failed"}
        )
        == 1.0
    )
    assert (
        failing_app.state.http_metrics.registry.get_sample_value(
            "ognivar_api_lifecycle_state", {"state": "starting"}
        )
        == 0.0
    )

    healthy_settings = Settings(
        app_env="test",
        database_url="sqlite:///./unused.db",
        schema_compatibility_check=False,
    )
    first_app = create_app(healthy_settings, startup_probe=lambda _settings: None)
    second_app = create_app(healthy_settings, startup_probe=lambda _settings: None)

    def override_session():
        with session_factory() as session:
            yield session

    first_app.dependency_overrides[get_session] = override_session
    second_app.dependency_overrides[get_session] = override_session
    with TestClient(first_app) as first_client:
        assert first_client.get("/health").status_code == 200
        assert first_app.state.lifecycle.state == LifecycleState.READY
        assert second_app.state.lifecycle.state == LifecycleState.STARTING
    assert first_app.state.lifecycle.state == LifecycleState.STOPPED
    assert second_app.state.lifecycle.state == LifecycleState.STARTING
    with TestClient(second_app) as second_client:
        assert second_client.get("/ready").status_code == 200
        assert second_app.state.lifecycle.state == LifecycleState.READY
    assert second_app.state.lifecycle.state == LifecycleState.STOPPED
