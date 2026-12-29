import json
import os
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from alembic import command
from app import database
from app.api import create_app
from app.config import Settings, get_settings
from app.lifecycle import LifecycleState
from app.migrations import (
    EXIT_CONNECTION_ERROR,
    EXIT_CURRENT,
    EXIT_LOCK_TIMEOUT,
    EXIT_MULTIPLE_HEADS,
    EXIT_UNKNOWN_REVISION,
    EXIT_UPGRADE_REQUIRED,
    MIGRATION_ADVISORY_LOCK_KEY,
    apply_migrations,
    preflight_migrations,
    render_offline_sql,
    repository_heads,
)
from app.migrations import main as migrations_main
from app.worker import main as worker_main

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _postgres_url() -> str:
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")
    return database_url


def _table_names(engine, schema: str) -> set[str]:
    with engine.connect() as connection:
        return set(
            connection.execute(
                text(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = :schema"
                ),
                {"schema": schema},
            ).scalars()
        )


def _count_schema_tables(engine, schema: str) -> int:
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = :schema"),
            {"schema": schema},
        ).scalar_one()


def _alembic_config() -> Config:
    config = Config(str(REPOSITORY_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(REPOSITORY_ROOT / "alembic"))
    return config


@contextmanager
def _isolated_postgres_schema(monkeypatch):
    database_url = _postgres_url()
    schema = f"ognivar_release_test_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(database_url)
    isolated_url = ""
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        isolated_url = (
            make_url(database_url)
            .update_query_dict({"options": f"-csearch_path={schema}"})
            .render_as_string(hide_password=False)
        )
        monkeypatch.setenv("APP_ENV", "test")
        monkeypatch.setenv("DATABASE_URL", isolated_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_url)
        monkeypatch.setenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", "true")
        monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "synthetic-release-bootstrap-key")
        monkeypatch.setenv("OGNIVAR_SHUTDOWN_GRACE_SECONDS", "2")
        get_settings.cache_clear()
        database.dispose_engine()
        yield SimpleNamespace(
            schema=schema,
            url=isolated_url,
            admin_engine=admin_engine,
            database_url=database_url,
        )
    finally:
        database.dispose_engine()
        get_settings.cache_clear()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))
        admin_engine.dispose()


def test_postgres_fresh_preflight_apply_current_cli_and_no_mutation(monkeypatch, capsys):
    with _isolated_postgres_schema(monkeypatch) as pg:
        expected_head = repository_heads()[0]
        empty_tables = _count_schema_tables(pg.admin_engine, pg.schema)

        fresh = preflight_migrations(pg.url)
        assert fresh.status == "fresh_database"
        assert fresh.exit_code == EXIT_UPGRADE_REQUIRED
        assert fresh.upgrade_required is True
        assert fresh.current_revisions == ()
        assert fresh.repository_heads == (expected_head,)
        assert _count_schema_tables(pg.admin_engine, pg.schema) == empty_tables

        password = make_url(pg.url).password or "missing-test-password"
        capsys.readouterr()
        assert migrations_main(["preflight", "--json"]) == EXIT_UPGRADE_REQUIRED
        preflight_output = capsys.readouterr().out
        fresh_payload = json.loads(preflight_output)
        assert fresh_payload["status"] == "fresh_database"
        assert password not in preflight_output

        capsys.readouterr()
        assert migrations_main(["apply", "--json"]) == EXIT_CURRENT
        apply_output = capsys.readouterr().out
        apply_payload = json.loads(apply_output)
        assert apply_payload["status"] == "current"
        assert apply_payload["applied"] is True
        assert apply_payload["preflight"]["current_revisions"] == [expected_head]
        assert password not in apply_output

        tables = _table_names(pg.admin_engine, pg.schema)
        assert "alembic_version" in tables
        assert "services" in tables
        assert "organizations" in tables

        current = preflight_migrations(pg.url)
        assert current.status == "current"
        assert current.exit_code == EXIT_CURRENT
        assert current.schema_compatible is True
        capsys.readouterr()
        assert migrations_main(["preflight", "--json"]) == EXIT_CURRENT
        assert json.loads(capsys.readouterr().out)["status"] == "current"

        second = apply_migrations(pg.url)
        assert second.status == "current"
        assert second.exit_code == EXIT_CURRENT
        assert second.applied is False


def test_postgres_pending_upgrade_preserves_data_and_offline_sql_is_sanitized(
    monkeypatch, tmp_path
):
    with _isolated_postgres_schema(monkeypatch) as pg:
        command.upgrade(_alembic_config(), "0021_multi_factor_authentication")
        prior = preflight_migrations(pg.url)
        assert prior.status == "upgrade_required"
        assert prior.exit_code == EXIT_UPGRADE_REQUIRED

        engine = create_engine(pg.url)
        now = datetime.now(UTC)
        organization_id = str(uuid.uuid4())
        service_id = str(uuid.uuid4())
        try:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO organizations (id, name, slug, created_at) "
                        "VALUES (:id, :name, :slug, :created_at)"
                    ),
                    {
                        "id": organization_id,
                        "name": "Synthetic Upgrade Organization",
                        "slug": "synthetic-upgrade",
                        "created_at": now,
                    },
                )
                connection.execute(
                    text(
                        """
                        INSERT INTO services (
                            id, organization_id, name, url, monitor_interval_seconds,
                            timeout_seconds, monitor_enabled, current_status,
                            next_check_at, created_at, updated_at
                        ) VALUES (
                            :id, :organization_id, :name, :url, 60, 8.0,
                            true, 'unknown', :next_check_at, :created_at, :updated_at
                        )
                        """
                    ),
                    {
                        "id": service_id,
                        "organization_id": organization_id,
                        "name": "Synthetic upgrade service",
                        "url": "https://synthetic-upgrade.example.test/health",
                        "next_check_at": now,
                        "created_at": now,
                        "updated_at": now,
                    },
                )
        finally:
            engine.dispose()

        upgraded = apply_migrations(pg.url)
        assert upgraded.status == "current"
        assert upgraded.exit_code == EXIT_CURRENT
        assert upgraded.applied is True
        assert preflight_migrations(pg.url).status == "current"

        engine = create_engine(pg.url)
        try:
            with engine.connect() as connection:
                service = connection.execute(
                    text("SELECT name, organization_id FROM services WHERE id = :id"),
                    {"id": service_id},
                ).one()
            assert service.name == "Synthetic upgrade service"
            assert service.organization_id == organization_id
            inspector = inspect(engine)
            assert inspector.has_table("services")
            assert inspector.has_table("alembic_version")
        finally:
            engine.dispose()

        password = make_url(pg.url).password or "missing-test-password"
        sql = render_offline_sql(pg.url)
        assert "CREATE TABLE" in sql
        assert "mfa_" in sql
        assert password not in sql
        output_path = tmp_path / "offline-upgrade.sql"
        output_path.write_bytes(sql.encode("utf-8"))
        assert output_path.stat().st_size == len(sql.encode("utf-8"))


def test_postgres_unversioned_unknown_and_multiple_revisions_classification(monkeypatch):
    with _isolated_postgres_schema(monkeypatch) as pg:
        engine = create_engine(pg.url)
        try:
            with engine.begin() as connection:
                connection.execute(text("CREATE TABLE marker_table (id INTEGER PRIMARY KEY)"))
        finally:
            engine.dispose()
        unversioned = preflight_migrations(pg.url)
        assert unversioned.status == "unversioned"
        assert unversioned.exit_code == EXIT_UNKNOWN_REVISION
        assert "alembic_version" not in _table_names(pg.admin_engine, pg.schema)

    with _isolated_postgres_schema(monkeypatch) as pg:
        engine = create_engine(pg.url)
        try:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "CREATE TABLE alembic_version ("
                        "version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
                    )
                )
                connection.execute(
                    text(
                        "INSERT INTO alembic_version (version_num) "
                        "VALUES ('future_unknown_revision')"
                    )
                )
        finally:
            engine.dispose()
        unknown = preflight_migrations(pg.url)
        assert unknown.status == "unknown_revision"
        assert unknown.exit_code == EXIT_UNKNOWN_REVISION

    with _isolated_postgres_schema(monkeypatch) as pg:
        engine = create_engine(pg.url)
        try:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "CREATE TABLE alembic_version ("
                        "version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
                    )
                )
                connection.execute(
                    text(
                        "INSERT INTO alembic_version (version_num) VALUES "
                        "('0001_initial'), ('0022_mfa_lifecycle_maintenance')"
                    )
                )
        finally:
            engine.dispose()
        multiple_revisions = preflight_migrations(pg.url)
        assert multiple_revisions.status == "multiple_database_revisions"
        assert multiple_revisions.exit_code == EXIT_UNKNOWN_REVISION

    with _isolated_postgres_schema(monkeypatch) as pg:
        heads = ("head_a", "head_b")
        monkeypatch.setattr("app.migrations.repository_heads", lambda *args, **kwargs: heads)
        multiple_heads = preflight_migrations(pg.url)
        assert multiple_heads.status == "multiple_heads"
        assert multiple_heads.exit_code == EXIT_MULTIPLE_HEADS
        assert multiple_heads.repository_heads == heads


def test_postgres_connectivity_failure_is_sanitized(monkeypatch):
    secret = "postgresql+psycopg://synthetic-user:super-secret-password@127.0.0.1:1/ognivar"
    monkeypatch.setenv("DATABASE_URL", secret)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", secret)
    monkeypatch.setenv("DATABASE_CONNECT_TIMEOUT_SECONDS", "1")
    get_settings.cache_clear()
    database.dispose_engine()
    try:
        result = preflight_migrations(secret)
        assert result.status == "connection_failed"
        assert result.exit_code == EXIT_CONNECTION_ERROR
        assert result.error_type is not None
        serialized = json.dumps(result.to_dict(), sort_keys=True)
        assert "super-secret-password" not in serialized
        assert "synthetic-user" not in serialized
        assert "127.0.0.1" not in serialized
    finally:
        database.dispose_engine()
        get_settings.cache_clear()


def test_postgres_advisory_lock_timeout_and_release(monkeypatch):
    with _isolated_postgres_schema(monkeypatch) as pg:
        holder_engine = create_engine(pg.database_url)
        try:
            with holder_engine.connect() as holder:
                acquired = holder.execute(
                    text("SELECT pg_advisory_lock(:key)"),
                    {"key": MIGRATION_ADVISORY_LOCK_KEY},
                )
                acquired.all()
                holder.commit()
                blocked = apply_migrations(pg.url, lock_timeout_seconds=0.3)
                assert blocked.status == "lock_timeout"
                assert blocked.exit_code == EXIT_LOCK_TIMEOUT
                assert blocked.applied is False
                assert _count_schema_tables(pg.admin_engine, pg.schema) == 0
                holder.execute(
                    text("SELECT pg_advisory_unlock(:key)"),
                    {"key": MIGRATION_ADVISORY_LOCK_KEY},
                ).all()
                holder.commit()

            applied = apply_migrations(pg.url, lock_timeout_seconds=2.0)
            assert applied.status == "current"
            assert applied.applied is True

            with holder_engine.connect() as verifier:
                lock_available = verifier.execute(
                    text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": MIGRATION_ADVISORY_LOCK_KEY},
                ).scalar_one()
                assert lock_available is True
                verifier.execute(
                    text("SELECT pg_advisory_unlock(:key)"),
                    {"key": MIGRATION_ADVISORY_LOCK_KEY},
                ).all()
                verifier.commit()
        finally:
            holder_engine.dispose()


def test_postgres_api_startup_fails_closed_then_becomes_ready_and_stops(monkeypatch):
    with _isolated_postgres_schema(monkeypatch) as pg:
        password = make_url(pg.url).password or "missing-test-password"
        settings = Settings(
            app_env="test",
            database_url=pg.url,
            database_url_unpooled=pg.url,
            schema_compatibility_check=True,
            database_connect_timeout_seconds=1,
            readiness_timeout_seconds=2,
            shutdown_grace_seconds=1,
            metrics_token="metrics-secret-not-in-diagnostics",
        )
        failing_app = create_app(settings)
        with pytest.raises(RuntimeError, match="API startup failed") as exc_info:
            with TestClient(failing_app):
                pass
        assert password not in str(exc_info.value)
        assert failing_app.state.lifecycle.state == LifecycleState.FAILED
        assert failing_app.state.lifecycle.failure_code == "schema_upgrade_required"
        assert _count_schema_tables(pg.admin_engine, pg.schema) == 0
        assert database._engine is None

        applied = apply_migrations(pg.url)
        assert applied.applied is True

        ready_app = create_app(settings)
        with TestClient(ready_app) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "service": "ognivar-monitor-api"}

            readiness = client.get("/ready")
            assert readiness.status_code == 200
            assert readiness.json() == {"status": "ready", "database": "ok"}

            status_response = client.get("/status")
            assert status_response.status_code == 200
            payload = status_response.json()
            assert payload["status"] == "ok"
            assert payload["role"] == "api"
            assert payload["lifecycle"]["state"] == "ready"
            assert payload["lifecycle"]["schema"] == "current"
            assert payload["components"]["database"] == "ok"
            assert payload["components"]["schema"] == "current"
            serialized = json.dumps(payload)
            assert password not in serialized
            assert "metrics-secret-not-in-diagnostics" not in serialized

            ready_app.state.lifecycle.begin_draining()
            assert client.get("/health").status_code == 200
            assert client.get("/ready").status_code == 503
            assert client.get("/api/v1/services").status_code == 503
        assert ready_app.state.lifecycle.state == LifecycleState.STOPPED
        assert database._engine is None
        assert database._session_factory is None


def test_postgres_api_startup_database_unavailable_is_sanitized(monkeypatch):
    secret_url = (
        "postgresql+psycopg://synthetic-user:super-secret-password@127.0.0.1:1/ognivar"
        "?sslmode=disable"
    )
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", secret_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", secret_url)
    monkeypatch.setenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", "true")
    get_settings.cache_clear()
    database.dispose_engine()
    try:
        settings = Settings(
            app_env="test",
            database_url=secret_url,
            database_url_unpooled=secret_url,
            schema_compatibility_check=True,
            database_connect_timeout_seconds=1,
            readiness_timeout_seconds=1,
        )
        app = create_app(settings)
        with pytest.raises(RuntimeError, match="API startup failed") as exc_info:
            with TestClient(app):
                pass
        assert "super-secret-password" not in str(exc_info.value)
        assert app.state.lifecycle.state == LifecycleState.FAILED
        assert app.state.lifecycle.failure_code == "database_unavailable"
        assert database._engine is None
    finally:
        database.dispose_engine()
        get_settings.cache_clear()


def test_postgres_worker_startup_requires_migrated_schema_and_runs_once(monkeypatch):
    with _isolated_postgres_schema(monkeypatch) as pg:
        assert worker_main(["--once"]) == 1
        assert _count_schema_tables(pg.admin_engine, pg.schema) == 0
        assert database._engine is None

        applied = apply_migrations(pg.url)
        assert applied.applied is True
        assert (
            worker_main(
                [
                    "--once",
                    "--max-check-jobs",
                    "0",
                    "--max-notification-jobs",
                    "0",
                    "--max-email-notification-jobs",
                    "0",
                    "--max-escalation-jobs",
                    "0",
                    "--max-slo-alert-policies",
                    "0",
                ]
            )
            == 0
        )
        assert database._engine is None
        assert database._session_factory is None
