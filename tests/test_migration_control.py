import json
from types import SimpleNamespace

import alembic.command
import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.migrations import (
    EXIT_CONFIG_ERROR,
    EXIT_CONNECTION_ERROR,
    EXIT_CURRENT,
    EXIT_LOCK_TIMEOUT,
    EXIT_MIGRATION_FAILED,
    EXIT_MULTIPLE_HEADS,
    EXIT_POST_VERIFY_FAILED,
    EXIT_UNKNOWN_REVISION,
    EXIT_UPGRADE_REQUIRED,
    MIGRATION_ADVISORY_LOCK_KEY,
    MigrationExecutionResult,
    MigrationPreflightResult,
    apply_migrations,
    classify_migration_state,
    inspect_schema_from_session,
    preflight_migrations,
    render_offline_sql,
    repository_heads,
)
from app.migrations import main as migrations_main


@pytest.fixture(autouse=True)
def clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _preflight(
    status: str,
    exit_code: int,
    *,
    current: tuple[str, ...] = (),
    upgrade_required: bool = False,
    schema_compatible: bool = False,
    error_type: str | None = None,
) -> MigrationPreflightResult:
    return MigrationPreflightResult(
        status=status,
        exit_code=exit_code,
        current_revisions=current,
        repository_heads=("head",),
        upgrade_required=upgrade_required,
        schema_compatible=schema_compatible,
        error_type=error_type,
    )


def test_repository_has_a_single_sorted_head():
    heads = repository_heads()
    assert heads == ("0022_mfa_lifecycle_maintenance",)


def test_classify_migration_states_and_exit_codes():
    head = repository_heads()[0]

    current = classify_migration_state([head], [head])
    assert current.status == "current"
    assert current.exit_code == EXIT_CURRENT
    assert current.schema_compatible is True
    assert current.upgrade_required is False
    assert current.to_dict()["repository_heads"] == [head]

    pending = classify_migration_state(["0001_initial"], [head])
    assert pending.status == "upgrade_required"
    assert pending.exit_code == EXIT_UPGRADE_REQUIRED
    assert pending.upgrade_required is True
    assert pending.schema_compatible is False

    fresh = classify_migration_state([], [head], fresh_database=True)
    assert fresh.status == "fresh_database"
    assert fresh.exit_code == EXIT_UPGRADE_REQUIRED
    assert fresh.upgrade_required is True
    assert fresh.schema_compatible is False

    unversioned = classify_migration_state([], [head], fresh_database=False)
    assert unversioned.status == "unversioned"
    assert unversioned.exit_code == EXIT_UNKNOWN_REVISION
    assert unversioned.upgrade_required is True

    multiple_heads = classify_migration_state([], ["head-a", "head-b"])
    assert multiple_heads.status == "multiple_heads"
    assert multiple_heads.exit_code == EXIT_MULTIPLE_HEADS
    assert multiple_heads.repository_heads == ("head-a", "head-b")
    assert multiple_heads.schema_compatible is False

    invalid_repository = classify_migration_state([], [])
    assert invalid_repository.status == "repository_invalid"
    assert invalid_repository.exit_code == EXIT_CONFIG_ERROR

    multiple_database = classify_migration_state(["0001_initial", "0002_tenant_identity"], [head])
    assert multiple_database.status == "multiple_database_revisions"
    assert multiple_database.exit_code == EXIT_UNKNOWN_REVISION
    assert multiple_database.schema_compatible is False

    unknown = classify_migration_state(["not-a-real-revision"], [head])
    assert unknown.status == "unknown_revision"
    assert unknown.exit_code == EXIT_UNKNOWN_REVISION

    error = classify_migration_state(["bad"], [head], error_type="ExampleError")
    assert error.error_type == "ExampleError"


def test_inspect_schema_from_session_distinguishes_fresh_unversioned_pending_and_current(tmp_path):
    head = repository_heads()[0]
    engine = create_engine(f"sqlite:///{(tmp_path / 'inspect.db').as_posix()}")
    try:
        with Session(engine) as session:
            assert inspect_schema_from_session(session) == (False, "upgrade_required")
            session.execute(text("CREATE TABLE example_data (id INTEGER PRIMARY KEY)"))
            session.commit()
            assert inspect_schema_from_session(session) == (False, "unversioned")
            session.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"))
            session.execute(
                text("INSERT INTO alembic_version (version_num) VALUES ('0001_initial')")
            )
            session.commit()
            assert inspect_schema_from_session(session) == (False, "upgrade_required")
            session.execute(text("UPDATE alembic_version SET version_num = :head"), {"head": head})
            session.commit()
            assert inspect_schema_from_session(session) == (True, "current")
    finally:
        engine.dispose()


def test_preflight_reports_fresh_sqlite_database_without_modifying_schema(tmp_path):
    db_path = tmp_path / "fresh-preflight.db"
    url = f"sqlite:///{db_path.as_posix()}"
    result = preflight_migrations(url)
    assert result.status == "fresh_database"
    assert result.exit_code == EXIT_UPGRADE_REQUIRED
    assert result.current_revisions == ()
    assert result.repository_heads == repository_heads()
    assert result.upgrade_required is True
    assert result.schema_compatible is False
    serialized = json.dumps(result.to_dict())
    assert str(tmp_path) not in serialized
    engine = create_engine(url)
    try:
        assert inspect(engine).get_table_names() == []
    finally:
        engine.dispose()


def test_preflight_configuration_and_connection_errors_are_sanitized(monkeypatch):
    pooled_url = (
        "postgresql+psycopg://user:super-secret-password@"
        "ep-example-pooler.us-east-2.aws.neon.tech/ognivar?sslmode=require"
    )
    configuration = preflight_migrations(pooled_url)
    assert configuration.status == "configuration_error"
    assert configuration.exit_code == EXIT_CONFIG_ERROR
    assert configuration.error_type == "ValueError"
    serialized_configuration = json.dumps(configuration.to_dict())
    assert "super-secret-password" not in serialized_configuration
    assert "neon.tech" not in serialized_configuration

    def broken_engine(_url):
        raise RuntimeError("postgresql://user:super-secret-password@db.internal/ognivar")

    monkeypatch.setattr("app.migrations.build_engine", broken_engine)
    connection = preflight_migrations("sqlite:///unused.db")
    assert connection.status == "connection_failed"
    assert connection.exit_code == EXIT_CONNECTION_ERROR
    assert connection.error_type == "RuntimeError"
    serialized_connection = json.dumps(connection.to_dict())
    assert "super-secret-password" not in serialized_connection
    assert "db.internal" not in serialized_connection


def test_apply_migrations_upgrades_fresh_sqlite_database_to_head_and_is_idempotent(tmp_path):
    db_path = tmp_path / "fresh-apply.db"
    url = f"sqlite:///{db_path.as_posix()}"
    result = apply_migrations(url)
    assert result.status == "current"
    assert result.exit_code == EXIT_CURRENT
    assert result.applied is True
    assert result.preflight.schema_compatible is True

    engine = create_engine(url)
    try:
        table_names = set(inspect(engine).get_table_names())
        assert "alembic_version" in table_names
        assert "services" in table_names
        with engine.connect() as connection:
            revision = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
            assert revision == repository_heads()[0]
            assert connection.execute(text("SELECT COUNT(*) FROM services")).scalar() == 0
    finally:
        engine.dispose()

    current = preflight_migrations(url)
    assert current.status == "current"
    assert current.exit_code == EXIT_CURRENT
    assert current.schema_compatible is True

    second = apply_migrations(url)
    assert second.status == "current"
    assert second.exit_code == EXIT_CURRENT
    assert second.applied is False
    assert second.preflight.current_revisions == repository_heads()


class _FakeResult:
    def __init__(self, value):
        self.value = value

    def scalar_one(self):
        return self.value


class _FakeLockConnection:
    def __init__(self, *, acquired: bool, events: list[str]):
        self.acquired = acquired
        self.events = events
        self.dialect = SimpleNamespace(name="postgresql")

    def execute(self, statement, params=None):
        sql = str(statement)
        self.events.append(sql)
        if "pg_try_advisory_lock" in sql:
            assert params == {"lock_key": MIGRATION_ADVISORY_LOCK_KEY}
            return _FakeResult(self.acquired)
        if "pg_advisory_unlock" in sql:
            assert params == {"lock_key": MIGRATION_ADVISORY_LOCK_KEY}
            return _FakeResult(True)
        return _FakeResult(None)

    def commit(self):
        self.events.append("commit")

    def close(self):
        self.events.append("close")


class _FakeEngine:
    def __init__(self, connection):
        self.connection = connection
        self.disposed = False

    def connect(self):
        return self.connection

    def dispose(self):
        self.disposed = True


def test_apply_migrations_acquires_and_releases_postgresql_advisory_lock(monkeypatch):
    events: list[str] = []
    connection = _FakeLockConnection(acquired=True, events=events)
    engine = _FakeEngine(connection)
    results = [
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight("current", EXIT_CURRENT, current=("head",), schema_compatible=True),
    ]
    monkeypatch.setattr("app.migrations.build_engine", lambda _url: engine)
    monkeypatch.setattr("app.migrations.preflight_migrations", lambda *_a, **_k: results.pop(0))
    upgraded = []

    def fake_upgrade(config, revision):
        upgraded.append((config.attributes.get("migration_database_url"), revision))

    monkeypatch.setattr(alembic.command, "upgrade", fake_upgrade)
    result = apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=1.0)
    assert result.status == "current"
    assert result.exit_code == EXIT_CURRENT
    assert result.applied is True
    assert upgraded == [("sqlite:///ignored.db", "head")]
    assert any("pg_try_advisory_lock" in event for event in events)
    assert any("pg_advisory_unlock" in event for event in events)
    assert events[-1] == "close"
    assert engine.disposed is True


def test_apply_migrations_handles_lock_timeout_locked_recheck_failures_and_post_verify(monkeypatch):
    events: list[str] = []
    connection = _FakeLockConnection(acquired=False, events=events)
    engine = _FakeEngine(connection)
    monkeypatch.setattr("app.migrations.build_engine", lambda _url: engine)
    monkeypatch.setattr(
        "app.migrations.preflight_migrations",
        lambda *_a, **_k: _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
    )
    with monkeypatch.context() as timeout_patch:
        monotonic_values = iter([0.0, 10.0])
        timeout_patch.setattr("app.migrations.time.monotonic", lambda: next(monotonic_values))
        timeout = apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=1.0)
    assert timeout.status == "lock_timeout"
    assert timeout.exit_code == EXIT_LOCK_TIMEOUT
    assert timeout.applied is False
    assert timeout.error_type == "MigrationLockTimeout"
    assert engine.disposed is True
    assert not any("pg_advisory_unlock" in event for event in events)

    locked_connection = _FakeLockConnection(acquired=True, events=events)
    locked_engine = _FakeEngine(locked_connection)
    monkeypatch.setattr("app.migrations.build_engine", lambda _url: locked_engine)
    locked_results = [
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight(
            "multiple_heads",
            EXIT_MULTIPLE_HEADS,
            error_type="MultipleHeads",
        ),
    ]
    monkeypatch.setattr(
        "app.migrations.preflight_migrations", lambda *_a, **_k: locked_results.pop(0)
    )
    multiple = apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=1.0)
    assert multiple.status == "multiple_heads"
    assert multiple.exit_code == EXIT_MULTIPLE_HEADS
    assert multiple.applied is False
    assert locked_engine.disposed is True

    failing_connection = _FakeLockConnection(acquired=True, events=events)
    failing_engine = _FakeEngine(failing_connection)
    monkeypatch.setattr("app.migrations.build_engine", lambda _url: failing_engine)
    failing_results = [
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
    ]
    monkeypatch.setattr(
        "app.migrations.preflight_migrations", lambda *_a, **_k: failing_results.pop(0)
    )

    def failing_upgrade(_config, _revision):
        raise RuntimeError("postgresql://user:secret-password@db.internal/ognivar")

    monkeypatch.setattr(alembic.command, "upgrade", failing_upgrade)
    failed = apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=1.0)
    assert failed.status == "migration_failed"
    assert failed.exit_code == EXIT_MIGRATION_FAILED
    assert failed.applied is False
    assert failed.error_type == "RuntimeError"
    assert "secret-password" not in json.dumps(failed.to_dict())
    assert failing_engine.disposed is True

    verify_connection = _FakeLockConnection(acquired=True, events=events)
    verify_engine = _FakeEngine(verify_connection)
    monkeypatch.setattr("app.migrations.build_engine", lambda _url: verify_engine)
    verify_results = [
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("0001_initial",),
            upgrade_required=True,
        ),
        _preflight(
            "upgrade_required",
            EXIT_UPGRADE_REQUIRED,
            current=("head",),
            upgrade_required=True,
        ),
    ]
    monkeypatch.setattr(
        "app.migrations.preflight_migrations", lambda *_a, **_k: verify_results.pop(0)
    )
    monkeypatch.setattr(alembic.command, "upgrade", lambda _config, _revision: None)
    post_verify = apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=1.0)
    assert post_verify.status == "post_verify_failed"
    assert post_verify.exit_code == EXIT_POST_VERIFY_FAILED
    assert post_verify.applied is True
    assert post_verify.error_type == "PostMigrationVerificationFailed"
    assert verify_engine.disposed is True

    mutable_results = [_preflight("current", EXIT_CURRENT, schema_compatible=True)]
    monkeypatch.setattr(
        "app.migrations.preflight_migrations", lambda *_a, **_k: mutable_results.pop(0)
    )
    monkeypatch.setattr(
        "app.migrations.build_engine",
        lambda _url: (_ for _ in ()).throw(AssertionError("should not build engine")),
    )
    already_current = apply_migrations("sqlite:///ignored.db")
    assert already_current.status == "current"
    assert already_current.exit_code == EXIT_CURRENT
    assert already_current.applied is False


def test_apply_migrations_rejects_nonpositive_lock_timeout():
    with pytest.raises(ValueError, match="lock_timeout_seconds"):
        apply_migrations("sqlite:///ignored.db", lock_timeout_seconds=0)


def test_render_offline_sql_does_not_connect_or_leak_database_credentials(monkeypatch):
    secret_url = (
        "postgresql+psycopg://migrator:super-secret-password@db.internal.example/ognivar"
        "?sslmode=verify-full"
    )
    sql = render_offline_sql(secret_url)
    assert "CREATE TABLE" in sql
    assert "alembic_version" in sql
    assert "super-secret-password" not in sql
    assert "db.internal.example" not in sql


def test_migration_cli_heads_preflight_apply_and_offline(monkeypatch, capsys, tmp_path):
    assert migrations_main(["heads", "--json"]) == EXIT_CURRENT
    assert json.loads(capsys.readouterr().out)["heads"] == list(repository_heads())

    assert migrations_main(["heads"]) == EXIT_CURRENT
    assert capsys.readouterr().out.strip() == repository_heads()[0]

    db_url = f"sqlite:///{(tmp_path / 'cli-preflight.db').as_posix()}"
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", db_url)
    get_settings.cache_clear()
    code = migrations_main(["preflight", "--json"])
    output = capsys.readouterr().out
    assert code == EXIT_UPGRADE_REQUIRED
    payload = json.loads(output)
    assert payload["status"] == "fresh_database"
    assert payload["current_revisions"] == []
    assert payload["repository_heads"] == list(repository_heads())
    assert str(tmp_path) not in output

    pooled = (
        "postgresql+psycopg://user:super-secret-password@"
        "ep-example-pooler.us-east-2.aws.neon.tech/ognivar?sslmode=require"
    )
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", pooled)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", pooled)
    get_settings.cache_clear()
    code = migrations_main(["preflight", "--json"])
    output = capsys.readouterr().out
    assert code == EXIT_CONFIG_ERROR
    payload = json.loads(output)
    assert payload["status"] == "configuration_error"
    assert payload["error_type"] == "ValueError"
    assert "super-secret-password" not in output
    assert "neon.tech" not in output

    applied = MigrationExecutionResult(
        status="current",
        exit_code=EXIT_CURRENT,
        applied=True,
        preflight=_preflight("current", EXIT_CURRENT, schema_compatible=True),
    )
    monkeypatch.setattr("app.migrations.apply_migrations", lambda **_kwargs: applied)
    assert migrations_main(["apply", "--json"]) == EXIT_CURRENT
    apply_payload = json.loads(capsys.readouterr().out)
    assert apply_payload["applied"] is True
    assert apply_payload["status"] == "current"

    def broken_apply(**_kwargs):
        raise RuntimeError("postgresql://user:super-secret-password@db.internal/ognivar")

    monkeypatch.setattr("app.migrations.apply_migrations", broken_apply)
    assert migrations_main(["apply", "--json"]) == EXIT_CONFIG_ERROR
    error_output = capsys.readouterr().out
    error_payload = json.loads(error_output)
    assert error_payload == {"error_type": "RuntimeError", "status": "configuration_error"}
    assert "super-secret-password" not in error_output
    assert "db.internal" not in error_output

    secret_url = (
        "postgresql+psycopg://migrator:super-secret-password@db.internal.example/ognivar"
        "?sslmode=verify-full"
    )
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", secret_url)
    get_settings.cache_clear()
    output_path = tmp_path / "migration.sql"
    assert migrations_main(["offline", "--output", str(output_path)]) == EXIT_CURRENT
    offline_output = capsys.readouterr().out
    assert "status=rendered" in offline_output
    assert "super-secret-password" not in offline_output
    rendered = output_path.read_text(encoding="utf-8")
    assert "CREATE TABLE" in rendered
    assert "super-secret-password" not in rendered
    assert "db.internal.example" not in rendered

    pooled_url = (
        "postgresql+psycopg://user:super-secret-password@"
        "ep-example-pooler.us-east-2.aws.neon.tech/ognivar?sslmode=require"
    )
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", pooled_url)
    get_settings.cache_clear()
    assert migrations_main(["offline"]) == EXIT_CONFIG_ERROR
    offline_error = capsys.readouterr().err
    assert "configuration_error" in offline_error
    assert "super-secret-password" not in offline_error
    assert "neon.tech" not in offline_error


def test_migration_cli_does_not_expose_downgrade_command(tmp_path):
    with pytest.raises(SystemExit) as exc_info:
        migrations_main(["downgrade", "base"])
    assert exc_info.value.code == 2


def test_migration_cli_heads_reports_invalid_script_location_sanitized(capsys, tmp_path):
    missing = tmp_path / "does-not-exist"
    assert migrations_main(["heads", "--script-location", str(missing)]) == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "error_type=" in err
    assert str(missing) not in err
