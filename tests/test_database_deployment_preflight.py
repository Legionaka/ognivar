"""Tests for read-only production database deployment preflight."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import create_engine, inspect

from app import database_preflight
from app.config import Settings, get_settings


def _production_settings(**overrides):
    values = {
        "app_env": "production",
        "database_url": (
            "postgresql+psycopg://api_user:synthetic-api-pass@db.example.internal:5432/ognivar"
            "?sslmode=verify-full"
        ),
        "database_url_unpooled": (
            "postgresql+psycopg://migration_user:synthetic-mig-pass@"
            "db.example.internal:5432/ognivar?sslmode=verify-full"
        ),
        "ognivar_bootstrap_key": "synthetic-bootstrap-secret-0123456789",
        "bootstrap_enabled": False,
        "ognivar_mfa_encryption_key": "synthetic-mfa-key-0123456789abcdef",
        "metrics_token": "synthetic-metrics-token-0123456789",
        "schema_compatibility_check": True,
        "log_level": "INFO",
        "ognivar_public_action_base_url": "https://monitor.example.test",
        "app_version": "0.3.0",
        "app_revision": "0123456789abcdef0123456789abcdef01234567",
        "build_timestamp": "2026-12-30T00:00:00Z",
        "release_id": "0.3.0-0123456789ab",
    }
    values.update(overrides)
    return Settings(**values)


def test_select_database_target_uses_direct_url_for_migration_and_backup():
    settings = _production_settings()
    api_target = database_preflight.select_database_target(
        settings, role="api", environment="production"
    )
    assert api_target.setting_name == "DATABASE_URL"
    migration_target = database_preflight.select_database_target(
        settings, role="migration", environment="production"
    )
    assert migration_target.setting_name == "DATABASE_URL_UNPOOLED"
    assert migration_target.url == settings.database_url_unpooled
    backup_target = database_preflight.select_database_target(
        settings, role="backup", environment="production"
    )
    assert backup_target.setting_name == "DATABASE_URL_UNPOOLED"


def test_database_profile_is_sanitized_and_classifies_remote_tls():
    settings = _production_settings()
    profile = database_preflight.build_database_profile(
        settings, role="api", environment="production"
    )
    serialized = json.dumps(profile, sort_keys=True)
    assert "synthetic-api-pass" not in serialized
    assert "api_user" not in serialized
    assert "db.example.internal" not in serialized
    assert profile["backend"] == "postgresql"
    assert profile["host_category"] == "remote"
    assert profile["tls_mode"] == "verify-full"
    assert profile["tls_verification"] == "full"
    assert profile["pooled_endpoint"] is False
    assert profile["poolclass"] == "QueuePool"
    assert profile["pool_pre_ping"] is True
    assert profile["connection_budget"]["migration_uses_direct_connection"] is True


@pytest.mark.parametrize(
    ("sslmode", "verification"),
    [
        ("verify-full", "full"),
        ("verify-ca", "ca_only"),
        ("require", "encrypted_no_verification"),
        ("prefer", "opportunistic"),
        ("disable", "disabled"),
    ],
)
def test_tls_classification(sslmode, verification):
    settings = _production_settings(
        database_url=(
            "postgresql+psycopg://api_user:synthetic-pass@db.example.internal:5432/ognivar"
            f"?sslmode={sslmode}"
        )
    )
    profile = database_preflight.build_database_profile(
        settings, role="api", environment="production"
    )
    assert profile["tls_mode"] == sslmode
    assert profile["tls_verification"] == verification


def test_neon_pooler_uses_null_pool_and_migration_rejects_pooler():
    settings = _production_settings(
        database_url=(
            "postgresql+psycopg://api_user:synthetic-pass@ep-test-pooler.us-east-2.aws.neon.tech"
            "/ognivar?sslmode=verify-full"
        ),
        database_url_unpooled=(
            "postgresql+psycopg://api_user:synthetic-pass@ep-test-pooler.us-east-2.aws.neon.tech"
            "/ognivar?sslmode=verify-full"
        ),
    )
    api_profile = database_preflight.build_database_profile(
        settings, role="api", environment="production"
    )
    assert api_profile["pooled_endpoint"] is True
    assert api_profile["poolclass"] == "NullPool"
    assert api_profile["connection_budget"]["null_pool_for_neon_pooler"] is True
    migration_report = database_preflight.database_preflight_report(
        settings, role="migration", environment="production"
    )
    assert migration_report["valid"] is False
    assert migration_report["exit_code"] == 1
    failing_ids = {check["id"] for check in migration_report["checks"] if check["status"] == "FAIL"}
    assert any("pooled_migration_url" in check_id for check_id in failing_ids)
    serialized = json.dumps(migration_report, sort_keys=True)
    assert "synthetic-pass" not in serialized
    assert "ep-test-pooler" not in serialized


def test_database_configuration_rejects_sqlite_in_production():
    settings = _production_settings(
        database_url="sqlite:///./prod.db", database_url_unpooled="sqlite:///./prod.db"
    )
    report = database_preflight.database_preflight_report(
        settings, role="api", environment="production"
    )
    assert report["valid"] is False
    assert report["exit_code"] == 1
    assert any(check["status"] == "FAIL" for check in report["checks"])
    assert report["schema"]["status"] == "not_checked"
    assert report["mutations_performed"] is False


def test_database_configuration_warns_on_limited_tls_verification():
    settings = _production_settings(
        database_url=(
            "postgresql+psycopg://api_user:synthetic-pass@db.example.internal:5432/ognivar"
            "?sslmode=require"
        )
    )
    report = database_preflight.database_preflight_report(
        settings, role="api", environment="production"
    )
    assert report["valid"] is True
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.tls_verification_limited"]["status"] == "WARN"
    assert checks["database.tls_certificate_verification"]["status"] == "WARN"


def test_connectivity_preflight_invalid_config_skips_connection(monkeypatch):
    settings = _production_settings(
        database_url="sqlite:///./prod.db", database_url_unpooled="sqlite:///./prod.db"
    )

    def _fail_build(*args, **kwargs):
        raise AssertionError("engine must not be built for invalid config")

    monkeypatch.setattr(database_preflight, "build_engine", _fail_build)
    report = database_preflight.connectivity_preflight(
        settings, role="api", environment="production"
    )
    assert report["exit_code"] == 1
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connection"]["status"] == "SKIPPED"
    assert report["mutations_performed"] is False


def test_connectivity_preflight_sanitizes_connection_errors(monkeypatch):
    settings = _production_settings()

    def _fail_build(*args, **kwargs):
        raise RuntimeError(
            "connection failed for postgresql://api_user:synthetic-api-pass@db.example.internal"
        )

    monkeypatch.setattr(database_preflight, "build_engine", _fail_build)
    report = database_preflight.connectivity_preflight(
        settings, role="api", environment="production", timeout_seconds=1.0
    )
    assert report["exit_code"] == 13
    assert report["valid"] is False
    serialized = json.dumps(report, sort_keys=True)
    assert "synthetic-api-pass" not in serialized
    assert "db.example.internal" not in serialized
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connection"]["status"] == "FAIL"
    assert checks["database.connection"]["reason"] == "database_connection_failed"
    assert checks["database.connection"]["error_type"] == "RuntimeError"


def test_connectivity_preflight_timeout_bounds():
    settings = _production_settings()
    with pytest.raises(ValueError):
        database_preflight.connectivity_preflight(
            settings, role="api", environment="production", timeout_seconds=0
        )
    with pytest.raises(ValueError):
        database_preflight.connectivity_preflight(
            settings, role="api", environment="production", timeout_seconds=99
        )


def test_database_preflight_cli_json_config_only(monkeypatch, capsys):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://api_user:synthetic-api-pass@db.example.internal:5432/ognivar"
        "?sslmode=verify-full",
    )
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://migration_user:synthetic-mig-pass@db.example.internal:5432/ognivar"
        "?sslmode=verify-full",
    )
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "false")
    monkeypatch.setenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", "true")
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "synthetic-mfa-key-0123456789abcdef")
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "synthetic-metrics-token-0123456789")
    monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://monitor.example.test")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", "0123456789abcdef0123456789abcdef01234567")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-30T00:00:00Z")
    get_settings.cache_clear()
    code = database_preflight.main(["--role", "api", "--environment", "production", "--json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["valid"] is True
    assert "synthetic-api-pass" not in captured.out
    assert "db.example.internal" not in captured.out


@pytest.mark.skipif(
    not __import__("os").getenv("OGNIVAR_TEST_POSTGRES_URL"),
    reason="requires OGNIVAR_TEST_POSTGRES_URL for isolated PostgreSQL integration",
)
def test_connectivity_preflight_against_isolated_postgres_does_not_mutate_schema():
    url = __import__("os").getenv("OGNIVAR_TEST_POSTGRES_URL")
    assert url
    settings = Settings(
        app_env="test",
        database_url=url,
        database_url_unpooled=url,
        schema_compatibility_check=True,
    )
    engine = create_engine(url)
    try:
        tables_before = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    report = database_preflight.connectivity_preflight(
        settings, role="api", environment="test", timeout_seconds=5.0, check_schema=True
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "PASS"
    assert report["connection"]["status"] == "PASS"
    assert report["connection"]["latency_ms"] is not None
    assert report["mutations_performed"] is False
    engine = create_engine(url)
    try:
        tables_after = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert tables_after == tables_before
