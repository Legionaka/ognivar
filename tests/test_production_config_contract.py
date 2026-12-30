"""Tests for strict development/test/staging/production configuration separation."""

from __future__ import annotations

from app.config import Settings, get_settings
from app.runtime_config import (
    build_sanitized_summary,
    is_placeholder_value,
    normalize_environment,
    validate_runtime_configuration,
)


def _production_env(monkeypatch, tmp_path):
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
    monkeypatch.setenv("OGNIVAR_LOG_LEVEL", "INFO")
    monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://monitor.example.test")
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "synthetic-mfa-key-0123456789abcdef")
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "synthetic-metrics-token-0123456789")
    monkeypatch.setenv("OGNIVAR_APP_VERSION", "0.3.0")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", "0123456789abcdef0123456789abcdef01234567")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-30T00:00:00Z")
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", "0.3.0-0123456789ab")
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", "A" * 44)
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "false")
    get_settings.cache_clear()


def test_environment_normalization_accepts_prod_alias():
    assert normalize_environment("prod") == "production"
    assert normalize_environment(" production ") == "production"
    try:
        normalize_environment("qa")
    except ValueError:
        pass
    else:
        raise AssertionError("unknown environment must be rejected")


def test_development_and_test_remain_valid_with_sqlite(monkeypatch):
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_KEY", raising=False)
    get_settings.cache_clear()
    for environment in ("development", "test"):
        result = validate_runtime_configuration(role="api", environment=environment)
        assert result.valid
        assert result.environment == environment
        assert not any(issue.severity == "error" for issue in result.errors)


def test_staging_applies_strict_database_and_secret_rules(monkeypatch):
    monkeypatch.setenv("APP_ENV", "staging")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./staging.db")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", "sqlite:///./staging.db")
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_ENABLED", raising=False)
    monkeypatch.delenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", raising=False)
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_KEY", raising=False)
    get_settings.cache_clear()
    result = validate_runtime_configuration(role="api", environment="staging")
    codes = {issue.code for issue in result.errors}
    assert "non_postgresql_in_production" in codes
    assert "bootstrap_key_missing" in codes
    assert "schema_check_disabled" in codes


def test_production_accepts_hardened_configuration(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    result = validate_runtime_configuration(role="api", environment="production")
    assert result.valid, [issue.to_dict() for issue in result.errors]
    assert not any(issue.code == "bootstrap_enabled_in_production" for issue in result.warnings)
    assert not any(issue.code == "debug_logging_in_production" for issue in result.errors)


def test_production_fail_closed_for_tls_placeholders_debug_bootstrap(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://api_user:replace-with-password@db.example.internal:5432/ognivar"
        "?sslmode=disable",
    )
    monkeypatch.setenv("OGNIVAR_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "true")
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_KEY", raising=False)
    monkeypatch.setenv("OGNIVAR_WEBHOOK_SIGNING_KEY", "changeme")
    monkeypatch.setenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", "false")
    get_settings.cache_clear()
    result = validate_runtime_configuration(role="api", environment="production")
    codes = {issue.code for issue in result.errors}
    assert "database_tls_required" in codes
    assert "placeholder_secret" in codes
    assert "debug_logging_in_production" in codes
    assert "bootstrap_key_missing" in codes
    assert "schema_check_disabled" in codes
    warning_codes = {issue.code for issue in result.warnings}
    assert "bootstrap_enabled_in_production" in warning_codes


def test_production_rejects_pooled_migration_url_and_missing_password(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://migration_user:pw@ep-test-pooler.us-east-2.aws.neon.tech/ognivar"
        "?sslmode=require",
    )
    get_settings.cache_clear()
    result = validate_runtime_configuration(role="migration", environment="production")
    codes = {issue.code for issue in result.errors}
    assert "pooled_migration_url" in codes

    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://migration_user@db.example.internal:5432/ognivar?sslmode=verify-full",
    )
    get_settings.cache_clear()
    result = validate_runtime_configuration(role="migration", environment="production")
    codes = {issue.code for issue in result.errors}
    assert "database_password_missing" in codes


def test_sanitized_summary_never_contains_secrets(monkeypatch, tmp_path):
    secret = "synthetic-very-secret-value-1234567890"
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://api_user:synthetic-api-pass@db.example.internal:5432/ognivar"
        "?sslmode=verify-full",
    )
    monkeypatch.setenv("OGNIVAR_WHATEVER", secret)
    get_settings.cache_clear()
    settings = get_settings()
    summary = build_sanitized_summary(settings, role="api", environment="production")
    import json

    serialized = json.dumps(summary, sort_keys=True)
    assert "synthetic-api-pass" not in serialized
    assert "migration_user" not in serialized
    assert "api_user" not in serialized
    assert "db.example.internal" not in serialized
    assert "synthetic-mfa-key" not in serialized
    assert "synthetic-metrics-token" not in serialized
    assert secret not in serialized
    assert summary["database"]["tls_mode"] == "verify-full"
    assert summary["secrets_configured"]["mfa_encryption_key"] is True


def test_placeholder_detection():
    assert is_placeholder_value("replace-with-password")
    assert is_placeholder_value("CHANGEME")
    assert is_placeholder_value("ognivar_dev_password")
    assert not is_placeholder_value("synthetic-random-value")


def test_production_explicit_environment_required():
    settings = Settings(app_env="production", database_url="sqlite:///./x.db")
    result = validate_runtime_configuration(settings=settings, role="api", environment="qa")
    codes = {issue.code for issue in result.errors}
    assert "invalid_environment" in codes
