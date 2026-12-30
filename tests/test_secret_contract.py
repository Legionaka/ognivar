"""Tests for the provider-neutral environment secret contract."""

from __future__ import annotations

import json

from app.backup_crypto import generate_backup_encryption_key
from app.config import get_settings
from app.secret_contract import SECRET_REQUIREMENTS, requirements_for_role, validate_secret_contract


def _set_production_env(monkeypatch, tmp_path):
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
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "synthetic-bootstrap-secret-0123456789")
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "synthetic-mfa-key-0123456789abcdef")
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", "synthetic-metrics-token-0123456789")
    monkeypatch.setenv("OGNIVAR_APP_VERSION", "0.3.0")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", "0123456789abcdef0123456789abcdef01234567")
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", "2026-12-30T00:00:00Z")
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", "0.3.0-0123456789ab")
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", generate_backup_encryption_key())
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "false")
    get_settings.cache_clear()


def test_requirements_are_classified_and_role_specific():
    names = {requirement.name for requirement in SECRET_REQUIREMENTS}
    assert "OGNIVAR_BOOTSTRAP_KEY" in names
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" in names
    assert "OGNIVAR_BACKUP_ENCRYPTION_KEY" in names
    assert "OGNIVAR_WEBHOOK_SIGNING_KEY" in names
    api_names = {item.name for item in requirements_for_role("api", "production")}
    backup_names = {item.name for item in requirements_for_role("backup", "production")}
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" in api_names
    assert "OGNIVAR_BACKUP_ENCRYPTION_KEY" not in api_names
    assert "OGNIVAR_BACKUP_ENCRYPTION_KEY" in backup_names
    assert "OGNIVAR_MFA_ENCRYPTION_KEY" not in backup_names
    classifications = {item.classification for item in SECRET_REQUIREMENTS}
    assert {"bootstrap_credential", "encryption_key", "backup_encryption_key"} <= classifications


def test_production_api_secret_contract_valid_and_sanitized(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    report = validate_secret_contract(role="api", environment="production")
    assert report["valid"], report["errors"]
    serialized = json.dumps(report, sort_keys=True)
    for secret in (
        "synthetic-api-pass",
        "synthetic-mig-pass",
        "synthetic-bootstrap-secret",
        "synthetic-mfa-key",
        "synthetic-metrics-token",
        "db.example.internal",
    ):
        assert secret not in serialized
    database = next(entry for entry in report["requirements"] if entry["name"] == "DATABASE_URL")
    assert database["status"] == "configured"
    assert database["classification"] == "database_credential"


def test_absent_optional_is_allowed_but_absent_required_is_error(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_KEY", raising=False)
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "true")
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://migration_user@db.example.internal:5432/ognivar?sslmode=verify-full",
    )
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="production")
    assert report["valid"] is False
    by_name = {entry["name"]: entry for entry in report["requirements"]}
    assert by_name["OGNIVAR_BOOTSTRAP_KEY"]["status"] == "absent_required"
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["status"] == "absent_optional"
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["severity"] == "pass"


def test_placeholder_secret_is_rejected_in_strict_and_warned_in_development(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("OGNIVAR_WEBHOOK_SIGNING_KEY", "replace-with-webhook-key")
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="production")
    assert report["valid"] is False
    by_name = {entry["name"]: entry for entry in report["requirements"]}
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["status"] == "placeholder"
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["severity"] == "error"

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./dev.db")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", "sqlite:///./dev.db")
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="development")
    by_name = {entry["name"]: entry for entry in report["requirements"]}
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["status"] == "placeholder"
    assert by_name["OGNIVAR_WEBHOOK_SIGNING_KEY"]["severity"] == "warning"


def test_database_credential_classification_and_sqlite_strict_rejection(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./production.db")
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="production")
    assert report["valid"] is False
    database = next(entry for entry in report["requirements"] if entry["name"] == "DATABASE_URL")
    assert database["status"] == "invalid_format"
    assert database["reason"] == "sqlite_not_allowed_in_strict_environment"

    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://api_user:changeme@db.example.internal:5432/ognivar?sslmode=verify-full",
    )
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="production")
    database = next(entry for entry in report["requirements"] if entry["name"] == "DATABASE_URL")
    assert database["status"] == "placeholder"


def test_previous_keys_require_current_keys(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", "synthetic-old-key-0123456789abcdef")
    get_settings.cache_clear()
    report = validate_secret_contract(role="api", environment="production")
    previous = next(
        entry
        for entry in report["requirements"]
        if entry["name"] == "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS"
    )
    assert previous["status"] == "invalid_configuration"
    assert previous["reason"] == "previous_key_requires_current_key"


def test_backup_keys_must_be_distinct(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", generate_backup_encryption_key())
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", "A" * 44)
    get_settings.cache_clear()
    report = validate_secret_contract(role="backup", environment="production")
    assert report["valid"] is False
    errors = [entry for entry in report["requirements"] if entry["severity"] == "error"]
    assert any(
        entry["name"] == "OGNIVAR_BACKUP_ENCRYPTION_KEY" and entry["status"] == "invalid_format"
        for entry in errors
    )


def test_backup_s3_credentials_required_when_s3_backend(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_BUCKET", "ognivar-synthetic-backups")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_REGION", "us-east-1")
    monkeypatch.delenv("OGNIVAR_BACKUP_S3_ACCESS_KEY", raising=False)
    monkeypatch.delenv("OGNIVAR_BACKUP_S3_SECRET_KEY", raising=False)
    get_settings.cache_clear()
    report = validate_secret_contract(role="backup", environment="production")
    assert report["valid"] is False
    by_name = {entry["name"]: entry for entry in report["requirements"]}
    assert by_name["OGNIVAR_BACKUP_S3_ACCESS_KEY"]["status"] == "absent_required"
    assert by_name["OGNIVAR_BACKUP_S3_SECRET_KEY"]["status"] == "absent_required"
    assert by_name["OGNIVAR_BACKUP_CONFIGURATION"]["status"] == "invalid_configuration"


def test_validate_secret_contract_handles_invalid_role_and_environment(monkeypatch, tmp_path):
    _set_production_env(monkeypatch, tmp_path)
    invalid_role = validate_secret_contract(role="unknown", environment="production")
    assert invalid_role["valid"] is False
    assert invalid_role["errors"][0]["code"] == "invalid_role"
    invalid_env = validate_secret_contract(role="api", environment="qa")
    assert invalid_env["valid"] is False
    assert invalid_env["errors"][0]["code"] == "invalid_environment"


def test_secret_contract_cli_valid_exit_and_no_secret_output(monkeypatch, tmp_path, capsys):
    from app import secret_contract

    _set_production_env(monkeypatch, tmp_path)
    code = secret_contract.main(["--role", "api", "--environment", "production", "--json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["valid"] is True
    assert "synthetic-api-pass" not in captured.out
    assert "synthetic-mfa-key" not in captured.out
