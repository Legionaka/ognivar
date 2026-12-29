import json
from dataclasses import replace

import pytest

from app.backup_config import BackupSettings
from app.config import Settings, get_settings
from app.runtime_config import (
    build_sanitized_summary,
    normalize_environment,
    normalize_role,
    validate_runtime_configuration,
)
from app.runtime_config import main as runtime_config_main

SECRET_DB_PASSWORD = "super-secret-db-password"
SECRET_MFA_KEY = "mfa-secret-key-that-must-never-appear-in-summary"
SECRET_BACKUP_KEY = "backup-secret-key-that-must-never-appear-in-summary"
SECRET_TOKEN = "metrics-token-that-must-never-appear-in-summary"


def _production_settings(**overrides) -> Settings:
    base = Settings(
        app_env="production",
        database_url=(
            f"postgresql+psycopg://ognivar:{SECRET_DB_PASSWORD}@db.internal.example:5432/ognivar"
            "?sslmode=verify-full"
        ),
        database_url_unpooled=(
            f"postgresql+psycopg://migrator:{SECRET_DB_PASSWORD}@direct.internal.example:5432/ognivar"
            "?sslmode=verify-full"
        ),
        bootstrap_enabled=False,
        schema_compatibility_check=True,
        ognivar_bootstrap_key="bootstrap-key-value-without-placeholder",
        ognivar_rate_limit_hash_key="rate-limit-key-value-without-placeholder",
        ognivar_webhook_signing_key="webhook-signing-key-value-without-placeholder",
        ognivar_github_integration_key="github-key-value-without-placeholder",
        ognivar_email_api_key="email-key-value-without-placeholder",
        ognivar_identity_token_key="identity-key-value-without-placeholder",
        ognivar_mfa_encryption_key=SECRET_MFA_KEY,
        metrics_token=SECRET_TOKEN,
        ognivar_public_action_base_url="https://status.internal.example/actions",
        app_revision="abcdef1234567890abcdef1234567890abcdef12",
        build_timestamp="2026-12-29T00:00:00Z",
        release_id="0.3.0+abcdef123456",
    )
    return replace(base, **overrides)


def _summary_json(settings: Settings, *, role: str = "api") -> str:
    return json.dumps(
        build_sanitized_summary(settings, role=role, environment=settings.app_env),
        sort_keys=True,
    )


@pytest.fixture(autouse=True)
def clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_production_configuration_valid_for_all_roles():
    settings = _production_settings()
    backup = BackupSettings(
        storage_backend="s3",
        s3_endpoint="https://s3.internal.example",
        s3_bucket="ognivar-backups",
        s3_access_key="synthetic-access",
        s3_secret_key="synthetic-secret",
        encryption_required=True,
        encryption_key=SECRET_BACKUP_KEY,
    )
    for role in ("api", "worker", "migration", "backup", "operations"):
        result = validate_runtime_configuration(
            settings,
            role=role,
            environment="production",
            backup_settings=backup,
        )
        assert result.valid, result.to_dict()
        assert result.environment == "production"


def test_production_validation_rejects_insecure_and_contradictory_settings():
    cases = [
        (
            {"database_url": "sqlite:///./prod.db"},
            "non_postgresql_in_production",
            "DATABASE_URL",
        ),
        (
            {
                "database_url": (
                    f"postgresql+psycopg://ognivar:{SECRET_DB_PASSWORD}@db.example.com:5432/ognivar"
                )
            },
            "database_tls_required",
            "DATABASE_URL",
        ),
        (
            {
                "database_url": "postgresql+psycopg://ognivar@db.example.com/ognivar?sslmode=require",
            },
            "database_password_missing",
            "DATABASE_URL",
        ),
        (
            {
                "database_url": (
                    "postgresql+psycopg://ognivar:replace-with-password@"
                    "db.example.com/ognivar?sslmode=require"
                )
            },
            "placeholder_secret",
            "DATABASE_URL",
        ),
        (
            {"database_url": "postgresql+psycopg://ognivar:pw@/ognivar?sslmode=require"},
            "missing_database_host",
            "DATABASE_URL",
        ),
        (
            {"ognivar_webhook_signing_key": "replace-with-a-long-key"},
            "placeholder_secret",
            "OGNIVAR_WEBHOOK_SIGNING_KEY",
        ),
        (
            {"schema_compatibility_check": False},
            "schema_check_disabled",
            "OGNIVAR_SCHEMA_COMPATIBILITY_CHECK",
        ),
        (
            {"bootstrap_enabled": True, "ognivar_bootstrap_key": ""},
            "bootstrap_key_missing",
            "OGNIVAR_BOOTSTRAP_KEY",
        ),
    ]
    for overrides, expected_code, expected_setting in cases:
        result = validate_runtime_configuration(
            _production_settings(**overrides), role="api", environment="production"
        )
        assert not result.valid
        assert any(
            issue.code == expected_code and issue.setting == expected_setting
            for issue in result.errors
        ), (overrides, result.to_dict())


def test_migration_role_rejects_pooled_neon_url_but_api_role_accepts_runtime_url():
    pooled = (
        "postgresql+psycopg://ognivar:prod-password-value@"
        "ep-example-pooler.us-east-2.aws.neon.tech/ognivar?sslmode=verify-full"
    )
    settings = _production_settings(database_url_unpooled=pooled)
    migration = validate_runtime_configuration(settings, role="migration", environment="production")
    assert not migration.valid
    assert any(issue.code == "pooled_migration_url" for issue in migration.errors)

    direct = _production_settings(database_url=pooled)
    api = validate_runtime_configuration(direct, role="api", environment="production")
    assert api.valid, api.to_dict()


def test_production_validation_reports_contradictory_backup_settings():
    settings = _production_settings()
    backup_role = validate_runtime_configuration(
        settings,
        role="backup",
        environment="production",
        backup_settings=BackupSettings(encryption_required=True),
    )
    assert not backup_role.valid
    assert {issue.code for issue in backup_role.errors} == {"backup_encryption_required"}

    worker_backup = validate_runtime_configuration(
        settings,
        role="worker",
        environment="production",
        backup_settings=BackupSettings(
            schedule_enabled=True,
            source_env="MISSING_BACKUP_SOURCE_ENV",
            encryption_required=True,
            encryption_key=SECRET_BACKUP_KEY,
        ),
    )
    assert not worker_backup.valid
    assert {issue.code for issue in worker_backup.errors} == {"backup_source_missing"}


def test_production_worker_scheduled_backup_rejects_pooled_source_url(monkeypatch):
    pooled = (
        "postgresql+psycopg://backup:prod-password-value@"
        "ep-example-pooler.us-east-2.aws.neon.tech/ognivar?sslmode=verify-full"
    )
    monkeypatch.setenv("TEST_BACKUP_SOURCE_URL", pooled)
    result = validate_runtime_configuration(
        _production_settings(),
        role="worker",
        environment="production",
        backup_settings=BackupSettings(
            schedule_enabled=True,
            source_env="TEST_BACKUP_SOURCE_URL",
            encryption_required=True,
            encryption_key=SECRET_BACKUP_KEY,
        ),
    )
    assert not result.valid
    assert any(issue.code == "pooled_migration_url" for issue in result.errors)


def test_development_configuration_allows_sqlite_and_reports_warnings_only():
    settings = Settings(
        app_env="development",
        database_url="sqlite:///./dev.db",
        database_url_unpooled="sqlite:///./dev.db",
        schema_compatibility_check=False,
    )
    api = validate_runtime_configuration(settings, role="api", environment="development")
    assert api.valid
    assert api.errors == ()
    assert all(issue.severity == "warning" for issue in api.warnings)

    bootstrap_settings = replace(settings, bootstrap_enabled=True, ognivar_bootstrap_key="")
    bootstrap = validate_runtime_configuration(
        bootstrap_settings, role="api", environment="development"
    )
    assert bootstrap.valid
    assert any(issue.code == "bootstrap_key_unconfigured" for issue in bootstrap.warnings)

    migration = validate_runtime_configuration(
        settings, role="migration", environment="development"
    )
    assert migration.valid


def test_role_and_environment_normalization_and_invalid_values():
    assert normalize_environment("PROD") == "production"
    assert normalize_environment(" staging ") == "staging"
    assert normalize_role("API") == "api"
    with pytest.raises(ValueError, match="APP_ENV"):
        normalize_environment("qa")
    with pytest.raises(ValueError, match="role must be one of"):
        normalize_role("scheduler")

    settings = _production_settings()
    invalid_role = validate_runtime_configuration(
        settings, role="unknown", environment="production"
    )
    assert not invalid_role.valid
    assert any(issue.code == "invalid_role" for issue in invalid_role.errors)

    invalid_env = validate_runtime_configuration(settings, role="api", environment="qa")
    assert not invalid_env.valid
    assert any(issue.code == "invalid_environment" for issue in invalid_env.errors)


def test_validation_is_deterministic_and_redacts_secret_values():
    settings = _production_settings(
        database_url="postgresql+psycopg://ognivar:replace-with-password@db.example.com/ognivar"
    )
    first = validate_runtime_configuration(settings, role="api", environment="production")
    second = validate_runtime_configuration(settings, role="api", environment="production")
    assert first.to_dict() == second.to_dict()
    serialized = json.dumps(first.to_dict(), sort_keys=True)
    assert SECRET_DB_PASSWORD not in serialized
    assert "db.example.com" not in serialized
    assert SECRET_TOKEN not in serialized
    assert SECRET_MFA_KEY not in serialized


def test_sanitized_summary_excludes_secrets_hosts_urls_and_backup_details():
    settings = _production_settings()
    summary = build_sanitized_summary(
        settings,
        role="api",
        environment="production",
        backup_settings=BackupSettings(
            storage_backend="s3",
            s3_endpoint="https://s3.internal.example",
            s3_bucket="private-bucket-name",
            s3_access_key="synthetic-access-key",
            s3_secret_key="synthetic-secret-key",
            encryption_required=True,
            encryption_key=SECRET_BACKUP_KEY,
        ),
    )
    serialized = json.dumps(summary, sort_keys=True)
    assert summary["database"]["backend"] == "postgresql"
    assert summary["database"]["tls_mode"] == "verify-full"
    assert summary["secrets_configured"]["mfa_encryption_key"] is True
    assert summary["backup"]["storage_backend"] == "s3"
    assert summary["backup"]["s3_configured"] is True
    for forbidden in (
        SECRET_DB_PASSWORD,
        SECRET_MFA_KEY,
        SECRET_BACKUP_KEY,
        SECRET_TOKEN,
        "db.internal.example",
        "direct.internal.example",
        "s3.internal.example",
        "private-bucket-name",
        "synthetic-access-key",
        "synthetic-secret-key",
    ):
        assert forbidden not in serialized
    assert build_sanitized_summary(
        settings,
        role="api",
        environment="production",
        backup_settings=BackupSettings(),
    ) == build_sanitized_summary(
        settings,
        role="api",
        environment="production",
        backup_settings=BackupSettings(),
    )


def test_summary_handles_invalid_backup_environment_without_failing(monkeypatch):
    settings = _production_settings()
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "not-a-bool")
    summary = build_sanitized_summary(settings, role="api", environment="production")
    assert summary["backup"] is None


def test_runtime_config_cli_json_summary_and_exit_codes(monkeypatch, capsys):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "DATABASE_URL",
        f"postgresql+psycopg://ognivar:{SECRET_DB_PASSWORD}@db.internal.example:5432/ognivar"
        "?sslmode=require",
    )
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        f"postgresql://migrator:{SECRET_DB_PASSWORD}@direct.internal.example:5432/ognivar?sslmode=require",
    )
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_ENABLED", "false")
    monkeypatch.setenv("OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", "true")
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", SECRET_MFA_KEY)
    monkeypatch.setenv("OGNIVAR_METRICS_TOKEN", SECRET_TOKEN)

    code = runtime_config_main(
        ["--role", "api", "--environment", "production", "--summary", "--json"]
    )
    output = capsys.readouterr().out
    assert code == 0
    payload = json.loads(output)
    assert payload["valid"] is True
    assert payload["summary"]["database"]["backend"] == "postgresql"
    assert SECRET_DB_PASSWORD not in output
    assert SECRET_MFA_KEY not in output
    assert SECRET_TOKEN not in output
    assert "db.internal.example" not in output

    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://ognivar:replace-with-password@db.internal.example/ognivar"
        "?sslmode=require",
    )
    get_settings.cache_clear()
    capsys.readouterr()
    code = runtime_config_main(["--role", "api", "--environment", "production", "--json"])
    output = capsys.readouterr().out
    assert code == 1
    payload = json.loads(output)
    assert payload["valid"] is False
    assert any(issue["code"] == "placeholder_secret" for issue in payload["errors"])
    assert "replace-with-password" not in output


def test_runtime_config_invalid_database_url_is_reported_without_leaking_value(monkeypatch, capsys):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:secret-value@[invalid")
    get_settings.cache_clear()
    code = runtime_config_main(["--role", "api", "--environment", "production", "--json"])
    output = capsys.readouterr().out
    assert code == 1
    payload = json.loads(output)
    assert payload["valid"] is False
    assert any(issue["setting"] == "DATABASE_URL" for issue in payload["errors"])
    assert "secret-value" not in output
    assert "user:secret-value" not in output
