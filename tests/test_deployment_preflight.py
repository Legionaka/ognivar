"""Tests for orchestrated deployment preflight modes and safety invariants."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from app import backup_readiness, deployment_preflight
from app.backup_crypto import generate_backup_encryption_key
from app.config import get_settings


def _production_env(monkeypatch, tmp_path):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    state_dir = backup_dir / ".ognivar-backup-state"
    state_dir.mkdir()
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    (state_dir / "state.json").write_text(
        json.dumps(
            {
                "status": "success",
                "last_success_at": now,
                "last_attempt_at": now,
                "last_encrypted": True,
                "last_storage_backend": "local",
                "consecutive_failures": 0,
            }
        ),
        encoding="utf-8",
    )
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
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(backup_dir))
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", generate_backup_encryption_key())
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "false")
    monkeypatch.delenv("OGNIVAR_BACKUP_S3_ACCESS_KEY", raising=False)
    monkeypatch.delenv("OGNIVAR_BACKUP_S3_SECRET_KEY", raising=False)
    get_settings.cache_clear()


def _fake_connection_pass(*args, **kwargs):
    schema = kwargs.get("check_schema", True)
    return {
        "mode": "connectivity",
        "valid": True,
        "exit_code": 0,
        "checks": [],
        "connection": {"status": "PASS", "reason": "read_only_connection_ok", "latency_ms": 4.2},
        "schema": (
            {
                "status": "current",
                "schema_compatible": True,
                "current_revisions": ["0022_mfa_lifecycle_maintenance"],
                "repository_heads": ["0022_mfa_lifecycle_maintenance"],
            }
            if schema
            else {"status": "not_checked", "schema_compatible": None}
        ),
        "mutations_performed": False,
    }


def test_config_only_reports_not_verified_for_external_checks(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)

    def _must_not_connect(*args, **kwargs):
        raise AssertionError("config-only preflight must not connect to the database")

    monkeypatch.setattr(deployment_preflight, "connectivity_preflight", _must_not_connect)
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="config-only",
    )
    assert report["overall_result"] == "NOT_VERIFIED"
    assert report["exit_code"] == 3
    assert report["fully_verified"] is False
    assert report["passed"] is False
    assert report["mutations_performed"] is False
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "NOT_VERIFIED"
    assert checks["database.schema"]["status"] == "NOT_VERIFIED"
    assert checks["backup.readiness"]["status"] == "NOT_VERIFIED"
    assert report["database_connection"] == {
        "status": "not_performed",
        "reason": "database checks not requested",
    }
    serialized = json.dumps(report, sort_keys=True)
    assert "synthetic-api-pass" not in serialized
    assert "synthetic-mig-pass" not in serialized
    assert "db.example.internal" not in serialized
    assert "synthetic-mfa-key" not in serialized


def test_full_local_staging_passes_with_authorized_mocked_checks(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setattr(deployment_preflight, "connectivity_preflight", _fake_connection_pass)
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="full-local-staging",
        check_database=True,
    )
    assert report["overall_result"] == "PASS", [
        check for check in report["checks"] if check["status"] != "PASS"
    ]
    assert report["exit_code"] == 0
    assert report["fully_verified"] is True
    assert report["failure_count"] == 0
    assert report["skipped_or_not_verified_count"] == 0
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "PASS"
    assert checks["database.schema"]["status"] == "PASS"
    assert report["backup_readiness"]["readiness"] == "READY"
    assert report["deployment_manifest_digest"]
    assert report["mutations_performed"] is False


def test_full_mode_without_explicit_database_authorization_is_not_verified(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)

    def _must_not_connect(*args, **kwargs):
        raise AssertionError("full mode without flags must not connect")

    monkeypatch.setattr(deployment_preflight, "connectivity_preflight", _must_not_connect)
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="full-local-staging",
    )
    assert report["overall_result"] == "NOT_VERIFIED"
    assert report["exit_code"] == 3
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "SKIPPED"
    assert checks["database.schema"]["status"] == "SKIPPED"


def test_invalid_production_configuration_fails(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("OGNIVAR_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./prod.db")
    get_settings.cache_clear()
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="config-only",
    )
    assert report["overall_result"] == "FAIL"
    assert report["exit_code"] == 1
    failing = [check for check in report["checks"] if check["status"] == "FAIL"]
    ids = {check["id"] for check in failing}
    assert any("debug_logging_in_production" in check_id for check_id in ids)
    assert any("non_postgresql_in_production" in check_id for check_id in ids)


def test_expected_identity_mismatch_and_manifest_mismatch_fail(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="config-only",
        expected_version="9.9.9",
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.expected_identity"]["status"] == "FAIL"
    assert report["overall_result"] == "FAIL"

    built = report["deployment_manifest"]
    mismatch = json.loads(json.dumps(built))
    mismatch["release"]["release_id"] = "0.3.0-other"
    mismatch["environment"] = "staging"
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="config-only",
        manifest=mismatch,
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["manifest.supplied_valid"]["status"] == "PASS"
    assert checks["manifest.matches_runtime"]["status"] == "FAIL"
    assert "release_id" in checks["manifest.matches_runtime"]["reason"]
    assert "environment" in checks["manifest.matches_runtime"]["reason"]
    assert report["overall_result"] == "FAIL"


def test_database_failure_and_schema_failure_fail(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setattr(
        deployment_preflight,
        "connectivity_preflight",
        lambda *args, **kwargs: {
            "connection": {
                "status": "FAIL",
                "reason": "database_connection_failed",
                "error_type": "OperationalError",
            },
            "schema": {"status": "not_checked"},
            "exit_code": 13,
            "checks": [],
        },
    )
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="full-local-staging",
        check_database=True,
        check_backup=True,
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "FAIL"
    reason = checks["database.connectivity"]["reason"]
    assert reason == "database_connection_failed:OperationalError"
    assert report["overall_result"] == "FAIL"

    monkeypatch.setattr(
        deployment_preflight,
        "connectivity_preflight",
        lambda *args, **kwargs: {
            "connection": {"status": "PASS", "latency_ms": 2.0},
            "schema": {
                "status": "upgrade_required",
                "exit_code": 10,
                "schema_compatible": False,
            },
            "exit_code": 10,
            "checks": [],
        },
    )
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="full-local-staging",
        check_database=True,
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.schema"]["status"] == "FAIL"
    assert "upgrade_required" in checks["database.schema"]["reason"]
    assert report["overall_result"] == "FAIL"


def test_skip_schema_marks_schema_skipped(monkeypatch, tmp_path):
    _production_env(monkeypatch, tmp_path)
    monkeypatch.setattr(
        deployment_preflight,
        "connectivity_preflight",
        lambda *args, **kwargs: {
            "connection": {"status": "PASS", "latency_ms": 2.0},
            "schema": {"status": "not_checked", "schema_compatible": None},
            "exit_code": 0,
            "checks": [],
        },
    )
    report = deployment_preflight.run_deployment_preflight(
        settings=get_settings(),
        role="api",
        environment="production",
        mode="config-only",
        check_database=True,
        skip_schema=True,
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["database.connectivity"]["status"] == "PASS"
    assert checks["database.schema"]["status"] == "SKIPPED"
    assert report["overall_result"] == "NOT_VERIFIED"


def test_deployment_preflight_cli_exit_codes_and_sanitized_output(monkeypatch, tmp_path, capsys):
    _production_env(monkeypatch, tmp_path)
    code = deployment_preflight.main(
        ["--role", "api", "--environment", "production", "--mode", "config-only", "--json"]
    )
    captured = capsys.readouterr()
    assert code == 3
    payload = json.loads(captured.out)
    assert payload["overall_result"] == "NOT_VERIFIED"
    assert "synthetic-api-pass" not in captured.out

    import pytest

    with pytest.raises(SystemExit) as exc_info:
        deployment_preflight.main(["--role", "api", "--mode", "invalid"])
    assert exc_info.value.code == 2
