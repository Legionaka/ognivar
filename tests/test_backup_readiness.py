"""Tests for read-only backup and recovery readiness assessment."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from app import backup_readiness
from app.backup_crypto import generate_backup_encryption_key


def _backup_env(monkeypatch, tmp_path, *, schedule_enabled=False):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(exist_ok=True)
    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "local")
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(backup_dir))
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", generate_backup_encryption_key())
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "true")
    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "true" if schedule_enabled else "false")
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql+psycopg://migration_user:synthetic-mig-pass@db.example.internal:5432/ognivar"
        "?sslmode=verify-full",
    )
    return backup_dir


def _write_state(backup_dir, payload):
    state_dir = backup_dir / ".ognivar-backup-state"
    state_dir.mkdir(exist_ok=True)
    (state_dir / "state.json").write_text(json.dumps(payload), encoding="utf-8")


def test_config_only_reports_external_checks_not_verified_and_no_mutation(monkeypatch, tmp_path):
    backup_dir = _backup_env(monkeypatch, tmp_path)
    before = sorted(path.name for path in backup_dir.iterdir())
    report = backup_readiness.backup_readiness_report(
        environment="production", check_commands=False, check_storage_path=False
    )
    assert report["readiness"] == "NOT_VERIFIED"
    assert report["ready"] is False
    assert report["exit_code"] == 1
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.configuration"]["status"] == "PASS"
    assert checks["backup.encryption_key"]["status"] == "PASS"
    assert checks["backup.storage"]["status"] == "NOT_VERIFIED"
    assert checks["backup.commands"]["status"] == "NOT_VERIFIED"
    assert checks["backup.last_known_status"]["status"] == "NOT_VERIFIED"
    after = sorted(path.name for path in backup_dir.iterdir())
    assert after == before
    serialized = json.dumps(report, sort_keys=True)
    assert "synthetic-mig-pass" not in serialized
    assert "db.example.internal" not in serialized
    assert any("point-in-time" in limitation for limitation in report["limitations"])


def test_full_local_readiness_passes_with_encrypted_successful_state(monkeypatch, tmp_path):
    backup_dir = _backup_env(monkeypatch, tmp_path)
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    _write_state(
        backup_dir,
        {
            "status": "success",
            "last_success_at": (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            "last_attempt_at": (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
            "last_encrypted": True,
            "last_storage_backend": "local",
            "consecutive_failures": 0,
        },
    )
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = backup_readiness.backup_readiness_report(
        environment="production",
        check_commands=True,
        check_storage_path=True,
        now=now,
    )
    assert report["readiness"] == "READY"
    assert report["ready"] is True
    assert report["exit_code"] == 0
    assert report["last_known_status"]["status"] == "success"
    assert report["storage"]["path_exists"] is True
    assert report["storage"]["path_writable"] is True
    assert report["recovery_prerequisites"]["ready"] is True


def test_strict_missing_encryption_key_blocks(monkeypatch, tmp_path):
    _backup_env(monkeypatch, tmp_path)
    monkeypatch.delenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", "false")
    report = backup_readiness.backup_readiness_report(
        environment="production", check_commands=False, check_storage_path=False
    )
    assert report["readiness"] == "BLOCKED"
    assert report["ready"] is False
    assert report["exit_code"] == 1
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.encryption_key"]["status"] == "FAIL"


def test_missing_local_storage_path_and_commands_block(monkeypatch, tmp_path):
    backup_dir = _backup_env(monkeypatch, tmp_path)
    backup_dir.rmdir()
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (False, "not_found"),
    )
    report = backup_readiness.backup_readiness_report(
        environment="production", check_commands=True, check_storage_path=True
    )
    assert report["readiness"] == "BLOCKED"
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.storage"]["status"] == "FAIL"
    assert checks["backup.pg_dump"]["status"] == "FAIL"
    assert checks["backup.pg_restore"]["status"] == "FAIL"


def test_recorded_failure_blocks_and_stale_success_warns(monkeypatch, tmp_path):
    backup_dir = _backup_env(monkeypatch, tmp_path, schedule_enabled=True)
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    _write_state(
        backup_dir,
        {
            "status": "failure",
            "last_attempt_at": (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
            "last_failure_at": (now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
            "last_error_code": "backup_upload_failed",
            "consecutive_failures": 2,
        },
    )
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = backup_readiness.backup_readiness_report(environment="production", now=now)
    assert report["readiness"] == "BLOCKED"
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.last_known_status"]["status"] == "FAIL"
    assert report["last_known_status"]["last_error_code"] == "backup_upload_failed"

    _write_state(
        backup_dir,
        {
            "status": "success",
            "last_success_at": (now - timedelta(days=5)).isoformat().replace("+00:00", "Z"),
            "last_attempt_at": (now - timedelta(days=5)).isoformat().replace("+00:00", "Z"),
            "last_encrypted": True,
            "last_storage_backend": "local",
            "consecutive_failures": 0,
        },
    )
    report = backup_readiness.backup_readiness_report(environment="production", now=now)
    assert report["readiness"] == "READY_WITH_WARNINGS"
    assert report["ready"] is True
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.last_known_status"]["status"] == "WARN"
    assert report["last_known_status"]["stale"] is True


def test_unreadable_state_warns_without_crashing(monkeypatch, tmp_path):
    backup_dir = _backup_env(monkeypatch, tmp_path)
    state_dir = backup_dir / ".ognivar-backup-state"
    state_dir.mkdir()
    (state_dir / "state.json").write_text("{not-json", encoding="utf-8")
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = backup_readiness.backup_readiness_report(environment="production")
    assert report["readiness"] == "READY_WITH_WARNINGS"
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.last_known_status"]["status"] == "WARN"


def test_s3_storage_completeness_and_reachability_not_verified(monkeypatch, tmp_path):
    _backup_env(monkeypatch, tmp_path)
    monkeypatch.setenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "s3")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_BUCKET", "ognivar-synthetic-backups")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_REGION", "us-east-1")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_ACCESS_KEY", "synthetic-access-key")
    monkeypatch.setenv("OGNIVAR_BACKUP_S3_SECRET_KEY", "synthetic-secret-key")
    monkeypatch.setenv("OGNIVAR_BACKUP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(
        backup_readiness,
        "_configured_tool",
        lambda env_name, tool_name: (True, "configured_path_available"),
    )
    report = backup_readiness.backup_readiness_report(
        environment="production", check_commands=True, check_storage_path=True
    )
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["backup.storage"]["status"] == "PASS"
    assert checks["backup.storage_reachability"]["status"] == "NOT_VERIFIED"
    assert report["readiness"] == "NOT_VERIFIED"
    assert report["storage"]["reachability_verified"] is False
    serialized = json.dumps(report, sort_keys=True)
    assert "synthetic-access-key" not in serialized
    assert "synthetic-secret-key" not in serialized
    assert not (tmp_path / "state").exists()

    monkeypatch.delenv("OGNIVAR_BACKUP_S3_SECRET_KEY")
    report = backup_readiness.backup_readiness_report(
        environment="production", check_commands=False, check_storage_path=False
    )
    assert report["readiness"] == "BLOCKED"
    assert report["failure_count"] >= 1


def test_backup_readiness_cli_exit_codes(monkeypatch, tmp_path, capsys):
    _backup_env(monkeypatch, tmp_path)
    code = backup_readiness.main(["--environment", "production", "--config-only", "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["readiness"] == "NOT_VERIFIED"
    assert "synthetic-mig-pass" not in captured.out

    code = backup_readiness.main(["--environment", "qa"])
    assert code == 2
