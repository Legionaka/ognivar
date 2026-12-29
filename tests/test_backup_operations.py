from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import backup, recovery_validation
from app.backup import (
    BackupError,
    ToolInfo,
    _write_report_file,
    rehearse_backup,
    run_retention,
)
from app.backup_common import (
    EXIT_OK,
    EXIT_UNSAFE_TARGET,
    EXIT_VALIDATION_FAILED,
    EXIT_VERIFY_FAILED,
)
from app.backup_config import BackupSettings
from app.backup_crypto import BackupKeyRing, encrypt_backup_file, generate_backup_encryption_key
from app.backup_storage import (
    LocalBackupStorage,
    StorageEntry,
    manifest_name_for,
)

SYNTHETIC_URL = "postgresql+psycopg://ognivar:synthetic_ops_password@127.0.0.1:5432/ognivar_test"
BACKUP_ENV_VARS = (
    "OGNIVAR_BACKUP_STORAGE_BACKEND",
    "OGNIVAR_BACKUP_DIR",
    "OGNIVAR_BACKUP_S3_ENDPOINT",
    "OGNIVAR_BACKUP_S3_BUCKET",
    "OGNIVAR_BACKUP_S3_REGION",
    "OGNIVAR_BACKUP_S3_PREFIX",
    "OGNIVAR_BACKUP_S3_ACCESS_KEY",
    "OGNIVAR_BACKUP_S3_SECRET_KEY",
    "OGNIVAR_BACKUP_S3_SESSION_TOKEN",
    "OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS",
    "OGNIVAR_BACKUP_ENCRYPTION_REQUIRED",
    "OGNIVAR_BACKUP_ENCRYPTION_KEY",
    "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS",
    "OGNIVAR_BACKUP_SCHEDULE_ENABLED",
    "OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES",
    "OGNIVAR_BACKUP_SOURCE_ENV",
    "OGNIVAR_BACKUP_TIMEOUT_SECONDS",
    "OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST",
    "OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS",
    "OGNIVAR_BACKUP_RETENTION_APPLY",
    "OGNIVAR_BACKUP_STATE_DIR",
    "OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS",
)


def _clear_backup_env(monkeypatch) -> None:
    for name in BACKUP_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _base_manifest(name: str, artifact_bytes: bytes, created_at: str) -> dict:
    return {
        "manifest_format_version": 1,
        "tool_version": "7.8.0",
        "created_at": created_at,
        "postgresql_server_version": "17.6",
        "postgresql_server_major": 17,
        "backup_client_version": "18.4",
        "backup_client_major": 18,
        "archive_format": "pg_dump_custom",
        "artifact_file_name": name,
        "artifact_byte_size": len(artifact_bytes),
        "artifact_sha256": hashlib.sha256(artifact_bytes).hexdigest(),
        "source_database_identity_sha256": hashlib.sha256(b"synthetic-source").hexdigest(),
        "application_revision": "synthetic-revision",
        "alembic_revision": "0022_mfa_lifecycle_maintenance",
        "verification_status": "verified",
    }


def _write_plain_pair(
    directory: Path,
    *,
    name: str,
    created_at: str,
    payload: bytes = b"PGDMP synthetic archive payload",
) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    artifact = directory / name
    artifact.write_bytes(payload)
    manifest = _base_manifest(name, payload, created_at)
    manifest_path = directory / manifest_name_for(name)
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    return artifact, manifest_path


def _write_encrypted_pair(
    directory: Path,
    *,
    name: str,
    created_at: str,
    key_ring: BackupKeyRing,
    payload: bytes = b"PGDMP synthetic encrypted archive payload",
) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    plaintext = directory / f".{name}.plaintext"
    plaintext.write_bytes(payload)
    artifact = directory / name
    try:
        encrypted = encrypt_backup_file(plaintext, artifact, key_ring, chunk_size=4096)
    finally:
        plaintext.unlink(missing_ok=True)
    manifest = _base_manifest(name, artifact.read_bytes(), created_at)
    manifest.update(
        {
            "manifest_format_version": 2,
            "encryption_format": encrypted["encryption_format"],
            "encryption_cipher": encrypted["encryption_cipher"],
            "encryption_key_id": encrypted["encryption_key_id"],
            "encrypted_plaintext_byte_size": encrypted["encrypted_plaintext_byte_size"],
            "encrypted_plaintext_sha256": encrypted["encrypted_plaintext_sha256"],
        }
    )
    manifest_path = directory / manifest_name_for(name)
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    return artifact, manifest_path


def _fake_tools(monkeypatch) -> None:
    monkeypatch.setattr(
        backup,
        "_resolve_pg_tool",
        lambda name, override=None, timeout_seconds=10.0: ToolInfo(
            path=f"/fake/{name}", name=name, version="18.4", major=18
        ),
    )
    monkeypatch.setattr(backup, "_pg_restore_list", lambda *args, **kwargs: (True, None))


def _fake_restore_result(*, validation_valid: bool = True) -> dict:
    return {
        "status": "restored",
        "artifact_name": "ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        "target_env": "OGNIVAR_RESTORE_DATABASE_URL",
        "target_safety": {
            "mode": "isolated-rehearsal",
            "local_target": True,
            "isolated_target_confirmed": True,
        },
        "schema_compatibility": {
            "manifest_alembic_revision": "0022_mfa_lifecycle_maintenance",
            "current_application_head": "0022_mfa_lifecycle_maintenance",
            "matches_current_application_head": True,
            "accepted_mismatch": False,
            "migrations_applied": False,
        },
        "encryption": {"encrypted": False, "key_id": None},
        "restore_duration_seconds": 0.25,
        "total_elapsed_seconds": 0.5,
        "validation": {
            "valid": validation_valid,
            "database": {
                "valid": validation_valid,
                "revision_matches": validation_valid,
                "counts": {"organizations": 1},
            },
            "mfa": {"valid": True, "missing_key_credentials": 0},
            "worker": {"valid": True, "scheduled_backups": 0},
            "api": {"valid": True, "health_status": 200},
        },
    }


class _UnavailableStorage:
    backend_name = "local"

    def list_entries(self):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def read_manifest_bytes(self, _name):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def artifact_metadata(self, _name):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def delete_object(self, _name):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def verify_published(self, *args, **kwargs):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def local_artifact_path(self, _name):
        return None

    def download_manifest(self, _name, _destination):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")

    def download_artifact(self, _name, _destination):
        raise BackupError("backup_storage_unavailable", "simulated storage outage")


class _RemoteStorage:
    backend_name = "s3"

    def __init__(self, objects: dict[str, bytes]) -> None:
        self.objects = dict(objects)

    def list_entries(self):
        return [
            StorageEntry(
                name=name,
                is_regular_file=True,
                is_symlink=False,
                byte_size=len(payload),
            )
            for name, payload in self.objects.items()
        ]

    def read_manifest_bytes(self, name):
        return self.objects[name]

    def artifact_metadata(self, name):
        payload = self.objects[name]
        return {
            "byte_size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    def local_artifact_path(self, _name):
        return None

    def download_manifest(self, name, destination):
        destination.write_bytes(self.objects[name])

    def download_artifact(self, name, destination):
        destination.write_bytes(self.objects[name])

    def delete_object(self, name):
        self.objects.pop(name, None)


class _RevalidationChangedStorage(LocalBackupStorage):
    def verify_published(self, *args, **kwargs):
        return {"valid": False}


class _DeleteUnavailableStorage(LocalBackupStorage):
    def __init__(
        self,
        directory: Path,
        *,
        fail_manifest: bool = False,
        fail_artifact: bool = True,
    ) -> None:
        super().__init__(directory)
        self.fail_manifest = fail_manifest
        self.fail_artifact = fail_artifact

    def delete_object(self, name: str) -> None:
        if name.endswith(".manifest.json") and self.fail_manifest:
            raise BackupError("retention_delete_failed", "simulated manifest deletion failure")
        if name.endswith(".dump") and self.fail_artifact:
            raise BackupError("backup_storage_unavailable", "simulated storage outage")
        super().delete_object(name)


def test_encrypted_retention_preserves_unavailable_keys_and_writes_audit_records(tmp_path):
    ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    old_ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    assert ring is not None and old_ring is not None
    directory = tmp_path / "backups"
    state_dir = tmp_path / "state"
    _write_encrypted_pair(
        directory,
        name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2025-01-01T00:00:00Z",
        key_ring=old_ring,
    )
    old_plain, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20250102T000000Z-bbbbbbbbbbbb.dump",
        created_at="2025-01-02T00:00:00Z",
    )
    _write_encrypted_pair(
        directory,
        name="ognivar-backup-20250103T000000Z-cccccccccccc.dump",
        created_at="2025-01-03T00:00:00Z",
        key_ring=ring,
    )
    newest, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-dddddddddddd.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    settings = BackupSettings(
        backup_dir=str(directory),
        state_dir=str(state_dir),
        encryption_key=ring.current.key_bytes.hex(),
        retention_keep_newest=1,
        retention_min_age_hours=0,
    )
    now = datetime(2026, 6, 1, tzinfo=UTC)

    dry_run = run_retention(
        settings=settings,
        keep_newest=1,
        min_age_hours=0,
        now=now,
    )
    assert dry_run["dry_run"] is True
    assert dry_run["storage_backend"] == "local"
    assert dry_run["valid_backups"] == 3
    assert dry_run["preserved_key_unavailable"] == 1
    assert dry_run["preserved_invalid"] == 1
    assert dry_run["protected"][0] == {
        "artifact_name": newest.name,
        "reason": "newest_valid_backup",
    }
    assert sorted(dry_run["candidates"]) == sorted(
        [old_plain.name, "ognivar-backup-20250103T000000Z-cccccccccccc.dump"]
    )
    assert dry_run["audit_log_written"] is False
    assert (directory / "ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump").exists()
    assert not (state_dir / "retention-audit.jsonl").exists()

    applied = run_retention(
        settings=settings,
        apply=True,
        keep_newest=1,
        min_age_hours=0,
        now=now,
    )
    assert applied["applied"] is True
    assert sorted(applied["deleted_artifacts"]) == sorted(
        [old_plain.name, "ognivar-backup-20250103T000000Z-cccccccccccc.dump"]
    )
    assert applied["preserved_key_unavailable"] == 1
    assert (directory / "ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump").exists()
    assert newest.exists()
    assert applied["audit_log_written"] is True
    audit_path = state_dir / "retention-audit.jsonl"
    records = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(records) == 2
    for record in records:
        assert record["outcome"] == "deleted"
        assert record["reason"] == "expired_by_retention_policy"
        assert record["storage_backend"] == "local"
        assert record["deleted_at"]
        assert set(record) >= {
            "artifact_name",
            "manifest_name",
            "created_at",
            "deleted_at",
            "artifact_sha256",
            "artifact_byte_size",
            "reason",
            "outcome",
        }
    assert ring.current.key_bytes.hex() not in audit_path.read_text(encoding="utf-8")
    if os.name != "nt":
        assert audit_path.stat().st_mode & 0o777 == 0o600
    assert "preserved_key_unavailable" in json.dumps(applied)


def test_retention_without_any_key_preserves_all_encrypted_artifacts(tmp_path):
    ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    assert ring is not None
    directory = tmp_path / "backups"
    for index in range(2):
        _write_encrypted_pair(
            directory,
            name=f"ognivar-backup-2025010{index + 1}T000000Z-aaaaaaaaaaa{index}.dump",
            created_at=f"2025-01-0{index + 1}T00:00:00Z",
            key_ring=ring,
        )
    result = run_retention(
        backup_dir=directory,
        apply=True,
        keep_newest=1,
        min_age_hours=0,
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert result["deleted_artifacts"] == []
    assert result["valid_backups"] == 0
    assert result["preserved_key_unavailable"] == 2
    assert len(list(directory.glob("*.dump"))) == 2


def test_retention_storage_unavailability_and_revalidation_safety(tmp_path):
    directory = tmp_path / "backups"
    old, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2025-01-01T00:00:00Z",
    )
    _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    with pytest.raises(BackupError) as exc_info:
        run_retention(storage=_UnavailableStorage())
    assert exc_info.value.code == "backup_storage_unavailable"

    with pytest.raises(BackupError) as exc_info:
        run_retention(
            storage=_DeleteUnavailableStorage(directory),
            apply=True,
            keep_newest=1,
            min_age_hours=0,
            now=datetime(2026, 6, 1, tzinfo=UTC),
        )
    assert exc_info.value.code == "retention_failed"
    assert exc_info.value.details["deletion_records"][0]["outcome"] == "failed"
    assert old.exists()

    changed = _RevalidationChangedStorage(directory)
    result = run_retention(
        storage=changed,
        apply=False,
        keep_newest=1,
        min_age_hours=0,
        now=datetime(2026, 6, 1, tzinfo=UTC),
    )
    assert result["candidates"] == [old.name]
    changed_result = None
    try:
        changed_result = run_retention(
            storage=changed,
            apply=True,
            keep_newest=1,
            min_age_hours=0,
            now=datetime(2026, 6, 1, tzinfo=UTC),
        )
    except BackupError as exc:
        assert exc.code == "retention_failed"
        changed_result = exc.details
    assert changed_result["deleted_artifacts"] == []
    assert changed_result["protected"][-1] == {
        "artifact_name": old.name,
        "reason": "changed_before_delete",
    }
    assert old.exists()


def test_retention_partial_manifest_failure_records_partial_outcome(tmp_path):
    directory = tmp_path / "backups"
    old, manifest = _write_plain_pair(
        directory,
        name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2025-01-01T00:00:00Z",
    )
    _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    storage = _DeleteUnavailableStorage(directory, fail_manifest=True, fail_artifact=False)
    with pytest.raises(BackupError) as exc_info:
        run_retention(
            storage=storage,
            apply=True,
            keep_newest=1,
            min_age_hours=0,
            now=datetime(2026, 6, 1, tzinfo=UTC),
        )
    assert exc_info.value.code == "retention_failed"
    record = exc_info.value.details["deletion_records"][0]
    assert record["outcome"] == "partial"
    assert record["error_code"] == "retention_delete_failed"
    assert not old.exists()
    assert manifest.exists()


def test_retention_does_not_delete_backups_created_during_the_run(tmp_path):
    directory = tmp_path / "backups"
    _write_plain_pair(
        directory,
        name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2025-01-01T00:00:00Z",
    )
    newest, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    added_during_listing: dict[str, Path] = {}

    class AddingStorage(LocalBackupStorage):
        def list_entries(self):
            entries = super().list_entries()
            if not added_during_listing:
                added_during_listing["pair"] = _write_plain_pair(
                    directory,
                    name="ognivar-backup-20260102T000000Z-cccccccccccc.dump",
                    created_at="2026-01-02T00:00:00Z",
                )[0]
            return entries

    result = run_retention(
        storage=AddingStorage(directory),
        apply=True,
        keep_newest=1,
        min_age_hours=0,
        now=datetime(2026, 6, 1, tzinfo=UTC),
    )
    concurrent = added_during_listing["pair"]
    assert concurrent.exists()
    assert (directory / manifest_name_for(concurrent.name)).exists()
    assert newest.exists()
    assert result["deleted_artifacts"] == ["ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump"]


def test_retention_preserves_backup_when_manifest_or_content_changes_before_delete(tmp_path):
    directory = tmp_path / "backups"
    old, old_manifest = _write_plain_pair(
        directory,
        name="ognivar-backup-20250101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2025-01-01T00:00:00Z",
    )
    _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-01T00:00:00Z",
    )

    class ManifestRewritingStorage(LocalBackupStorage):
        def verify_published(self, *args, **kwargs):
            original = old_manifest.read_text(encoding="utf-8")
            old_manifest.write_text(
                original.replace('"tool_version":"7.8.0"', '"tool_version":"7.8.1"'),
                encoding="utf-8",
            )
            return super().verify_published(*args, **kwargs)

    with pytest.raises(BackupError) as exc_info:
        run_retention(
            storage=ManifestRewritingStorage(directory),
            apply=True,
            keep_newest=1,
            min_age_hours=0,
            now=datetime(2026, 6, 1, tzinfo=UTC),
        )
    assert exc_info.value.code == "retention_failed"
    assert exc_info.value.details["errors"][-1]["code"] == "retention_object_changed"
    assert exc_info.value.details["protected"][-1] == {
        "artifact_name": old.name,
        "reason": "changed_before_delete",
    }
    assert old.exists()
    assert old_manifest.exists()

    content_dir = tmp_path / "content-backups"
    corruptible, corruptible_manifest = _write_plain_pair(
        content_dir,
        name="ognivar-backup-20250101T000000Z-cccccccccccc.dump",
        created_at="2025-01-01T00:00:00Z",
    )
    _write_plain_pair(
        content_dir,
        name="ognivar-backup-20260101T000000Z-dddddddddddd.dump",
        created_at="2026-01-01T00:00:00Z",
    )

    class ArtifactRewritingStorage(LocalBackupStorage):
        def verify_published(self, *args, **kwargs):
            payload = bytearray(corruptible.read_bytes())
            payload[0] ^= 0xFF
            corruptible.write_bytes(bytes(payload))
            return super().verify_published(*args, **kwargs)

    with pytest.raises(BackupError) as exc_info:
        run_retention(
            storage=ArtifactRewritingStorage(content_dir),
            apply=True,
            keep_newest=1,
            min_age_hours=0,
            now=datetime(2026, 6, 1, tzinfo=UTC),
        )
    assert exc_info.value.code == "retention_failed"
    assert exc_info.value.details["errors"][-1]["code"] == "retention_object_changed"
    assert exc_info.value.details["protected"][-1] == {
        "artifact_name": corruptible.name,
        "reason": "changed_before_delete",
    }
    assert corruptible.exists()
    assert corruptible_manifest.exists()


def test_backup_selection_propagates_storage_errors_and_sorts_utc_timestamps(tmp_path):
    directory = tmp_path / "backups"
    _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T010000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T01:00:00+05:00",
    )
    later_utc, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    settings = BackupSettings(backup_dir=str(directory))
    assert (
        backup._select_latest_eligible_backup(LocalBackupStorage(directory), settings, None)
        == later_utc.name
    )

    class FailingStorage(LocalBackupStorage):
        def __init__(self, path: Path, *, code: str, fail_manifest: bool) -> None:
            super().__init__(path)
            self.code = code
            self.fail_manifest = fail_manifest

        def read_manifest_bytes(self, name):
            if self.fail_manifest:
                raise BackupError(self.code, "simulated storage failure")
            return super().read_manifest_bytes(name)

        def artifact_metadata(self, name):
            if not self.fail_manifest:
                raise BackupError(self.code, "simulated storage failure")
            return super().artifact_metadata(name)

    for code in ("backup_storage_unavailable", "backup_storage_access_denied"):
        with pytest.raises(BackupError) as exc_info:
            backup._select_latest_eligible_backup(
                FailingStorage(directory, code=code, fail_manifest=True), settings, None
            )
        assert exc_info.value.code == code
        with pytest.raises(BackupError) as exc_info:
            backup._select_latest_eligible_backup(
                FailingStorage(directory, code=code, fail_manifest=False), settings, None
            )
        assert exc_info.value.code == code


def test_rehearsal_success_report_fields_and_report_file_are_safe(tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    directory = tmp_path / "backups"
    artifact, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    monkeypatch.setattr(backup, "restore_backup", lambda **kwargs: _fake_restore_result())
    report_path = tmp_path / "reports" / "rehearsal.json"
    report_path.parent.mkdir()
    settings = BackupSettings(backup_dir=str(directory))

    report = rehearse_backup(
        artifact_path=artifact,
        report_path=report_path,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=settings,
    )
    assert report["status"] == "passed"
    assert report["final_status"] == "rehearsal_passed"
    assert report["rehearsal_classification"] == "isolated_rehearsal_not_production_recovery"
    assert report["production_recovery_performed"] is False
    assert report["production_recovery_verified"] is False
    assert report["backup_identifier"] == artifact.name
    assert report["backup_creation_timestamp"] == "2026-01-01T00:00:00Z"
    assert report["verification_result"]["valid"] is True
    assert report["encryption_verification_result"]["required"] is False
    assert report["encryption_verification_result"]["valid"] is True
    assert report["restore_result"]["status"] == "restored"
    assert report["database_consistency_result"]["status"] == "passed"
    assert report["app_recovery_checks"]["valid"] is True
    assert report["app_recovery_checks"]["sections"]["worker"]["scheduled_backups"] == 0
    assert report["target_scope"] == "local_isolated_target"
    assert report["total_recovery_duration_seconds"] >= 0
    assert report["errors"] == []
    assert report["exit_code"] == EXIT_OK
    stored = json.loads(report_path.read_text(encoding="utf-8"))
    assert stored == report
    if os.name != "nt":
        assert report_path.stat().st_mode & 0o777 == 0o600


def test_rehearsal_corrupt_artifact_missing_key_and_tamper_are_reported(tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    artifact, _ = _write_plain_pair(
        tmp_path,
        name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    artifact.write_bytes(b"corrupted archive bytes")
    restore_called = []
    monkeypatch.setattr(
        backup,
        "restore_backup",
        lambda **kwargs: restore_called.append(kwargs) or _fake_restore_result(),
    )
    report = rehearse_backup(
        artifact_path=artifact,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=BackupSettings(backup_dir=str(tmp_path)),
    )
    assert report["status"] == "failed"
    assert report["final_status"] == "rehearsal_failed"
    assert report["verification_result"]["valid"] is False
    assert report["restore_result"] == {
        "status": "not_attempted",
        "reason": "verification_failed",
    }
    assert report["errors"][0]["code"] == "verification_failed"
    assert report["exit_code"] == EXIT_VERIFY_FAILED
    assert restore_called == []

    ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    assert ring is not None
    encrypted_dir = tmp_path / "encrypted"
    encrypted, _ = _write_encrypted_pair(
        encrypted_dir,
        name="ognivar-backup-20260102T000000Z-bbbbbbbbbbbb.dump",
        created_at="2026-01-02T00:00:00Z",
        key_ring=ring,
    )
    missing_key = rehearse_backup(
        artifact_path=encrypted,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=BackupSettings(backup_dir=str(encrypted_dir)),
    )
    assert missing_key["status"] == "failed"
    assert missing_key["verification_result"]["valid"] is False
    assert missing_key["encryption_verification_result"]["required"] is True
    assert missing_key["encryption_verification_result"]["valid"] is False
    assert missing_key["encryption_verification_result"]["key_available"] is False
    assert missing_key["exit_code"] == EXIT_VERIFY_FAILED
    assert restore_called == []

    wrong_ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    encrypted.write_bytes(encrypted.read_bytes()[:100] + b"\x00" + encrypted.read_bytes()[101:])
    tampered = rehearse_backup(
        artifact_path=encrypted,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=BackupSettings(backup_dir=str(encrypted_dir)),
        key_ring=wrong_ring,
    )
    assert tampered["verification_result"]["valid"] is False
    assert tampered["encryption_verification_result"]["valid"] is False
    assert tampered["exit_code"] == EXIT_VERIFY_FAILED

    valid_tampered = rehearse_backup(
        artifact_path=encrypted,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=BackupSettings(backup_dir=str(encrypted_dir)),
        key_ring=ring,
    )
    assert valid_tampered["verification_result"]["valid"] is False
    assert valid_tampered["exit_code"] == EXIT_VERIFY_FAILED


def test_rehearsal_restore_guard_and_validation_failures_are_clear(tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    artifact, _ = _write_plain_pair(
        tmp_path,
        name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    settings = BackupSettings(backup_dir=str(tmp_path))

    def guard_failure(**kwargs):
        raise BackupError(
            "schema_revision_mismatch",
            "schema mismatch requires explicit acknowledgement",
            exit_code=EXIT_UNSAFE_TARGET,
        )

    monkeypatch.setattr(backup, "restore_backup", guard_failure)
    guarded = rehearse_backup(
        artifact_path=artifact,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=False,
        settings=settings,
    )
    assert guarded["status"] == "failed"
    assert guarded["restore_result"]["status"] == "failed"
    assert guarded["restore_result"]["error"]["code"] == "schema_revision_mismatch"
    assert guarded["exit_code"] == EXIT_UNSAFE_TARGET
    assert guarded["target_scope"] is None

    monkeypatch.setattr(
        backup,
        "restore_backup",
        lambda **kwargs: _fake_restore_result(validation_valid=False),
    )
    invalid = rehearse_backup(
        artifact_path=artifact,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=settings,
    )
    assert invalid["status"] == "failed"
    assert invalid["final_status"] == "rehearsal_failed"
    assert invalid["database_consistency_result"]["status"] == "failed"
    assert invalid["app_recovery_checks"]["valid"] is False
    assert invalid["errors"][-1]["code"] == "app_recovery_checks_failed"
    assert invalid["exit_code"] == EXIT_VALIDATION_FAILED


def test_rehearsal_remote_materialization_cleanup_and_storage_failure(tmp_path, monkeypatch):
    _fake_tools(monkeypatch)
    plaintext = b"PGDMP synthetic remote archive payload"
    name = "ognivar-backup-20260103T000000Z-cccccccccccc.dump"
    manifest = _base_manifest(name, plaintext, "2026-01-03T00:00:00Z")
    storage = _RemoteStorage(
        {
            name: plaintext,
            manifest_name_for(name): json.dumps(manifest).encode("utf-8"),
        }
    )
    temporary_directories: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def recording_mkdtemp(*args, **kwargs):
        path = Path(real_mkdtemp(*args, **kwargs))
        temporary_directories.append(path)
        return str(path)

    monkeypatch.setattr(backup.tempfile, "mkdtemp", recording_mkdtemp)
    monkeypatch.setattr(backup, "restore_backup", lambda **kwargs: _fake_restore_result())
    settings = BackupSettings(backup_dir=str(tmp_path / "unused"))
    report = rehearse_backup(
        select_latest=True,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=settings,
        storage=storage,
    )
    assert report["status"] == "passed"
    assert report["backup_identifier"] == name
    assert temporary_directories
    assert all(not path.exists() for path in temporary_directories)

    temporary_directories.clear()
    failed = rehearse_backup(
        select_latest=True,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=settings,
        storage=_UnavailableStorage(),
    )
    assert failed["status"] == "failed"
    assert failed["errors"][0]["code"] == "backup_storage_unavailable"
    assert temporary_directories == []

    download_dirs: list[Path] = []

    class FailingDownloadStorage(_RemoteStorage):
        def download_artifact(self, object_name, destination):
            download_dirs.append(destination.parent)
            raise BackupError("backup_storage_unavailable", "simulated download failure")

    failed_download = rehearse_backup(
        artifact_name=name,
        target_env="OGNIVAR_RESTORE_DATABASE_URL",
        mode="isolated-rehearsal",
        confirm_isolated_target=True,
        settings=settings,
        storage=FailingDownloadStorage(storage.objects),
    )
    assert failed_download["status"] == "failed"
    assert failed_download["errors"][0]["code"] == "backup_storage_unavailable"
    assert download_dirs and all(not path.exists() for path in download_dirs)


def test_rehearsal_report_file_rejects_unsafe_paths(tmp_path):
    report = {"status": "failed"}
    with pytest.raises(BackupError) as exc_info:
        _write_report_file(tmp_path / "missing" / "report.json", report)
    assert exc_info.value.code == "rehearsal_report_write_failed"
    directory_target = tmp_path / "directory-report"
    directory_target.mkdir()
    with pytest.raises(BackupError) as exc_info:
        _write_report_file(directory_target, report)
    assert exc_info.value.code == "rehearsal_report_write_failed"
    target = tmp_path / "report.json"
    link = tmp_path / "link.json"
    target.write_text("existing", encoding="utf-8")
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Symlinks are not available in this environment.")
    with pytest.raises(BackupError) as exc_info:
        _write_report_file(link, report)
    assert exc_info.value.code == "rehearsal_report_write_failed"
    assert target.read_text(encoding="utf-8") == "existing"


def test_cli_rehearse_emits_clean_json_and_report(tmp_path, monkeypatch, capsys):
    _clear_backup_env(monkeypatch)
    _fake_tools(monkeypatch)
    directory = tmp_path / "backups"
    artifact, _ = _write_plain_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T00:00:00Z",
    )
    report_path = tmp_path / "report.json"
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(directory))
    monkeypatch.setattr(backup, "restore_backup", lambda **kwargs: _fake_restore_result())
    exit_code = backup.main(
        [
            "rehearse",
            "--artifact",
            str(artifact),
            "--report-file",
            str(report_path),
            "--target-env",
            "OGNIVAR_RESTORE_DATABASE_URL",
            "--mode",
            "isolated-rehearsal",
            "--confirm-isolated-target",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == EXIT_OK
    payload = json.loads(captured.out.strip())
    assert payload["status"] == "passed"
    assert payload["production_recovery_verified"] is False
    assert json.loads(report_path.read_text(encoding="utf-8"))["status"] == "passed"
    assert captured.err == ""


def test_cli_verify_and_rehearse_remote_materialization_cleanup(tmp_path, monkeypatch, capsys):
    _clear_backup_env(monkeypatch)
    _fake_tools(monkeypatch)
    plaintext = b"PGDMP synthetic remote archive payload"
    name = "ognivar-backup-20260104T000000Z-dddddddddddd.dump"
    manifest = _base_manifest(name, plaintext, "2026-01-04T00:00:00Z")
    storage = _RemoteStorage(
        {
            name: plaintext,
            manifest_name_for(name): json.dumps(manifest).encode("utf-8"),
        }
    )
    monkeypatch.setattr(backup, "build_backup_storage", lambda settings: storage)
    monkeypatch.setattr(backup, "restore_backup", lambda **kwargs: _fake_restore_result())
    temporary_directories: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def recording_mkdtemp(*args, **kwargs):
        path = Path(real_mkdtemp(*args, **kwargs))
        temporary_directories.append(path)
        return str(path)

    monkeypatch.setattr(backup.tempfile, "mkdtemp", recording_mkdtemp)
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(tmp_path / "backups"))

    verify_exit = backup.main(["verify", "--artifact-name", name])
    assert verify_exit == EXIT_OK
    verify_payload = json.loads(capsys.readouterr().out.strip())
    assert verify_payload["valid"] is True
    assert verify_payload["artifact_name"] == name
    assert temporary_directories and all(not path.exists() for path in temporary_directories)

    temporary_directories.clear()
    rehearse_exit = backup.main(
        [
            "rehearse",
            "--artifact-name",
            name,
            "--target-env",
            "OGNIVAR_RESTORE_DATABASE_URL",
            "--mode",
            "isolated-rehearsal",
            "--confirm-isolated-target",
        ]
    )
    assert rehearse_exit == EXIT_OK
    rehearse_payload = json.loads(capsys.readouterr().out.strip())
    assert rehearse_payload["backup_identifier"] == name
    assert temporary_directories and all(not path.exists() for path in temporary_directories)


def test_cli_missing_encryption_key_fails_without_leaking_key_material(
    tmp_path, monkeypatch, capsys
):
    _clear_backup_env(monkeypatch)
    _fake_tools(monkeypatch)
    ring = BackupKeyRing.from_values(generate_backup_encryption_key())
    assert ring is not None
    directory = tmp_path / "backups"
    artifact, _ = _write_encrypted_pair(
        directory,
        name="ognivar-backup-20260101T000000Z-aaaaaaaaaaaa.dump",
        created_at="2026-01-01T00:00:00Z",
        key_ring=ring,
    )
    wrong_key = generate_backup_encryption_key()
    monkeypatch.setenv("OGNIVAR_BACKUP_DIR", str(directory))
    monkeypatch.setenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", wrong_key)
    exit_code = backup.main(["verify", "--artifact", str(artifact)])
    captured = capsys.readouterr()
    assert exit_code == EXIT_VERIFY_FAILED
    payload = json.loads(captured.out.strip())
    assert payload["valid"] is False
    assert any(error["code"] == "backup_encryption_key_unavailable" for error in payload["errors"])
    assert wrong_key not in captured.out + captured.err
    assert ring.current.key_bytes.hex() not in captured.out + captured.err


def test_worker_recovery_smoke_disables_backup_scheduling(monkeypatch):
    captured_kwargs: dict = {}

    def fake_run_once(session_factory, **kwargs):
        captured_kwargs.update(kwargs)
        return SimpleNamespace(
            scheduled_checks=0,
            processed_check_jobs=0,
            processed_notifications=0,
            processed_email_notifications=0,
            processed_escalations=0,
            evaluated_slo_alert_policies=0,
            scheduled_backups=0,
            pruned_mfa_challenges=0,
            pruned_mfa_pending_enrollments=0,
            elapsed_seconds=0.01,
        )

    monkeypatch.setenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "true")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", SYNTHETIC_URL)
    monkeypatch.setattr("app.worker.run_once", fake_run_once)
    report = recovery_validation.validate_worker_recovery(  # type: ignore[arg-type]
        None,
        max_runtime_seconds=1.0,
    )
    assert report["valid"] is True
    assert report["scheduled_backups"] == 0
    assert captured_kwargs["enable_backup_scheduling"] is False
    assert captured_kwargs["max_check_jobs"] == 0
