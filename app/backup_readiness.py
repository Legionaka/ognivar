"""Read-only backup and recovery readiness assessment without touching live storage."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from app.backup_common import BackupError
from app.backup_config import BackupSettings, load_backup_settings, validate_backup_settings
from app.runtime_config import normalize_environment

READINESS_SCHEMA_VERSION = "1.0"
STRICT_ENVIRONMENTS = {"production", "staging"}
_PG_DUMP_ENV = "OGNIVAR_PG_DUMP"
_PG_RESTORE_ENV = "OGNIVAR_PG_RESTORE"


def _check(check_id: str, status: str, reason: str, remediation: str = "") -> dict[str, object]:
    return {
        "id": check_id,
        "status": status,
        "reason": reason,
        "remediation": remediation,
    }


def _configured_tool(env_name: str, tool_name: str) -> tuple[bool, str]:
    override = os.getenv(env_name, "").strip()
    if override:
        candidate = Path(override)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return True, "configured_path_available"
        return False, "configured_path_unavailable"
    found = shutil.which(tool_name)
    if found:
        return True, "path_available"
    return False, "not_found"


def _sanitized_config(settings: BackupSettings) -> dict[str, object]:
    return {
        **settings.without_secrets(),
        "source_env_name": settings.source_env,
        "state_directory_configured": bool(settings.state_dir),
        "create_timeout_seconds": settings.create_timeout_seconds,
        "s3_timeout_seconds": settings.s3_timeout_seconds,
        "alert_cooldown_seconds": settings.alert_cooldown_seconds,
    }


def _read_last_known_status(settings: BackupSettings, *, now: datetime | None) -> dict[str, object]:
    state_file = settings.state_file
    payload: dict[str, object] = {
        "state_file_present": False,
        "state_file_safe": True,
        "status": "unknown",
        "last_attempt_at": None,
        "last_success_at": None,
        "last_failure_at": None,
        "consecutive_failures": None,
        "last_error_code": None,
        "last_encrypted": None,
        "last_storage_backend": None,
        "stale": None,
    }
    if state_file.is_symlink():
        payload["state_file_safe"] = False
        payload["status"] = "unsafe_state_file"
        return payload
    if not state_file.exists():
        return payload
    if not state_file.is_file():
        payload["state_file_safe"] = False
        payload["status"] = "invalid_state_path"
        return payload
    payload["state_file_present"] = True
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        payload["status"] = "unreadable"
        return payload
    if not isinstance(raw, dict):
        payload["status"] = "invalid"
        return payload
    status = raw.get("status")
    payload["status"] = status if isinstance(status, str) else "unknown"
    for key in ("last_attempt_at", "last_success_at", "last_failure_at"):
        value = raw.get(key)
        payload[key] = value if isinstance(value, str) else None
    consecutive = raw.get("consecutive_failures")
    payload["consecutive_failures"] = (
        consecutive if isinstance(consecutive, int) and not isinstance(consecutive, bool) else None
    )
    error_code = raw.get("last_error_code")
    payload["last_error_code"] = error_code if isinstance(error_code, str) else None
    encrypted = raw.get("last_encrypted")
    payload["last_encrypted"] = encrypted if isinstance(encrypted, bool) else None
    backend = raw.get("last_storage_backend")
    payload["last_storage_backend"] = backend if isinstance(backend, str) else None
    if settings.schedule_enabled and payload["last_success_at"]:
        try:
            success_at = datetime.fromisoformat(
                str(payload["last_success_at"]).replace("Z", "+00:00")
            )
            if success_at.tzinfo is None:
                success_at = success_at.replace(tzinfo=UTC)
            reference = (now or datetime.now(UTC)).astimezone(UTC)
            age = (reference - success_at.astimezone(UTC)).total_seconds()
            payload["stale"] = age > settings.schedule_interval_seconds * 2
        except ValueError:
            payload["stale"] = None
    return payload


def backup_readiness_report(
    settings: BackupSettings | None = None,
    *,
    environment: str = "development",
    check_commands: bool = True,
    check_storage_path: bool = True,
    now: datetime | None = None,
) -> dict[str, object]:
    """Assess backup configuration and recovery prerequisites without mutating storage."""
    normalized_env = normalize_environment(environment)
    strict = normalized_env in STRICT_ENVIRONMENTS
    checks: list[dict[str, object]] = []
    limitations = [
        "live storage write, upload, delete, retention and restore operations are not performed",
        "database provider point-in-time recovery is external to application backups",
        "key custody and offsite escrow are external operator responsibilities",
    ]
    if settings is None:
        try:
            settings = load_backup_settings()
        except BackupError as exc:
            checks.append(
                _check(
                    "backup.configuration",
                    "FAIL",
                    f"invalid backup configuration: {exc.code}",
                    (
                        "Correct backup environment variables; see "
                        "docs/operations/production-backups.md."
                    ),
                )
            )
            return _finalize(
                checks=checks,
                environment=normalized_env,
                config=None,
                encryption={"configured": False},
                storage={"backend": None, "complete": False},
                tools={"checked": False},
                last_known={"status": "unknown"},
                recovery={"ready": False},
                limitations=limitations,
            )
    else:
        try:
            settings = validate_backup_settings(settings)
        except BackupError as exc:
            checks.append(
                _check(
                    "backup.configuration",
                    "FAIL",
                    f"invalid backup configuration: {exc.code}",
                    (
                        "Correct backup environment variables; see "
                        "docs/operations/production-backups.md."
                    ),
                )
            )
            return _finalize(
                checks=checks,
                environment=normalized_env,
                config=None,
                encryption={"configured": False},
                storage={"backend": settings.storage_backend, "complete": False},
                tools={"checked": False},
                last_known={"status": "unknown"},
                recovery={"ready": False},
                limitations=limitations,
            )

    checks.append(
        _check(
            "backup.configuration",
            "PASS",
            "backup configuration accepted",
        )
    )

    # Encryption key availability.
    encryption_payload: dict[str, object] = {
        "configured": bool(settings.encryption_key),
        "required": bool(settings.encryption_required),
        "previous_key_configured": bool(settings.encryption_key_previous),
        "key_ring_valid": False,
        "current_key_id": None,
        "key_ids": [],
    }
    try:
        ring = settings.key_ring
        if ring is not None:
            encryption_payload.update(
                {
                    "key_ring_valid": True,
                    "current_key_id": ring.current.key_id,
                    "key_ids": ring.key_ids,
                }
            )
    except BackupError as exc:
        encryption_payload["error_code"] = exc.code
        checks.append(
            _check(
                "backup.encryption_key",
                "FAIL",
                f"encryption key configuration invalid: {exc.code}",
                "Provide valid distinct 32-byte keys; never reuse MFA keys for backups.",
            )
        )
    else:
        if settings.encryption_key:
            checks.append(
                _check(
                    "backup.encryption_key",
                    "PASS",
                    "backup encryption key ring is valid",
                )
            )
        elif settings.encryption_required or strict:
            checks.append(
                _check(
                    "backup.encryption_key",
                    "FAIL",
                    "backup encryption key is not configured",
                    "Configure OGNIVAR_BACKUP_ENCRYPTION_KEY and encryption-required policy.",
                )
            )
        else:
            checks.append(
                _check(
                    "backup.encryption_key",
                    "WARN",
                    "backup encryption is not configured for this environment",
                    "Enable backup encryption before production use.",
                )
            )

    # Storage completeness (configuration and safe local path inspection only).
    storage_payload: dict[str, object] = {
        "backend": settings.storage_backend,
        "complete": False,
        "reachability_verified": False,
        "path_checked": False,
        "path_exists": None,
        "path_is_directory": None,
        "path_is_symlink": None,
        "path_writable": None,
        "state_directory_exists": None,
        "state_directory_is_symlink": None,
    }
    if settings.storage_backend == "local":
        backup_dir = Path(settings.backup_dir)
        storage_payload["complete"] = bool(settings.backup_dir.strip())
        if check_storage_path:
            storage_payload["path_checked"] = True
            storage_payload["path_is_symlink"] = backup_dir.is_symlink()
            storage_payload["path_exists"] = backup_dir.exists()
            storage_payload["path_is_directory"] = backup_dir.is_dir()
            storage_payload["path_writable"] = (
                os.access(backup_dir, os.W_OK) if backup_dir.is_dir() else None
            )
            state_dir = Path(settings.effective_state_dir)
            storage_payload["state_directory_exists"] = state_dir.exists()
            storage_payload["state_directory_is_symlink"] = state_dir.is_symlink()
            if storage_payload["path_is_symlink"] or storage_payload["state_directory_is_symlink"]:
                checks.append(
                    _check(
                        "backup.storage",
                        "FAIL",
                        "backup storage path must not be a symlink",
                        "Use a dedicated non-symlink volume or directory.",
                    )
                )
            elif not storage_payload["path_exists"]:
                checks.append(
                    _check(
                        "backup.storage",
                        "FAIL",
                        "local backup directory does not exist",
                        "Mount or create the configured backup volume before launching.",
                    )
                )
            elif not storage_payload["path_is_directory"] or not storage_payload["path_writable"]:
                checks.append(
                    _check(
                        "backup.storage",
                        "FAIL",
                        "local backup directory is not a writable directory",
                        "Correct ownership, permissions, and volume mount for the runtime user.",
                    )
                )
            else:
                checks.append(
                    _check(
                        "backup.storage",
                        "PASS",
                        "local backup directory is configured, present and writable",
                    )
                )
        else:
            checks.append(
                _check(
                    "backup.storage",
                    "NOT_VERIFIED",
                    "local storage path inspection skipped in config-only mode",
                    "Run backup readiness with storage path inspection in the target runtime.",
                )
            )
        limitations.append("local backup files and encryption headers are not enumerated")
    else:
        storage_payload["complete"] = bool(
            settings.s3_endpoint
            and settings.s3_bucket
            and settings.s3_region
            and settings.s3_access_key
            and settings.s3_secret_key
        )
        checks.append(
            _check(
                "backup.storage",
                "PASS" if storage_payload["complete"] else "FAIL",
                "object storage configuration is complete"
                if storage_payload["complete"]
                else "object storage configuration is incomplete",
                "Configure endpoint, bucket, region, prefix and credentials.",
            )
        )
        checks.append(
            _check(
                "backup.storage_reachability",
                "NOT_VERIFIED",
                "object storage reachability and permissions are not checked",
                "Verify bucket access with a separate authorized non-destructive check.",
            )
        )
        limitations.append(
            "object storage endpoint, bucket, credentials and server-side encryption are not "
            "contacted or verified"
        )

    # Command availability (no tool execution).
    tools_payload: dict[str, object] = {"checked": check_commands}
    if check_commands:
        dump_ok, dump_reason = _configured_tool(_PG_DUMP_ENV, "pg_dump")
        restore_ok, restore_reason = _configured_tool(_PG_RESTORE_ENV, "pg_restore")
        tools_payload.update(
            {
                "pg_dump_available": dump_ok,
                "pg_dump_reason": dump_reason,
                "pg_restore_available": restore_ok,
                "pg_restore_reason": restore_reason,
            }
        )
        checks.append(
            _check(
                "backup.pg_dump",
                "PASS" if dump_ok else "FAIL",
                f"pg_dump {dump_reason}",
                "Install PostgreSQL client tools or set OGNIVAR_PG_DUMP to an executable path.",
            )
        )
        checks.append(
            _check(
                "backup.pg_restore",
                "PASS" if restore_ok else "FAIL",
                f"pg_restore {restore_reason}",
                "Install PostgreSQL client tools or set OGNIVAR_PG_RESTORE to an executable path.",
            )
        )
    else:
        tools_payload.update({"pg_dump_available": None, "pg_restore_available": None})
        checks.append(
            _check(
                "backup.commands",
                "NOT_VERIFIED",
                "PostgreSQL client command availability skipped in config-only mode",
                "Verify pg_dump and pg_restore availability inside the target image.",
            )
        )

    # Recovery prerequisites.
    source_present = bool(os.environ.get(settings.source_env, "").strip())
    state_dir = Path(settings.effective_state_dir)
    recovery_payload: dict[str, object] = {
        "source_database_env_name": settings.source_env,
        "source_database_env_configured": source_present,
        "state_directory_configured": bool(settings.state_dir),
        "state_directory_path_safe": not state_dir.is_symlink(),
        "encryption_key_available": bool(encryption_payload["configured"]),
        "restore_requires_explicit_authorization": True,
        "restore_target_guard_required": True,
        "provider_pitr_external": True,
    }
    recovery_payload["ready"] = bool(
        source_present
        and recovery_payload["state_directory_path_safe"]
        and (encryption_payload["key_ring_valid"] or not encryption_payload["configured"])
    )
    if not recovery_payload["ready"]:
        checks.append(
            _check(
                "backup.recovery_prerequisites",
                "FAIL",
                "backup recovery prerequisites are incomplete",
                (
                    "Configure a safe backup source URL environment variable and "
                    "valid state directory."
                ),
            )
        )
    else:
        checks.append(
            _check(
                "backup.recovery_prerequisites",
                "PASS",
                "backup recovery configuration prerequisites are present",
            )
        )

    last_known = _read_last_known_status(settings, now=now)
    if last_known["status"] == "unsafe_state_file":
        checks.append(
            _check(
                "backup.last_known_status",
                "FAIL",
                "backup state file must not be a symlink",
                "Replace the state file with a regular file in a protected state directory.",
            )
        )
    elif last_known["status"] == "invalid_state_path":
        checks.append(
            _check(
                "backup.last_known_status",
                "FAIL",
                "backup state path must be a regular file",
                "Correct OGNIVAR_BACKUP_STATE_DIR.",
            )
        )
    elif last_known["status"] == "unreadable":
        checks.append(
            _check(
                "backup.last_known_status",
                "WARN",
                "backup state file could not be read or parsed",
                "Inspect backup worker logs and state directory permissions.",
            )
        )
    elif not last_known["state_file_present"]:
        checks.append(
            _check(
                "backup.last_known_status",
                "NOT_VERIFIED",
                "no recorded backup state exists yet",
                "Complete a first encrypted backup and verification in the target environment.",
            )
        )
    elif last_known["status"] == "failure":
        checks.append(
            _check(
                "backup.last_known_status",
                "FAIL",
                "last recorded backup status is failure",
                "Resolve the backup failure and verify a successful backup before launch.",
            )
        )
    elif last_known["status"] == "success":
        if last_known["stale"]:
            checks.append(
                _check(
                    "backup.last_known_status",
                    "WARN",
                    "last successful backup is older than two schedule intervals",
                    "Check the backup scheduler and complete a fresh verified backup.",
                )
            )
        else:
            checks.append(
                _check(
                    "backup.last_known_status",
                    "PASS",
                    "last recorded backup status is success",
                )
            )
    else:
        checks.append(
            _check(
                "backup.last_known_status",
                "WARN",
                f"last recorded backup status is {last_known['status']}",
                "Wait for completion or inspect backup worker state.",
            )
        )

    return _finalize(
        checks=checks,
        environment=normalized_env,
        config=_sanitized_config(settings),
        encryption=encryption_payload,
        storage=storage_payload,
        tools=tools_payload,
        last_known=last_known,
        recovery=recovery_payload,
        limitations=limitations,
    )


def _finalize(
    *,
    checks: list[dict[str, object]],
    environment: str,
    config: dict[str, object] | None,
    encryption: dict[str, object],
    storage: dict[str, object],
    tools: dict[str, object],
    last_known: dict[str, object],
    recovery: dict[str, object],
    limitations: list[str],
) -> dict[str, object]:
    failures = [check for check in checks if check["status"] == "FAIL"]
    warnings = [check for check in checks if check["status"] == "WARN"]
    unverified = [check for check in checks if check["status"] == "NOT_VERIFIED"]
    if failures:
        readiness = "BLOCKED"
    elif unverified:
        readiness = "NOT_VERIFIED"
    elif warnings:
        readiness = "READY_WITH_WARNINGS"
    else:
        readiness = "READY"
    ready = readiness in {"READY", "READY_WITH_WARNINGS"}
    return {
        "schema_version": READINESS_SCHEMA_VERSION,
        "environment": environment,
        "readiness": readiness,
        "ready": ready,
        "valid": not failures,
        "exit_code": 0 if ready else 1,
        "checks": checks,
        "failure_count": len(failures),
        "warning_count": len(warnings),
        "not_verified_count": len(unverified),
        "config": config,
        "encryption": encryption,
        "storage": storage,
        "tools": tools,
        "last_known_status": last_known,
        "recovery_prerequisites": recovery,
        "limitations": limitations,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Assess backup and recovery readiness without touching live storage."
    )
    parser.add_argument("--environment", default="development")
    parser.add_argument("--config-only", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = backup_readiness_report(
            environment=args.environment,
            check_commands=not args.config_only,
            check_storage_path=not args.config_only,
        )
    except ValueError as exc:
        print(f"backup readiness: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"backup readiness: readiness={report['readiness']} "
            f"environment={report['environment']} exit_code={report['exit_code']}"
        )
        for check in report["checks"]:
            if check["status"] != "PASS":
                print(f"{check['status']}: {check['id']} {check['reason']}")
        for limitation in report["limitations"]:
            print(f"limitation: {limitation}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
