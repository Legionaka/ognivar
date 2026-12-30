"""Provider-neutral secret requirements, validation and sanitized reporting.

Secrets are supplied as environment variables by the deployment platform. This module
only inspects presence, classification, placeholder markers and format constraints; it
never returns or logs secret values.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

from sqlalchemy.engine import make_url

from app.backup_common import BackupError
from app.backup_config import BackupSettings, load_backup_settings
from app.backup_crypto import BackupKeyRing
from app.config import Settings, get_settings
from app.runtime_config import (
    normalize_environment,
    normalize_role,
    validate_runtime_configuration,
)

SECRET_CONTRACT_VERSION = "1.0"
STRICT_ENVIRONMENTS = {"production", "staging"}


@dataclass(frozen=True)
class SecretRequirement:
    name: str
    classification: str
    roles: tuple[str, ...]
    required_environments: tuple[str, ...] = ()
    conditional: str | None = None
    min_length: int = 0
    restart_required: bool = True
    rotation_impact: str = ""
    description: str = ""


SECRET_REQUIREMENTS: tuple[SecretRequirement, ...] = (
    SecretRequirement(
        name="OGNIVAR_BOOTSTRAP_KEY",
        classification="bootstrap_credential",
        roles=("api", "operations"),
        required_environments=("production", "staging"),
        conditional="Required while OGNIVAR_BOOTSTRAP_ENABLED is true.",
        rotation_impact="Invalidates outstanding bootstrap provisioning requests only.",
    ),
    SecretRequirement(
        name="OGNIVAR_RATE_LIMIT_HASH_KEY",
        classification="api_auth_hmac",
        roles=("api",),
        conditional="Falls back to OGNIVAR_BOOTSTRAP_KEY when unset.",
        rotation_impact="Resets existing throttling buckets; no data loss.",
    ),
    SecretRequirement(
        name="OGNIVAR_IDENTITY_TOKEN_KEY",
        classification="identity_hmac",
        roles=("api", "worker"),
        conditional="Falls back to rate-limit/bootstrap keys when unset.",
        rotation_impact="Invalidates pending email verification and password reset tokens.",
    ),
    SecretRequirement(
        name="OGNIVAR_MFA_ENCRYPTION_KEY",
        classification="encryption_key",
        roles=("api",),
        conditional="Required on API processes serving MFA routes; routes fail closed otherwise.",
        min_length=32,
        rotation_impact=(
            "Rotate with OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS and "
            "python -m app.mfa_key_rotation --verify-retirement before retiring the old key."
        ),
        description="Active MFA envelope encryption key; independent from backup keys.",
    ),
    SecretRequirement(
        name="OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS",
        classification="encryption_key",
        roles=("api",),
        conditional="Rotation only; requires an active current MFA key.",
        min_length=32,
        rotation_impact=(
            "Keep until all envelopes are re-encrypted and retirement verification passes."
        ),
    ),
    SecretRequirement(
        name="OGNIVAR_WEBHOOK_SIGNING_KEY",
        classification="webhook_secret",
        roles=("api", "worker"),
        conditional="Required to sign outbound webhook deliveries.",
        rotation_impact="Receivers must accept old and new signatures during rotation.",
    ),
    SecretRequirement(
        name="OGNIVAR_GITHUB_INTEGRATION_KEY",
        classification="integration_api_key",
        roles=("api",),
        conditional="Required when GitHub deployment ingestion is enabled.",
        rotation_impact="Update the GitHub webhook/integration configuration in sync.",
    ),
    SecretRequirement(
        name="OGNIVAR_EMAIL_API_KEY",
        classification="integration_api_key",
        roles=("worker",),
        conditional="Required when email delivery is enabled.",
        rotation_impact="Update the external mail provider credential in sync.",
    ),
    SecretRequirement(
        name="OGNIVAR_METRICS_TOKEN",
        classification="metrics_token",
        roles=("api", "worker"),
        conditional="Recommended whenever metrics endpoints are reachable on a network.",
        rotation_impact="Update Prometheus credentials_file in sync, then restart scrapers.",
    ),
    SecretRequirement(
        name="OGNIVAR_BACKUP_S3_ACCESS_KEY",
        classification="backup_credential",
        roles=("backup", "worker"),
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        rotation_impact="Rotate with object-storage access policies; restart backup workers.",
    ),
    SecretRequirement(
        name="OGNIVAR_BACKUP_S3_SECRET_KEY",
        classification="backup_credential",
        roles=("backup", "worker"),
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        rotation_impact="Rotate with object-storage access policies; restart backup workers.",
    ),
    SecretRequirement(
        name="OGNIVAR_BACKUP_S3_SESSION_TOKEN",
        classification="backup_credential",
        roles=("backup", "worker"),
        conditional="Optional temporary credential for assume-role storage sessions.",
        rotation_impact="Expires; refresh with the issuing identity provider.",
    ),
    SecretRequirement(
        name="OGNIVAR_BACKUP_ENCRYPTION_KEY",
        classification="backup_encryption_key",
        roles=("backup", "worker"),
        required_environments=("production", "staging"),
        conditional="Required for production backup operations and scheduled backups.",
        rotation_impact=(
            "Use OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS while old artifacts remain; "
            "verify restore/rehearsal before removing the previous key."
        ),
        description="32-byte backup key independent from MFA encryption keys.",
    ),
    SecretRequirement(
        name="OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS",
        classification="backup_encryption_key",
        roles=("backup", "worker"),
        conditional="Rotation only; requires a current backup encryption key.",
        rotation_impact=(
            "Retain until older backups are expired or re-encrypted by a verified flow."
        ),
    ),
)


def requirements_for_role(role: str, environment: str) -> list[SecretRequirement]:
    normalized_role = normalize_role(role)
    normalize_environment(environment)
    return [item for item in SECRET_REQUIREMENTS if normalized_role in item.roles]


def _field_for_name(settings: Settings, name: str) -> str:
    mapping = {
        "OGNIVAR_BOOTSTRAP_KEY": "ognivar_bootstrap_key",
        "OGNIVAR_RATE_LIMIT_HASH_KEY": "ognivar_rate_limit_hash_key",
        "OGNIVAR_IDENTITY_TOKEN_KEY": "ognivar_identity_token_key",
        "OGNIVAR_MFA_ENCRYPTION_KEY": "ognivar_mfa_encryption_key",
        "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS": "ognivar_mfa_encryption_key_previous",
        "OGNIVAR_WEBHOOK_SIGNING_KEY": "ognivar_webhook_signing_key",
        "OGNIVAR_GITHUB_INTEGRATION_KEY": "ognivar_github_integration_key",
        "OGNIVAR_EMAIL_API_KEY": "ognivar_email_api_key",
        "OGNIVAR_METRICS_TOKEN": "metrics_token",
    }
    return mapping.get(name, "")


def _backup_field_for_name(backup: BackupSettings, name: str) -> str:
    mapping = {
        "OGNIVAR_BACKUP_S3_ACCESS_KEY": "s3_access_key",
        "OGNIVAR_BACKUP_S3_SECRET_KEY": "s3_secret_key",
        "OGNIVAR_BACKUP_S3_SESSION_TOKEN": "s3_session_token",
        "OGNIVAR_BACKUP_ENCRYPTION_KEY": "encryption_key",
        "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS": "encryption_key_previous",
    }
    return mapping.get(name, "")


def _entry(
    name: str,
    classification: str,
    *,
    status: str,
    severity: str,
    required: bool,
    conditional: str | None,
    restart_required: bool,
    rotation_impact: str,
    reason: str,
) -> dict[str, object]:
    return {
        "name": name,
        "classification": classification,
        "status": status,
        "severity": severity,
        "required": required,
        "conditional": conditional,
        "restart_required": restart_required,
        "rotation_impact": rotation_impact,
        "reason": reason,
    }


def _evaluate_secret(
    *,
    requirement: SecretRequirement,
    value: str,
    required: bool,
    strict: bool,
    active_conditional: bool = False,
) -> dict[str, object]:
    from app.runtime_config import is_placeholder_value

    base = {
        "name": requirement.name,
        "classification": requirement.classification,
        "required": required,
        "conditional": requirement.conditional,
        "restart_required": requirement.restart_required,
        "rotation_impact": requirement.rotation_impact,
    }
    if not value.strip():
        if required:
            return _entry(
                **base,
                status="absent_required",
                severity="error",
                reason="required_secret_not_configured",
            )
        if active_conditional:
            return _entry(
                **base,
                status="absent_optional",
                severity="warning",
                reason="conditional_secret_not_configured",
            )
        return _entry(
            **base,
            status="absent_optional",
            severity="pass",
            reason="optional_secret_not_configured",
        )
    if is_placeholder_value(value):
        return _entry(
            **base,
            status="placeholder",
            severity="error" if strict else "warning",
            reason="placeholder_secret_detected",
        )
    if requirement.min_length and len(value) < requirement.min_length:
        return _entry(
            **base,
            status="invalid_format",
            severity="error",
            reason="secret_below_minimum_length",
        )
    if any(character.isspace() for character in value):
        return _entry(
            **base,
            status="invalid_format",
            severity="error",
            reason="secret_contains_whitespace",
        )
    return _entry(
        **base,
        status="configured",
        severity="pass",
        reason="secret_configured",
    )


def _database_entry(
    name: str,
    url_value: str,
    *,
    required: bool,
    strict: bool,
    role: str,
) -> dict[str, object]:
    from app.runtime_config import is_placeholder_value

    base = {
        "name": name,
        "classification": "database_credential",
        "required": required,
        "conditional": "Password must be present in the database URL for strict environments.",
        "restart_required": True,
        "rotation_impact": (
            "Coordinate database role password change with all runtime roles and pool reconnect."
        ),
    }
    try:
        parsed = make_url(url_value)
    except Exception:
        return _entry(
            **base,
            status="invalid_format",
            severity="error",
            reason="database_url_parse_failed",
        )
    if parsed.get_backend_name() == "sqlite":
        if strict:
            return _entry(
                **base,
                status="invalid_format",
                severity="error",
                reason="sqlite_not_allowed_in_strict_environment",
            )
        return _entry(
            **base,
            status="not_applicable",
            severity="pass",
            reason="local_sqlite_without_credentials",
        )
    password = parsed.password or ""
    if not password:
        return _entry(
            **base,
            status="absent_required" if required else "absent_optional",
            severity="error" if required else "pass",
            reason="database_password_missing",
        )
    if is_placeholder_value(password):
        return _entry(
            **base,
            status="placeholder",
            severity="error" if strict else "warning",
            reason="placeholder_database_password",
        )
    return _entry(
        **base, status="configured", severity="pass", reason="database_password_configured"
    )


def validate_secret_contract(
    settings: Settings | None = None,
    *,
    role: str = "api",
    environment: str | None = None,
    backup_settings: BackupSettings | None = None,
) -> dict[str, object]:
    """Build a sanitized role-specific secret validation report without exposing values."""
    try:
        normalized_role = normalize_role(role)
    except ValueError as exc:
        return {
            "schema_version": SECRET_CONTRACT_VERSION,
            "role": role,
            "environment": environment or "unknown",
            "valid": False,
            "error_count": 1,
            "warning_count": 0,
            "requirements": [],
            "errors": [{"code": "invalid_role", "reason": str(exc)}],
            "warnings": [],
        }
    raw_env = environment or (
        settings.app_env if settings is not None else os.getenv("APP_ENV", "development")
    )
    try:
        normalized_env = normalize_environment(raw_env)
    except ValueError:
        normalized_env = raw_env.strip().lower() or "unknown"
    if normalized_env not in {"development", "test", "staging", "production"}:
        return {
            "schema_version": SECRET_CONTRACT_VERSION,
            "role": normalized_role,
            "environment": normalized_env,
            "valid": False,
            "error_count": 1,
            "warning_count": 0,
            "requirements": [],
            "errors": [{"code": "invalid_environment", "reason": "APP_ENV is not recognized"}],
            "warnings": [],
        }
    strict = normalized_env in STRICT_ENVIRONMENTS
    if settings is None:
        try:
            settings = get_settings()
        except ValueError as exc:
            return {
                "schema_version": SECRET_CONTRACT_VERSION,
                "role": normalized_role,
                "environment": normalized_env,
                "valid": False,
                "error_count": 1,
                "warning_count": 0,
                "requirements": [],
                "errors": [{"code": "configuration_invalid", "reason": type(exc).__name__}],
                "warnings": [],
            }
    backup_candidate = backup_settings
    backup_error: str | None = None
    if backup_candidate is None:
        try:
            backup_candidate = load_backup_settings()
        except BackupError as exc:
            backup_error = str(exc)
            backup_candidate = None

    requirements: list[dict[str, object]] = []
    database_setting = (
        "DATABASE_URL_UNPOOLED" if normalized_role in {"migration", "backup"} else "DATABASE_URL"
    )
    database_value = (
        settings.database_url_unpooled
        if normalized_role in {"migration", "backup"}
        else settings.database_url
    )
    requirements.append(
        _database_entry(
            database_setting,
            database_value,
            required=strict,
            strict=strict,
            role=normalized_role,
        )
    )

    if backup_candidate is None:
        raw_backend = os.getenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "local").strip().lower()
        raw_schedule = os.getenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
    else:
        raw_backend = backup_candidate.storage_backend
        raw_schedule = backup_candidate.schedule_enabled

    for requirement in requirements_for_role(normalized_role, normalized_env):
        field_name = _field_for_name(settings, requirement.name)
        value = str(getattr(settings, field_name, "") or "") if field_name else ""
        if not field_name and backup_candidate is not None:
            backup_field = _backup_field_for_name(backup_candidate, requirement.name)
            value = str(getattr(backup_candidate, backup_field, "") or "") if backup_field else ""
        elif not field_name and backup_candidate is None:
            value = os.getenv(requirement.name, "")
        required = (
            strict
            and requirement.required_environments
            and normalized_env in requirement.required_environments
        )
        active_conditional = False
        if requirement.name == "OGNIVAR_BOOTSTRAP_KEY":
            required = (strict or normalized_role == "api") and settings.bootstrap_enabled
        elif requirement.name == "OGNIVAR_BACKUP_ENCRYPTION_KEY":
            if normalized_role == "backup":
                required = strict
            elif normalized_role == "worker":
                required = strict and raw_schedule
        elif requirement.name in {
            "OGNIVAR_BACKUP_S3_ACCESS_KEY",
            "OGNIVAR_BACKUP_S3_SECRET_KEY",
        }:
            required = raw_backend == "s3"
        elif requirement.name == "OGNIVAR_METRICS_TOKEN":
            active_conditional = strict and settings.metrics_enabled
        elif requirement.name == "OGNIVAR_MFA_ENCRYPTION_KEY":
            active_conditional = strict and normalized_role == "api"
        if requirement.name == "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS" and value.strip():
            if not settings.ognivar_mfa_encryption_key.strip():
                entry = _entry(
                    name=requirement.name,
                    classification=requirement.classification,
                    status="invalid_configuration",
                    severity="error",
                    required=False,
                    conditional=requirement.conditional,
                    restart_required=requirement.restart_required,
                    rotation_impact=requirement.rotation_impact,
                    reason="previous_key_requires_current_key",
                )
                requirements.append(entry)
                continue
        current_backup_key = (
            backup_candidate.encryption_key
            if backup_candidate is not None
            else os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", "")
        )
        previous_backup_key = (
            backup_candidate.encryption_key_previous
            if backup_candidate is not None
            else os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", "")
        )
        if requirement.name == "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS" and value.strip():
            if not current_backup_key.strip():
                requirements.append(
                    _entry(
                        name=requirement.name,
                        classification=requirement.classification,
                        status="invalid_configuration",
                        severity="error",
                        required=False,
                        conditional=requirement.conditional,
                        restart_required=requirement.restart_required,
                        rotation_impact=requirement.rotation_impact,
                        reason="previous_key_requires_current_key",
                    )
                )
                continue
        requirements.append(
            _evaluate_secret(
                requirement=requirement,
                value=value,
                required=bool(required),
                strict=strict,
                active_conditional=active_conditional,
            )
        )

    if normalized_role in {"backup", "worker"}:
        current_backup_key = (
            backup_candidate.encryption_key
            if backup_candidate is not None
            else os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", "")
        )
        previous_backup_key = (
            backup_candidate.encryption_key_previous
            if backup_candidate is not None
            else os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", "")
        )
        try:
            if current_backup_key or previous_backup_key:
                BackupKeyRing.from_values(current_backup_key, previous_backup_key)
        except BackupError:
            requirements.append(
                _entry(
                    name="OGNIVAR_BACKUP_ENCRYPTION_KEY",
                    classification="backup_encryption_key",
                    status="invalid_format",
                    severity="error",
                    required=True,
                    conditional="Must be a valid 32-byte key and distinct from the previous key.",
                    restart_required=True,
                    rotation_impact="Inspect key format and distinctness; do not log key material.",
                    reason="backup_key_ring_invalid",
                )
            )
    if backup_candidate is not None and normalized_role in {"backup", "worker"}:
        if backup_candidate.schedule_enabled or normalized_role == "backup":
            source_name = backup_candidate.source_env
            if source_name not in {entry["name"] for entry in requirements}:
                source_value = os.getenv(source_name, "")
                requirements.append(
                    _database_entry(
                        source_name,
                        source_value,
                        required=strict
                        and (normalized_role == "backup" or normalized_role == "worker"),
                        strict=strict,
                        role=normalized_role,
                    )
                )
    if backup_error is not None and normalized_role in {"backup", "worker"}:
        requirements.append(
            {
                "name": "OGNIVAR_BACKUP_CONFIGURATION",
                "classification": "backup_credential",
                "status": "invalid_configuration",
                "severity": "error",
                "required": False,
                "conditional": "Backup and worker roles validate backup configuration.",
                "restart_required": True,
                "rotation_impact": "Correct the reported environment variable names.",
                "reason": "backup_configuration_invalid",
            }
        )

    errors = [entry for entry in requirements if entry["severity"] == "error"]
    warnings = [entry for entry in requirements if entry["severity"] == "warning"]
    validation = validate_runtime_configuration(
        settings,
        role=normalized_role,
        environment=normalized_env,
        backup_settings=backup_candidate,
    )
    return {
        "schema_version": SECRET_CONTRACT_VERSION,
        "role": normalized_role,
        "environment": normalized_env,
        "valid": not errors and validation.valid,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "requirements": sorted(requirements, key=lambda entry: str(entry["name"])),
        "errors": [entry for entry in errors],
        "warnings": [entry for entry in warnings],
        "runtime_validation": validation.to_dict(),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate role-specific secret requirements and injection contracts."
    )
    parser.add_argument("--role", default="api")
    parser.add_argument("--environment", default=None)
    parser.add_argument("--json", action="store_true", help="emit sanitized JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = validate_secret_contract(role=args.role, environment=args.environment)
    except ValueError as exc:
        print(f"secret contract: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"secret contract: valid={str(report['valid']).lower()} "
            f"role={report['role']} environment={report['environment']} "
            f"errors={report['error_count']} warnings={report['warning_count']}"
        )
        for entry in report["requirements"]:
            if entry["severity"] in {"error", "warning"}:
                print(f"{entry['severity']}: {entry['name']} {entry['reason']}")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
