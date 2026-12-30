"""Role-aware production configuration validation, sanitized summaries and operator CLI."""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass

from sqlalchemy.engine import make_url

from app.backup_common import BackupError
from app.backup_config import BackupSettings, load_backup_settings
from app.config import Settings, get_settings
from app.release import UNAVAILABLE, ReleaseMetadata

RUNTIME_CONFIG_CONTRACT_VERSION = "1.0"
VALID_ROLES = ("api", "worker", "migration", "backup", "operations")
ENVIRONMENTS = {"development", "test", "staging", "production", "prod"}
PRODUCTION_ENVIRONMENTS = {"production", "prod"}
TLS_REQUIRED_SSLMODES = {"require", "verify-ca", "verify-full"}
LOCAL_DATABASE_HOSTS = {"localhost", "127.0.0.1", "::1", "db"}
PLACEHOLDER_MARKERS = ("replace-with", "changeme", "change-me", "ognivar_dev_password")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


@dataclass(frozen=True)
class ConfigurationIssue:
    severity: str
    code: str
    setting: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "setting": self.setting,
            "message": self.message,
        }


@dataclass(frozen=True)
class ConfigurationValidationResult:
    role: str
    environment: str
    errors: tuple[ConfigurationIssue, ...]
    warnings: tuple[ConfigurationIssue, ...]

    @property
    def valid(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "role": self.role,
            "environment": self.environment,
            "errors": [issue.to_dict() for issue in self.errors],
            "warnings": [issue.to_dict() for issue in self.warnings],
        }


def normalize_environment(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in ENVIRONMENTS:
        raise ValueError("APP_ENV must be one of development, test, staging, or production")
    return "production" if normalized == "prod" else normalized


def normalize_role(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in VALID_ROLES:
        raise ValueError(f"role must be one of: {', '.join(VALID_ROLES)}")
    return normalized


def _issue(
    issues: list[ConfigurationIssue],
    severity: str,
    code: str,
    setting: str,
    message: str,
) -> None:
    issues.append(ConfigurationIssue(severity, code, setting, message))


def _has_placeholder(value: str) -> bool:
    lower = value.strip().lower()
    return any(marker in lower for marker in PLACEHOLDER_MARKERS)


def is_placeholder_value(value: str) -> bool:
    """Return whether a configured value looks like an example/placeholder secret."""
    return _has_placeholder(value)


def _database_url_issues(
    url_value: str,
    setting: str,
    *,
    production: bool,
    direct_required: bool,
    issues: list[ConfigurationIssue],
) -> None:
    try:
        parsed = make_url(url_value)
    except Exception:
        _issue(issues, "error", "invalid_database_url", setting, "must be a valid database URL")
        return
    backend = parsed.get_backend_name()
    if backend not in {"postgresql", "sqlite"}:
        _issue(
            issues,
            "error",
            "unsupported_database_backend",
            setting,
            "uses an unsupported database backend",
        )
    if direct_required and backend == "postgresql":
        hostname = (parsed.host or "").lower()
        if hostname.endswith(".neon.tech") and "-pooler." in hostname:
            _issue(
                issues,
                "error",
                "pooled_migration_url",
                setting,
                "must use the direct PostgreSQL hostname without '-pooler' for migrations",
            )
    if not production:
        return
    if backend != "postgresql":
        _issue(
            issues,
            "error",
            "non_postgresql_in_production",
            setting,
            "must use PostgreSQL in production",
        )
        return
    hostname = (parsed.host or "").lower()
    if not hostname:
        _issue(
            issues,
            "error",
            "missing_database_host",
            setting,
            "must include a database host in production",
        )
    if hostname not in LOCAL_DATABASE_HOSTS:
        sslmode = str(parsed.query.get("sslmode", "")).lower()
        if sslmode not in TLS_REQUIRED_SSLMODES:
            _issue(
                issues,
                "error",
                "database_tls_required",
                setting,
                "must enable PostgreSQL TLS for remote hosts in production "
                "(sslmode=require, verify-ca, or verify-full)",
            )
    password = parsed.password or ""
    if not password:
        _issue(
            issues,
            "error",
            "database_password_missing",
            setting,
            "must include a database password in production",
        )
    elif _has_placeholder(password):
        _issue(
            issues,
            "error",
            "placeholder_secret",
            setting,
            "contains a development or placeholder password",
        )


def _check_secret_placeholders(settings: Settings, issues: list[ConfigurationIssue]) -> None:
    secret_fields = (
        ("ognivar_bootstrap_key", "OGNIVAR_BOOTSTRAP_KEY"),
        ("ognivar_rate_limit_hash_key", "OGNIVAR_RATE_LIMIT_HASH_KEY"),
        ("ognivar_webhook_signing_key", "OGNIVAR_WEBHOOK_SIGNING_KEY"),
        ("ognivar_github_integration_key", "OGNIVAR_GITHUB_INTEGRATION_KEY"),
        ("ognivar_email_api_key", "OGNIVAR_EMAIL_API_KEY"),
        ("ognivar_identity_token_key", "OGNIVAR_IDENTITY_TOKEN_KEY"),
        ("ognivar_mfa_encryption_key", "OGNIVAR_MFA_ENCRYPTION_KEY"),
        ("ognivar_mfa_encryption_key_previous", "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS"),
        ("metrics_token", "OGNIVAR_METRICS_TOKEN"),
    )
    for field_name, env_name in secret_fields:
        value = getattr(settings, field_name, "")
        if isinstance(value, str) and value.strip() and _has_placeholder(value):
            _issue(
                issues,
                "error",
                "placeholder_secret",
                env_name,
                "must not contain an example or placeholder value in production",
            )


def _validate_backup_configuration(
    *,
    role: str,
    production: bool,
    issues: list[ConfigurationIssue],
    warnings: list[ConfigurationIssue],
    provided: BackupSettings | None = None,
) -> BackupSettings | None:
    try:
        backup = provided or load_backup_settings()
    except BackupError as exc:
        message = str(exc)
        setting_match = _ENV_NAME_RE.search(message)
        setting = setting_match.group(0) if setting_match else "backup_configuration"
        _issue(issues, "error", "invalid_backup_configuration", setting, message)
        return None
    if role == "backup" and production:
        if not backup.encryption_key and not backup.encryption_key_previous:
            _issue(
                issues,
                "error",
                "backup_encryption_required",
                "OGNIVAR_BACKUP_ENCRYPTION_KEY",
                "must be configured for production backup operations",
            )
        if not backup.encryption_required and backup.storage_backend == "local":
            _issue(
                warnings,
                "warning",
                "backup_encryption_optional",
                "OGNIVAR_BACKUP_ENCRYPTION_REQUIRED",
                "local production backups should require encryption explicitly",
            )
    if role == "worker" and backup.schedule_enabled:
        source_url = os.getenv(backup.source_env, "")
        if not source_url.strip():
            _issue(
                issues,
                "error",
                "backup_source_missing",
                backup.source_env,
                "must contain the direct PostgreSQL URL when scheduled backups are enabled",
            )
        else:
            _database_url_issues(
                source_url,
                backup.source_env,
                production=production,
                direct_required=True,
                issues=issues,
            )
        if production and not backup.encryption_key and not backup.encryption_key_previous:
            _issue(
                issues,
                "error",
                "backup_encryption_required",
                "OGNIVAR_BACKUP_ENCRYPTION_KEY",
                "must be configured when scheduled backups are enabled in production",
            )
    return backup


def validate_runtime_configuration(
    settings: Settings | None = None,
    *,
    role: str = "api",
    environment: str | None = None,
    backup_settings: BackupSettings | None = None,
) -> ConfigurationValidationResult:
    """Deterministically validate environment/role configuration without exposing secrets."""
    errors: list[ConfigurationIssue] = []
    warnings: list[ConfigurationIssue] = []
    try:
        normalized_role = normalize_role(role)
    except ValueError as exc:
        _issue(errors, "error", "invalid_role", "role", str(exc))
        normalized_role = role
    if settings is None:
        try:
            settings = get_settings()
        except ValueError as exc:
            message = str(exc)
            setting_match = _ENV_NAME_RE.match(message)
            setting = setting_match.group(0) if setting_match else "configuration"
            _issue(errors, "error", "invalid_configuration", setting, message)
            env_value = environment or os.getenv("APP_ENV", "development")
            try:
                normalized_env = normalize_environment(env_value)
            except ValueError:
                normalized_env = env_value
            return ConfigurationValidationResult(
                role=normalized_role,
                environment=normalized_env,
                errors=tuple(errors),
                warnings=(),
            )
    raw_environment = environment if environment is not None else settings.app_env
    try:
        normalized_env = normalize_environment(raw_environment)
    except ValueError:
        _issue(
            errors,
            "error",
            "invalid_environment",
            "APP_ENV",
            "APP_ENV must be one of development, test, staging, or production",
        )
        normalized_env = raw_environment.strip().lower() or "unknown"
    production = normalized_env in PRODUCTION_ENVIRONMENTS
    strict = production or normalized_env == "staging"

    if strict:
        database_setting = (
            "DATABASE_URL_UNPOOLED"
            if normalized_role in {"migration", "backup"}
            else "DATABASE_URL"
        )
        database_value = (
            settings.database_url_unpooled
            if normalized_role in {"migration", "backup"}
            else settings.database_url
        )
        database_roles = {"api", "worker", "migration", "backup", "operations"}
        if normalized_role in database_roles:
            _database_url_issues(
                database_value,
                database_setting,
                production=True,
                direct_required=normalized_role == "migration",
                issues=errors,
            )
        if production and settings.log_level == "DEBUG":
            _issue(
                errors,
                "error",
                "debug_logging_in_production",
                "OGNIVAR_LOG_LEVEL",
                "must not be DEBUG in production",
            )
        if production and settings.bootstrap_enabled:
            _issue(
                warnings,
                "warning",
                "bootstrap_enabled_in_production",
                "OGNIVAR_BOOTSTRAP_ENABLED",
                "bootstrap provisioning should be disabled outside a controlled window",
            )
        if settings.bootstrap_enabled and not settings.ognivar_bootstrap_key.strip():
            _issue(
                errors,
                "error",
                "bootstrap_key_missing",
                "OGNIVAR_BOOTSTRAP_KEY",
                "must be configured while bootstrap provisioning is enabled in production",
            )
        _check_secret_placeholders(settings, errors)
        if not settings.schema_compatibility_check:
            _issue(
                errors,
                "error",
                "schema_check_disabled",
                "OGNIVAR_SCHEMA_COMPATIBILITY_CHECK",
                "must remain enabled in production",
            )
        if settings.metrics_enabled and not settings.metrics_token:
            _issue(
                warnings,
                "warning",
                "metrics_token_unconfigured",
                "OGNIVAR_METRICS_TOKEN",
                "metrics bearer authentication is not configured; "
                "keep metrics endpoints network-restricted",
            )
        if not settings.ognivar_public_action_base_url:
            _issue(
                warnings,
                "warning",
                "public_action_url_unconfigured",
                "OGNIVAR_PUBLIC_ACTION_BASE_URL",
                "public action links are disabled until a public HTTPS base URL is configured",
            )
        if settings.app_revision == UNAVAILABLE or settings.build_timestamp == UNAVAILABLE:
            _issue(
                warnings,
                "warning",
                "release_metadata_incomplete",
                "OGNIVAR_APP_REVISION/OGNIVAR_BUILD_TIMESTAMP",
                "one or more release traceability fields are explicitly unavailable",
            )
        if normalized_role == "api" and not settings.ognivar_mfa_encryption_key:
            _issue(
                warnings,
                "warning",
                "mfa_encryption_unconfigured",
                "OGNIVAR_MFA_ENCRYPTION_KEY",
                "MFA routes fail closed with 503 until an encryption key is configured",
            )
    else:
        if normalized_role == "migration":
            _database_url_issues(
                settings.database_url_unpooled,
                "DATABASE_URL_UNPOOLED",
                production=False,
                direct_required=True,
                issues=errors,
            )
        if (
            normalized_role == "api"
            and not settings.ognivar_bootstrap_key
            and settings.bootstrap_enabled
        ):
            _issue(
                warnings,
                "warning",
                "bootstrap_key_unconfigured",
                "OGNIVAR_BOOTSTRAP_KEY",
                "development bootstrap routes fail closed with 503 while the key is empty",
            )

    if normalized_role == "backup" or (
        normalized_role == "worker" and _backup_schedule_enabled(backup_settings)
    ):
        _validate_backup_configuration(
            role=normalized_role,
            production=strict,
            issues=errors,
            warnings=warnings,
            provided=backup_settings,
        )
    return ConfigurationValidationResult(
        role=normalized_role,
        environment=normalized_env,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def _backup_schedule_enabled(provided: BackupSettings | None) -> bool:
    if provided is not None:
        return provided.schedule_enabled
    raw = os.getenv("OGNIVAR_BACKUP_SCHEDULE_ENABLED")
    if raw is None:
        return False
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _safe_database_backend(url_value: str) -> tuple[str, str]:
    try:
        parsed = make_url(url_value)
    except Exception:
        return "invalid", "unknown"
    backend = parsed.get_backend_name()
    sslmode = str(parsed.query.get("sslmode", "")).lower()
    if backend == "sqlite":
        tls_mode = "not_applicable"
    elif sslmode:
        tls_mode = sslmode
    elif (parsed.host or "").lower() in LOCAL_DATABASE_HOSTS:
        tls_mode = "local_unspecified"
    else:
        tls_mode = "unspecified"
    return backend, tls_mode


def build_sanitized_summary(
    settings: Settings,
    *,
    role: str = "api",
    environment: str | None = None,
    backup_settings: BackupSettings | None = None,
) -> dict[str, object]:
    """Return a sanitized configuration summary without secrets, credentials or host identifiers."""
    normalized_role = role.strip().lower()
    normalized_env = (environment or settings.app_env).strip().lower()
    backend, tls_mode = _safe_database_backend(settings.database_url)
    unpooled_backend, unpooled_tls_mode = _safe_database_backend(settings.database_url_unpooled)
    release = ReleaseMetadata(
        app_version=settings.app_version,
        git_revision=settings.app_revision,
        build_timestamp=settings.build_timestamp,
        release_id=settings.release_id,
    )
    summary: dict[str, object] = {
        "role": normalized_role,
        "environment": normalized_env,
        "release": release.as_dict(),
        "database": {
            "backend": backend,
            "tls_mode": tls_mode,
            "unpooled_backend": unpooled_backend,
            "unpooled_tls_mode": unpooled_tls_mode,
            "pool_size": settings.database_pool_size,
            "max_overflow": settings.database_max_overflow,
            "pool_timeout_seconds": settings.database_pool_timeout_seconds,
            "pool_recycle_seconds": settings.database_pool_recycle_seconds,
            "connect_timeout_seconds": settings.database_connect_timeout_seconds,
            "schema_compatibility_check": settings.schema_compatibility_check,
            "readiness_timeout_seconds": settings.readiness_timeout_seconds,
        },
        "secrets_configured": {
            "bootstrap_key": bool(settings.ognivar_bootstrap_key),
            "rate_limit_hash_key": bool(settings.ognivar_rate_limit_hash_key),
            "webhook_signing_key": bool(settings.ognivar_webhook_signing_key),
            "github_integration_key": bool(settings.ognivar_github_integration_key),
            "email_api_key": bool(settings.ognivar_email_api_key),
            "identity_token_key": bool(settings.ognivar_identity_token_key),
            "mfa_encryption_key": bool(settings.ognivar_mfa_encryption_key),
            "mfa_previous_key": bool(settings.ognivar_mfa_encryption_key_previous),
            "metrics_token": bool(settings.metrics_token),
        },
        "bootstrap_enabled": settings.bootstrap_enabled,
        "public_action_base_url_configured": bool(settings.ognivar_public_action_base_url),
        "metrics_enabled": settings.metrics_enabled,
        "worker_metrics_enabled": settings.worker_metrics_port > 0,
        "log_level": settings.log_level,
        "shutdown_grace_seconds": settings.shutdown_grace_seconds,
        "worker_poll_seconds": settings.worker_poll_seconds,
        "worker_lease_seconds": settings.worker_lease_seconds,
        "max_check_batch": settings.max_check_batch,
        "backup": None,
    }
    candidate = backup_settings
    if candidate is None:
        try:
            candidate = load_backup_settings()
        except BackupError:
            candidate = None
    if candidate is not None:
        summary["backup"] = candidate.without_secrets()
    return summary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate OGNIVAR runtime configuration.")
    parser.add_argument(
        "--role", choices=VALID_ROLES, default=os.getenv("OGNIVAR_RUNTIME_ROLE", "api")
    )
    parser.add_argument("--environment", default=None)
    parser.add_argument("--json", action="store_true", help="emit sanitized JSON")
    parser.add_argument("--summary", action="store_true", help="include sanitized summary")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    result = validate_runtime_configuration(role=args.role, environment=args.environment)
    payload: dict[str, object] = result.to_dict()
    if args.summary:
        try:
            settings = get_settings()
            payload["summary"] = build_sanitized_summary(
                settings, role=result.role, environment=result.environment
            )
        except ValueError:
            payload["summary"] = None
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            f"runtime configuration: valid={str(result.valid).lower()} "
            f"role={result.role} environment={result.environment}"
        )
        for issue in (*result.errors, *result.warnings):
            print(f"{issue.severity}: {issue.code} [{issue.setting}] {issue.message}")
        if args.summary and payload.get("summary"):
            print(json.dumps(payload["summary"], sort_keys=True))
    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
