"""Machine-readable production environment inventory and sanitized operator CLI.

The inventory is metadata about environment variables consumed by existing configuration
loaders. It never stores or prints configuration values.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass

from app.runtime_config import (
    ENVIRONMENTS,
    VALID_ROLES,
    build_sanitized_summary,
    normalize_environment,
    normalize_role,
    validate_runtime_configuration,
)

INVENTORY_SCHEMA_VERSION = "1.0"
ALL_ROLES = ("api", "worker", "migration", "backup", "operations")
RUNTIME_ENVIRONMENTS = ("development", "test", "staging", "production")
STRICT_ENVIRONMENTS = ("staging", "production")
ENV_PREFIXES = (
    "OGNIVAR_",
    "DATABASE_",
    "APP_",
    "WORKER_",
    "CHECK_",
    "MAX_",
    "TELEMETRY_",
    "WEBHOOK_",
    "EMAIL_",
    "POSTGRES_",
)


@dataclass(frozen=True)
class EnvironmentSetting:
    name: str
    category: str
    roles: tuple[str, ...]
    required_environments: tuple[str, ...] = ()
    secret: bool = False
    secret_classification: str = "none"
    validation_category: str = "runtime"
    safe_default_available: bool = True
    conditional: str | None = None
    owner: str = "platform"
    displayable: bool = True
    description: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "roles": list(self.roles),
            "required_environments": list(self.required_environments),
            "secret": self.secret,
            "secret_classification": self.secret_classification,
            "validation_category": self.validation_category,
            "safe_default_available": self.safe_default_available,
            "conditional": self.conditional,
            "owner": self.owner,
            "displayable": self.displayable,
            "description": self.description,
        }


def _item(
    name: str,
    category: str,
    roles: tuple[str, ...] = ALL_ROLES,
    *,
    required_environments: tuple[str, ...] = (),
    secret: bool = False,
    secret_classification: str = "none",
    validation_category: str = "runtime",
    safe_default_available: bool = True,
    conditional: str | None = None,
    owner: str = "platform",
    displayable: bool | None = None,
    description: str = "",
) -> EnvironmentSetting:
    return EnvironmentSetting(
        name=name,
        category=category,
        roles=roles,
        required_environments=required_environments,
        secret=secret,
        secret_classification=secret_classification,
        validation_category=validation_category,
        safe_default_available=safe_default_available,
        conditional=conditional,
        owner=owner,
        displayable=(not secret) if displayable is None else displayable,
        description=description,
    )


_DATABASE = ("api", "worker", "migration", "backup", "operations")
_BACKUP = ("backup", "worker")
_API_WORKER = ("api", "worker")

INVENTORY: tuple[EnvironmentSetting, ...] = (
    _item(
        "APP_ENV",
        "common",
        required_environments=RUNTIME_ENVIRONMENTS,
        validation_category="environment",
        safe_default_available=False,
        owner="operations",
        description="Explicit runtime environment identity.",
    ),
    _item("APP_NAME", "common", validation_category="runtime", owner="application"),
    _item(
        "DATABASE_URL",
        "common",
        roles=_DATABASE,
        required_environments=RUNTIME_ENVIRONMENTS,
        secret=True,
        secret_classification="database_credential",
        validation_category="database",
        safe_default_available=False,
        owner="database",
        description="Runtime PostgreSQL URL; must include TLS for remote production hosts.",
    ),
    _item(
        "DATABASE_URL_UNPOOLED",
        "common",
        roles=_DATABASE,
        secret=True,
        secret_classification="database_credential",
        validation_category="database",
        safe_default_available=True,
        conditional="Required for migration/backup roles without a Neon-style pooler concern.",
        owner="database",
        description="Direct PostgreSQL URL for migrations and backups; never a pooler host.",
    ),
    _item(
        "DATABASE_POOL_SIZE",
        "common",
        roles=_DATABASE,
        validation_category="database",
        owner="database",
    ),
    _item(
        "DATABASE_MAX_OVERFLOW",
        "common",
        roles=_DATABASE,
        validation_category="database",
        owner="database",
    ),
    _item(
        "DATABASE_POOL_TIMEOUT_SECONDS",
        "common",
        roles=_DATABASE,
        validation_category="database",
        owner="database",
    ),
    _item(
        "DATABASE_POOL_RECYCLE_SECONDS",
        "common",
        roles=_DATABASE,
        validation_category="database",
        owner="database",
    ),
    _item(
        "DATABASE_CONNECT_TIMEOUT_SECONDS",
        "common",
        roles=_DATABASE,
        validation_category="database",
        owner="database",
    ),
    _item(
        "OGNIVAR_BOOTSTRAP_KEY",
        "api",
        roles=("api", "operations"),
        required_environments=STRICT_ENVIRONMENTS,
        secret=True,
        secret_classification="bootstrap_credential",
        validation_category="secret",
        safe_default_available=False,
        conditional="Required while OGNIVAR_BOOTSTRAP_ENABLED is true.",
        owner="security",
        description="Provisioning-only header credential; disable after bootstrap.",
    ),
    _item(
        "OGNIVAR_BOOTSTRAP_ENABLED",
        "api",
        roles=("api", "operations"),
        validation_category="secret",
        safe_default_available=False,
        owner="security",
    ),
    _item(
        "OGNIVAR_RATE_LIMIT_HASH_KEY",
        "api",
        roles=("api",),
        secret=True,
        secret_classification="api_auth_hmac",
        validation_category="secret",
        conditional="Falls back to OGNIVAR_BOOTSTRAP_KEY when unset.",
        owner="security",
    ),
    _item("CHECK_TIMEOUT_SECONDS", "worker", roles=("worker",), owner="application"),
    _item("WORKER_POLL_SECONDS", "worker", roles=("worker",), owner="operations"),
    _item("WORKER_LEASE_SECONDS", "worker", roles=("worker",), owner="operations"),
    _item("MAX_CHECK_BATCH", "worker", roles=("worker",), owner="operations"),
    _item(
        "OGNIVAR_WEBHOOK_SIGNING_KEY",
        "integration",
        roles=("api", "worker"),
        secret=True,
        secret_classification="webhook_secret",
        validation_category="secret",
        conditional="Required to sign webhook deliveries.",
        owner="security",
    ),
    _item(
        "OGNIVAR_GITHUB_INTEGRATION_KEY",
        "integration",
        roles=("api",),
        secret=True,
        secret_classification="integration_api_key",
        validation_category="secret",
        conditional="Required when GitHub deployment ingestion is enabled.",
        owner="security",
    ),
    _item(
        "WEBHOOK_TIMEOUT_SECONDS",
        "integration",
        roles=_API_WORKER,
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_EMAIL_API_KEY",
        "integration",
        roles=("worker",),
        secret=True,
        secret_classification="integration_api_key",
        validation_category="secret",
        conditional="Required when email delivery is enabled.",
        owner="security",
    ),
    _item(
        "OGNIVAR_EMAIL_FROM",
        "integration",
        roles=("worker",),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "EMAIL_TIMEOUT_SECONDS",
        "integration",
        roles=("worker",),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_PUBLIC_ACTION_BASE_URL",
        "networking",
        roles=("api", "worker"),
        validation_category="networking",
        owner="operations",
        description=(
            "Public HTTPS base URL for identity action links; no query/fragment/credentials."
        ),
    ),
    _item(
        "OGNIVAR_IDENTITY_TOKEN_KEY",
        "api",
        roles=("api", "worker"),
        secret=True,
        secret_classification="identity_hmac",
        validation_category="secret",
        conditional="Falls back to rate-limit or bootstrap keys when unset.",
        owner="security",
    ),
    _item(
        "OGNIVAR_EMAIL_VERIFICATION_TOKEN_MINUTES",
        "api",
        roles=("api", "worker"),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_PASSWORD_RESET_TOKEN_MINUTES",
        "api",
        roles=("api", "worker"),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_MFA_ENCRYPTION_KEY",
        "api",
        roles=("api",),
        secret=True,
        secret_classification="encryption_key",
        validation_category="secret",
        safe_default_available=False,
        conditional="Required on API processes serving MFA routes; routes fail closed otherwise.",
        owner="security",
        description="Active AES-256-GCM key material (>=32 chars) for MFA secrets.",
    ),
    _item(
        "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS",
        "api",
        roles=("api",),
        secret=True,
        secret_classification="encryption_key",
        validation_category="secret",
        safe_default_available=False,
        conditional="Rotation only; requires an active current MFA key.",
        owner="security",
    ),
    _item(
        "OGNIVAR_MFA_CHALLENGE_MINUTES",
        "api",
        roles=("api",),
        validation_category="runtime",
        owner="security",
    ),
    _item(
        "OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS",
        "worker",
        roles=("api", "worker"),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS",
        "worker",
        roles=("api", "worker"),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE",
        "worker",
        roles=("api", "worker"),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "TELEMETRY_RETENTION_DAYS",
        "worker",
        roles=("worker",),
        validation_category="runtime",
        owner="application",
    ),
    _item(
        "OGNIVAR_TRUSTED_PROXY_HOSTS",
        "networking",
        roles=("api",),
        validation_category="networking",
        owner="security",
        description="Explicit trusted proxy IP/CIDR list; wildcards are rejected.",
    ),
    _item("OGNIVAR_METRICS_ENABLED", "monitoring", roles=_API_WORKER, owner="operations"),
    _item(
        "OGNIVAR_METRICS_ALLOWED_HOSTS",
        "monitoring",
        roles=_API_WORKER,
        validation_category="networking",
        owner="operations",
    ),
    _item(
        "OGNIVAR_METRICS_TOKEN",
        "monitoring",
        roles=_API_WORKER,
        secret=True,
        secret_classification="metrics_token",
        validation_category="secret",
        conditional="Recommended whenever metrics endpoints are reachable on a network.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_WORKER_METRICS_HOST",
        "monitoring",
        roles=("worker",),
        validation_category="networking",
        owner="operations",
    ),
    _item("OGNIVAR_WORKER_METRICS_PORT", "monitoring", roles=("worker",), owner="operations"),
    _item("OGNIVAR_LOG_LEVEL", "common", roles=_API_WORKER, owner="operations"),
    _item(
        "OGNIVAR_SHUTDOWN_GRACE_SECONDS",
        "common",
        roles=_API_WORKER,
        validation_category="runtime",
        owner="operations",
    ),
    _item(
        "OGNIVAR_READINESS_TIMEOUT_SECONDS",
        "common",
        roles=_API_WORKER,
        validation_category="runtime",
        owner="operations",
    ),
    _item(
        "OGNIVAR_SCHEMA_COMPATIBILITY_CHECK",
        "common",
        roles=_API_WORKER,
        required_environments=STRICT_ENVIRONMENTS,
        validation_category="migration",
        safe_default_available=True,
        conditional="Defaults to true in production/prod and false elsewhere.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_APP_VERSION",
        "release",
        roles=_API_WORKER,
        validation_category="release",
        owner="release",
    ),
    _item(
        "OGNIVAR_APP_REVISION",
        "release",
        roles=_API_WORKER,
        validation_category="release",
        safe_default_available=False,
        conditional="Required for deployment release identity verification.",
        owner="release",
    ),
    _item(
        "OGNIVAR_BUILD_TIMESTAMP",
        "release",
        roles=_API_WORKER,
        validation_category="release",
        safe_default_available=False,
        conditional="Required for deployment release identity verification.",
        owner="release",
    ),
    _item(
        "OGNIVAR_RELEASE_ID",
        "release",
        roles=_API_WORKER,
        validation_category="release",
        safe_default_available=False,
        conditional="Derived from version and revision when unset; required for verification.",
        owner="release",
    ),
    _item("OGNIVAR_RUNTIME_ROLE", "deployment", roles=("operations",), owner="operations"),
    _item(
        "OGNIVAR_BACKUP_STORAGE_BACKEND",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_DIR",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_ENDPOINT",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        safe_default_available=False,
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_BUCKET",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        safe_default_available=False,
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_REGION",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_PREFIX",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_ACCESS_KEY",
        "backup",
        roles=_BACKUP,
        secret=True,
        secret_classification="backup_credential",
        validation_category="secret",
        safe_default_available=False,
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_SECRET_KEY",
        "backup",
        roles=_BACKUP,
        secret=True,
        secret_classification="backup_credential",
        validation_category="secret",
        safe_default_available=False,
        conditional="Required when OGNIVAR_BACKUP_STORAGE_BACKEND=s3.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_SESSION_TOKEN",
        "backup",
        roles=_BACKUP,
        secret=True,
        secret_classification="backup_credential",
        validation_category="secret",
        safe_default_available=False,
        conditional="Optional temporary credential for assume-role storage sessions.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_ENCRYPTION_REQUIRED",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="security",
    ),
    _item(
        "OGNIVAR_BACKUP_ENCRYPTION_KEY",
        "backup",
        roles=_BACKUP,
        required_environments=STRICT_ENVIRONMENTS,
        secret=True,
        secret_classification="backup_encryption_key",
        validation_category="secret",
        safe_default_available=False,
        conditional="Required for production backup operations and when scheduled backups run.",
        owner="security",
    ),
    _item(
        "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS",
        "backup",
        roles=_BACKUP,
        secret=True,
        secret_classification="backup_encryption_key",
        validation_category="secret",
        safe_default_available=False,
        conditional="Rotation only; keep until recovery verification with current key passes.",
        owner="security",
    ),
    _item(
        "OGNIVAR_BACKUP_SCHEDULE_ENABLED",
        "backup",
        roles=("worker",),
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES",
        "backup",
        roles=("worker",),
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_SOURCE_ENV",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
        description="Name of the environment variable holding the direct backup source URL.",
    ),
    _item(
        "OGNIVAR_BACKUP_TIMEOUT_SECONDS",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_RETENTION_APPLY",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_STATE_DIR",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS",
        "backup",
        roles=_BACKUP,
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_PG_DUMP",
        "backup",
        roles=("backup", "operations"),
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "OGNIVAR_PG_RESTORE",
        "backup",
        roles=("backup", "operations"),
        validation_category="backup",
        owner="operations",
    ),
    _item(
        "POSTGRES_DB",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        safe_default_available=False,
        conditional="Local Compose development and rehearsal only.",
        owner="operations",
    ),
    _item(
        "POSTGRES_USER",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        safe_default_available=False,
        conditional="Local Compose development and rehearsal only.",
        owner="operations",
    ),
    _item(
        "POSTGRES_PASSWORD",
        "deployment",
        roles=("operations",),
        secret=True,
        secret_classification="database_credential",
        validation_category="deployment",
        safe_default_available=False,
        conditional="Local Compose development and rehearsal only; never for production.",
        owner="operations",
    ),
    _item(
        "OGNIVAR_API_PUBLISHED_PORT",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        owner="operations",
    ),
    _item(
        "OGNIVAR_PROMETHEUS_TOKEN_FILE",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        owner="operations",
    ),
    _item(
        "OGNIVAR_IMAGE",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        safe_default_available=False,
        conditional="Production Compose image reference; must be supplied externally.",
        owner="release",
    ),
    _item(
        "OGNIVAR_ENV_FILE",
        "deployment",
        roles=("operations",),
        validation_category="deployment",
        safe_default_available=False,
        conditional="Production Compose environment file path; supplied externally.",
        owner="operations",
    ),
)

INVENTORY_BY_NAME: dict[str, EnvironmentSetting] = {
    item.name: item for item in sorted(INVENTORY, key=lambda entry: entry.name)
}


def inventory_items(
    *, role: str | None = None, environment: str | None = None
) -> list[EnvironmentSetting]:
    normalized_role = normalize_role(role) if role else None
    items = []
    for item in INVENTORY_BY_NAME.values():
        if normalized_role and normalized_role not in item.roles:
            continue
        items.append(item)
    return items


def unknown_environment_names(environ: dict[str, str] | None = None) -> list[str]:
    """Return sorted configuration-like environment variable names not in the inventory."""
    source = os.environ if environ is None else environ
    unknown = []
    for name in source:
        if name in INVENTORY_BY_NAME:
            continue
        if name.startswith(ENV_PREFIXES):
            unknown.append(name)
    return sorted(unknown)


def build_inventory_payload(
    *,
    role: str | None = None,
    environment: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, object]:
    source = os.environ if environ is None else environ
    normalized_env = normalize_environment(environment) if environment else None
    items = []
    for item in inventory_items(role=role, environment=environment):
        payload = item.to_dict()
        payload["configured"] = item.name in source
        payload["required_in_environment"] = bool(
            normalized_env and normalized_env in item.required_environments
        )
        items.append(payload)
    return {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "role": normalize_role(role) if role else None,
        "environment": normalized_env,
        "item_count": len(items),
        "items": items,
        "unknown_environment_names": unknown_environment_names(source),
    }


def missing_configuration_report(
    *,
    role: str = "api",
    environment: str | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, object]:
    """Report missing/invalid settings by name only using existing runtime validation."""
    source = os.environ if environ is None else environ
    normalized_role = normalize_role(role)
    normalized_env = normalize_environment(environment) if environment else None
    validation = validate_runtime_configuration(role=normalized_role, environment=normalized_env)
    effective_env = validation.environment
    missing: list[dict[str, object]] = []
    seen: set[str] = set()
    for issue in validation.errors:
        if issue.setting in seen:
            continue
        seen.add(issue.setting)
        missing.append(
            {
                "name": issue.setting,
                "reason": "validation_error",
                "issue_codes": sorted(
                    {entry.code for entry in validation.errors if entry.setting == issue.setting}
                ),
            }
        )
    for item in inventory_items(role=normalized_role):
        if item.name in seen:
            continue
        if effective_env not in item.required_environments:
            continue
        if item.conditional and item.name == "OGNIVAR_BOOTSTRAP_KEY":
            continue
        if item.safe_default_available:
            continue
        if item.name not in source:
            seen.add(item.name)
            missing.append({"name": item.name, "reason": "not_configured", "issue_codes": []})
    missing.sort(key=lambda entry: str(entry["name"]))
    return {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "role": normalized_role,
        "environment": effective_env,
        "valid": validation.valid,
        "missing_required": missing,
        "validation": validation.to_dict(),
        "unknown_environment_names": unknown_environment_names(source),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Emit the sanitized OGNIVAR production environment inventory."
    )
    parser.add_argument("--role", choices=VALID_ROLES, default=None)
    parser.add_argument("--environment", choices=sorted(ENVIRONMENTS), default=None)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--missing",
        action="store_true",
        help="report missing/invalid required settings for the role/environment",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="include the sanitized runtime configuration summary",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.missing:
            payload = missing_configuration_report(
                role=args.role or "api", environment=args.environment
            )
        else:
            payload = build_inventory_payload(role=args.role, environment=args.environment)
        if args.summary:
            try:
                from app.config import get_settings

                settings = get_settings()
                payload["summary"] = build_sanitized_summary(
                    settings,
                    role=args.role or "api",
                    environment=args.environment or payload.get("environment"),
                )
            except ValueError:
                payload["summary"] = None
    except ValueError as exc:
        print(f"environment inventory: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    elif args.missing:
        print(
            "environment inventory missing report: "
            f"role={payload['role']} environment={payload['environment']} "
            f"valid={str(payload['valid']).lower()}"
        )
        for entry in payload["missing_required"]:
            codes = ",".join(entry["issue_codes"]) or entry["reason"]
            print(f"missing: {entry['name']} ({codes})")
        for name in payload["unknown_environment_names"]:
            print(f"unknown: {name}")
        if payload.get("summary"):
            print(json.dumps(payload["summary"], sort_keys=True))
    else:
        print(
            f"environment inventory: items={payload['item_count']} "
            f"role={payload['role'] or 'all'} environment={payload['environment'] or 'all'}"
        )
        for item in payload["items"]:
            flags = []
            if item["secret"]:
                flags.append(f"secret={item['secret_classification']}")
            if item["conditional"]:
                flags.append("conditional")
            if item["required_in_environment"]:
                flags.append("required")
            print(
                f"{item['name']} category={item['category']} roles={','.join(item['roles'])} "
                f"{' '.join(flags)}".rstrip()
            )
        for name in payload["unknown_environment_names"]:
            print(f"unknown: {name}")
        if payload.get("summary"):
            print(json.dumps(payload["summary"], sort_keys=True))
    if args.missing:
        return 0 if payload["valid"] and not payload["missing_required"] else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
