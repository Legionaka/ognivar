"""Read-only production database connectivity and schema deployment preflight."""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass

from sqlalchemy import inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from app.config import Settings, get_settings, is_neon_pooled_url, require_direct_migration_url
from app.database import build_engine
from app.migrations import (
    EXIT_CONNECTION_ERROR,
    EXIT_CURRENT,
    EXIT_UNKNOWN_REVISION,
    classify_migration_state,
    inspect_database_revisions_connection,
    repository_heads,
)
from app.runtime_config import (
    PRODUCTION_ENVIRONMENTS,
    normalize_environment,
    normalize_role,
    validate_runtime_configuration,
)

DATABASE_PREFLIGHT_VERSION = "1.0"
EXIT_CONFIG_INVALID = 1
LOCAL_DATABASE_HOSTS = {"localhost", "127.0.0.1", "::1", "db"}


@dataclass(frozen=True)
class DatabaseTarget:
    role: str
    environment: str
    setting_name: str
    url: str  # never serialize


def select_database_target(
    settings: Settings, *, role: str, environment: str | None
) -> DatabaseTarget:
    normalized_role = normalize_role(role)
    raw_env = environment if environment is not None else settings.app_env
    normalized_env = normalize_environment(raw_env)
    direct_roles = normalized_role in {"migration", "backup"}
    setting_name = "DATABASE_URL_UNPOOLED" if direct_roles else "DATABASE_URL"
    url = settings.database_url_unpooled if direct_roles else settings.database_url
    return DatabaseTarget(
        role=normalized_role,
        environment=normalized_env,
        setting_name=setting_name,
        url=url,
    )


def _host_category(host: str) -> str:
    lowered = (host or "").lower()
    if not lowered:
        return "missing"
    if lowered in {"localhost", "127.0.0.1", "::1"}:
        return "local_loopback"
    if lowered == "db":
        return "local_compose"
    return "remote"


def _tls_classification(backend: str, host: str, sslmode: str) -> tuple[str, str]:
    if backend == "sqlite":
        return "not_applicable", "not_applicable"
    normalized = sslmode.lower()
    if not normalized:
        if host.lower() in LOCAL_DATABASE_HOSTS:
            return "local_unspecified", "unspecified"
        return "unspecified", "unspecified"
    verification = {
        "verify-full": "full",
        "verify-ca": "ca_only",
        "require": "encrypted_no_verification",
        "prefer": "opportunistic",
        "allow": "opportunistic",
        "disable": "disabled",
    }.get(normalized, "unknown")
    return normalized, verification


def build_database_profile(
    settings: Settings, *, role: str = "api", environment: str | None = None
) -> dict[str, object]:
    """Return a sanitized database configuration profile without hostnames or credentials."""
    target = select_database_target(settings, role=role, environment=environment)
    profile: dict[str, object] = {
        "role": target.role,
        "environment": target.environment,
        "setting": target.setting_name,
        "valid_url": False,
        "backend": "invalid",
        "host_category": "unknown",
        "tls_mode": "unknown",
        "tls_verification": "unknown",
        "pooled_endpoint": False,
        "direct_url_required": target.role in {"migration", "backup"},
        "poolclass": "unknown",
        "pool_pre_ping": True,
        "pool_size": settings.database_pool_size,
        "max_overflow": settings.database_max_overflow,
        "pool_timeout_seconds": settings.database_pool_timeout_seconds,
        "pool_recycle_seconds": settings.database_pool_recycle_seconds,
        "connect_timeout_seconds": settings.database_connect_timeout_seconds,
        "readiness_timeout_seconds": settings.readiness_timeout_seconds,
        "schema_compatibility_check": settings.schema_compatibility_check,
        "connection_budget": {
            "runtime_pool_max_per_replica": None,
            "null_pool_for_neon_pooler": False,
            "migration_uses_direct_connection": True,
            "graceful_engine_disposal": True,
            "notes": [
                "API, worker, and migration roles have separate connection budgets.",
                "Neon pooled endpoints use NullPool to avoid double pooling on PgBouncer.",
                "Provider connection limits must be validated in the target environment.",
            ],
        },
    }
    try:
        parsed = make_url(target.url)
    except Exception:
        return profile
    backend = parsed.get_backend_name()
    host = parsed.host or ""
    sslmode = str(parsed.query.get("sslmode", ""))
    tls_mode, verification = _tls_classification(backend, host, sslmode)
    pooled = backend == "postgresql" and is_neon_pooled_url(target.url)
    if backend == "postgresql":
        poolclass = NullPool.__name__ if pooled else "QueuePool"
        pool_max = None if pooled else settings.database_pool_size + settings.database_max_overflow
    else:
        poolclass = "DefaultPool"
        pool_max = None
    profile.update(
        {
            "valid_url": True,
            "backend": backend,
            "host_category": _host_category(host),
            "tls_mode": tls_mode,
            "tls_verification": verification,
            "pooled_endpoint": pooled,
            "poolclass": poolclass,
        }
    )
    profile["connection_budget"] = {
        **profile["connection_budget"],
        "runtime_pool_max_per_replica": pool_max,
        "null_pool_for_neon_pooler": pooled,
    }
    return profile


def _database_issue_settings(target: DatabaseTarget) -> set[str]:
    names = {target.setting_name, "DATABASE_URL", "DATABASE_URL_UNPOOLED", "APP_ENV"}
    return names


def configuration_checks(
    settings: Settings, *, role: str = "api", environment: str | None = None
) -> list[dict[str, object]]:
    target = select_database_target(settings, role=role, environment=environment)
    validation = validate_runtime_configuration(
        settings, role=target.role, environment=target.environment
    )
    relevant = [
        issue
        for issue in validation.errors + validation.warnings
        if issue.setting in _database_issue_settings(target)
        or issue.code
        in {
            "pooled_migration_url",
            "database_tls_required",
            "database_password_missing",
            "non_postgresql_in_production",
            "missing_database_host",
            "unsupported_database_backend",
            "invalid_database_url",
        }
    ]
    checks: list[dict[str, object]] = []
    seen_codes: set[tuple[str, str]] = set()
    for issue in relevant:
        key = (issue.code, issue.setting)
        if key in seen_codes:
            continue
        seen_codes.add(key)
        checks.append(
            {
                "id": f"database.{issue.code}.{issue.setting.lower()}",
                "status": "FAIL" if issue.severity == "error" else "WARN",
                "severity": "error" if issue.severity == "error" else "warning",
                "reason": issue.message,
                "remediation": (
                    "Correct the setting according to docs/operations/production-database.md."
                ),
            }
        )
    profile = build_database_profile(settings, role=target.role, environment=target.environment)
    if profile["tls_verification"] in {"encrypted_no_verification", "opportunistic"}:
        checks.append(
            {
                "id": "database.tls_verification_limited",
                "status": "WARN",
                "severity": "warning",
                "reason": "remote database TLS does not verify the server certificate",
                "remediation": (
                    "Prefer sslmode=verify-full with a trusted CA bundle where supported."
                ),
            }
        )
    if profile["host_category"] == "remote" and target.environment in PRODUCTION_ENVIRONMENTS:
        if profile["tls_verification"] != "full":
            # Existing validation allows require/verify-ca; surface a warning without weakening.
            if not any(check["id"].startswith("database.database_tls") for check in checks):
                checks.append(
                    {
                        "id": "database.tls_certificate_verification",
                        "status": "WARN",
                        "severity": "warning",
                        "reason": "production remote database does not use verify-full",
                        "remediation": "Use sslmode=verify-full with a trusted CA bundle.",
                    }
                )
    if not checks:
        checks.append(
            {
                "id": "database.configuration",
                "status": "PASS",
                "severity": "info",
                "reason": "database configuration accepted for role/environment",
                "remediation": "",
            }
        )
    return checks


def database_preflight_report(
    settings: Settings | None = None,
    *,
    role: str = "api",
    environment: str | None = None,
) -> dict[str, object]:
    """Validate database configuration without opening any connection."""
    settings = settings or get_settings()
    target = select_database_target(settings, role=role, environment=environment)
    checks = configuration_checks(settings, role=target.role, environment=target.environment)
    errors = [check for check in checks if check["status"] == "FAIL"]
    warnings = [check for check in checks if check["status"] == "WARN"]
    return {
        "schema_version": DATABASE_PREFLIGHT_VERSION,
        "mode": "configuration_only",
        "role": target.role,
        "environment": target.environment,
        "profile": build_database_profile(
            settings, role=target.role, environment=target.environment
        ),
        "checks": checks,
        "valid": not errors,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "exit_code": EXIT_CONFIG_INVALID if errors else 0,
        "schema": {
            "status": "not_checked",
            "schema_compatible": None,
            "current_revisions": [],
            "repository_heads": list(repository_heads()),
        },
        "mutations_performed": False,
    }


def _inspect_schema_on_connection(connection) -> dict[str, object]:
    current_revisions = inspect_database_revisions_connection(connection)
    inspector = inspect(connection)
    application_tables = [
        table
        for table in inspector.get_table_names()
        if table != "alembic_version" and not table.startswith("sqlite_")
    ]
    heads = repository_heads()
    result = classify_migration_state(
        current_revisions,
        heads,
        fresh_database=not current_revisions and not application_tables,
    )
    return result.to_dict()


def connectivity_preflight(
    settings: Settings | None = None,
    *,
    role: str = "api",
    environment: str | None = None,
    timeout_seconds: float | None = None,
    check_schema: bool = True,
) -> dict[str, object]:
    """Optionally test database connectivity read-only and classify schema compatibility.

    Never applies migrations, creates tables or modifies roles. Configuration errors
    prevent any connection attempt.
    """
    settings = settings or get_settings()
    target = select_database_target(settings, role=role, environment=environment)
    if timeout_seconds is not None and not 0.1 <= timeout_seconds <= 30.0:
        raise ValueError("timeout must be between 0.1 and 30 seconds")
    config_report = database_preflight_report(
        settings, role=target.role, environment=target.environment
    )
    if not config_report["valid"]:
        return {
            **config_report,
            "mode": "connectivity",
            "checks": [
                *config_report["checks"],
                {
                    "id": "database.connection",
                    "status": "SKIPPED",
                    "severity": "warning",
                    "reason": "configuration_invalid",
                    "remediation": "Correct database configuration before connecting.",
                },
            ],
            "connection": {"status": "SKIPPED", "reason": "configuration_invalid"},
            "exit_code": EXIT_CONFIG_INVALID,
        }
    if target.role in {"migration", "backup"}:
        try:
            require_direct_migration_url(target.url)
        except ValueError:
            return {
                **config_report,
                "mode": "connectivity",
                "checks": [
                    *config_report["checks"],
                    {
                        "id": "database.connection",
                        "status": "SKIPPED",
                        "severity": "warning",
                        "reason": "migration_requires_direct_url",
                        "remediation": (
                            "Configure DATABASE_URL_UNPOOLED with the direct PostgreSQL host."
                        ),
                    },
                ],
                "connection": {"status": "SKIPPED", "reason": "migration_requires_direct_url"},
                "exit_code": EXIT_CONFIG_INVALID,
            }
    engine = None
    started = time.perf_counter()
    try:
        engine = build_engine(target.url)
        with engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                timeout_ms = int((timeout_seconds or settings.readiness_timeout_seconds) * 1000)
                connection.execute(text(f"SET statement_timeout = {timeout_ms}"))
            connection.execute(text("SELECT 1")).scalar_one()
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            schema_payload: dict[str, object] = {
                "status": "not_checked",
                "schema_compatible": None,
                "current_revisions": [],
                "repository_heads": list(repository_heads()),
            }
            if check_schema:
                try:
                    schema_payload = _inspect_schema_on_connection(connection)
                except Exception as exc:  # noqa: BLE001 - sanitized schema failure
                    schema_payload = {
                        "status": "inspection_failed",
                        "schema_compatible": False,
                        "current_revisions": [],
                        "repository_heads": list(repository_heads()),
                        "error_type": type(exc).__name__,
                        "exit_code": EXIT_UNKNOWN_REVISION,
                    }
            connection.rollback()
    except Exception as exc:  # noqa: BLE001 - sanitized connectivity failure
        failure_checks = [
            *config_report["checks"],
            {
                "id": "database.connection",
                "status": "FAIL",
                "severity": "error",
                "reason": "database_connection_failed",
                "error_type": type(exc).__name__,
                "remediation": (
                    "Verify network reachability, TLS settings, credentials and PostgreSQL "
                    "service health before retrying."
                ),
            },
        ]
        return {
            **config_report,
            "mode": "connectivity",
            "checks": failure_checks,
            "valid": False,
            "error_count": sum(1 for check in failure_checks if check["status"] == "FAIL"),
            "connection": {
                "status": "FAIL",
                "reason": "database_connection_failed",
                "error_type": type(exc).__name__,
                "latency_ms": None,
            },
            "exit_code": EXIT_CONNECTION_ERROR,
        }
    finally:
        if engine is not None:
            engine.dispose()
    schema_exit = int(
        schema_payload.get(
            "exit_code",
            EXIT_CURRENT if schema_payload["schema_compatible"] else EXIT_UNKNOWN_REVISION,
        )
    )
    schema_ok = schema_payload.get("status") in {"current", "not_checked"}
    exit_code = EXIT_CURRENT
    if not schema_ok:
        exit_code = schema_exit
    checks = list(config_report["checks"])
    if schema_ok:
        checks.append(
            {
                "id": "database.connectivity",
                "status": "PASS",
                "severity": "info",
                "reason": "read-only database connection succeeded",
                "remediation": "",
            }
        )
        if check_schema:
            checks.append(
                {
                    "id": "database.schema",
                    "status": "PASS",
                    "severity": "info",
                    "reason": "database schema matches the single repository head",
                    "remediation": "",
                }
            )
    else:
        checks.append(
            {
                "id": "database.schema",
                "status": "FAIL",
                "severity": "error",
                "reason": f"database schema status is {schema_payload.get('status')}",
                "remediation": (
                    "Run read-only migration preflight and execute the dedicated migration "
                    "role before starting API/worker workloads."
                ),
            }
        )
    return {
        "schema_version": DATABASE_PREFLIGHT_VERSION,
        "mode": "connectivity",
        "role": target.role,
        "environment": target.environment,
        "profile": config_report["profile"],
        "checks": checks,
        "valid": exit_code == EXIT_CURRENT,
        "error_count": sum(1 for check in checks if check["status"] == "FAIL"),
        "warning_count": sum(1 for check in checks if check["status"] == "WARN"),
        "connection": {
            "status": "PASS",
            "reason": "read_only_connection_ok",
            "latency_ms": latency_ms,
        },
        "schema": schema_payload,
        "exit_code": exit_code,
        "mutations_performed": False,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only OGNIVAR database configuration and connectivity preflight."
    )
    parser.add_argument("--role", default="api")
    parser.add_argument("--environment", default=None)
    parser.add_argument(
        "--check-connection",
        action="store_true",
        help="explicitly authorize a read-only connection to the configured database",
    )
    parser.add_argument(
        "--skip-schema",
        action="store_true",
        help="when connecting, skip read-only schema compatibility inspection",
    )
    parser.add_argument("--timeout-seconds", type=float, default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.check_connection:
            report = connectivity_preflight(
                role=args.role,
                environment=args.environment,
                timeout_seconds=args.timeout_seconds,
                check_schema=not args.skip_schema,
            )
        else:
            report = database_preflight_report(role=args.role, environment=args.environment)
    except ValueError as exc:
        print(f"database preflight: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"database preflight: mode={report['mode']} valid={str(report['valid']).lower()} "
            f"role={report['role']} environment={report['environment']} "
            f"exit_code={report['exit_code']}"
        )
        for check in report["checks"]:
            if check["status"] in {"FAIL", "WARN"}:
                print(f"{check['status']}: {check['id']} {check['reason']}")
        schema = report.get("schema", {})
        print(f"schema: status={schema.get('status')}")
    return int(report.get("exit_code", 1))


if __name__ == "__main__":
    raise SystemExit(main())
