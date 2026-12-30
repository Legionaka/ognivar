"""Deployment preflight orchestrating read-only production launch validators."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from app.backup_readiness import backup_readiness_report
from app.config import Settings, get_settings
from app.database_preflight import (
    build_database_profile,
    connectivity_preflight,
    database_preflight_report,
)
from app.deployment_manifest import (
    build_deployment_manifest,
    compare_manifests,
    load_manifest_file,
    manifest_digest,
    validate_manifest,
)
from app.runtime_config import (
    normalize_environment,
    normalize_role,
    validate_runtime_configuration,
)
from app.secret_contract import validate_secret_contract

PREFLIGHT_SCHEMA_VERSION = "1.0"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_USAGE_ERROR = 2
EXIT_NOT_VERIFIED = 3
STRICT_ENVIRONMENTS = {"production", "staging"}
VALID_MODES = ("config-only", "full-local-staging")
CHECK_STATUSES = ("PASS", "FAIL", "WARN", "SKIPPED", "NOT_VERIFIED")


def _severity_for_status(status: str) -> str:
    if status == "FAIL":
        return "error"
    if status in {"WARN", "SKIPPED", "NOT_VERIFIED"}:
        return "warning"
    return "info"


def _check(
    *,
    check_id: str,
    name: str,
    category: str,
    status: str,
    reason: str,
    remediation: str = "",
) -> dict[str, object]:
    if status not in CHECK_STATUSES:
        raise ValueError(f"unsupported check status: {status}")
    return {
        "id": check_id,
        "name": name,
        "category": category,
        "status": status,
        "severity": _severity_for_status(status),
        "reason": reason,
        "remediation": remediation,
    }


def _normalize_external_check(
    entry: dict[str, object], *, name: str, category: str
) -> dict[str, object]:
    status = str(entry.get("status", "FAIL"))
    if status == "NOT_VERIFIED":
        status = "NOT_VERIFIED"
    elif status not in {"PASS", "FAIL", "WARN"}:
        status = "FAIL"
    return _check(
        check_id=str(entry.get("id", f"{category}.check")),
        name=name,
        category=category,
        status=status,
        reason=str(entry.get("reason", "no_reason")),
        remediation=str(entry.get("remediation", "")),
    )


def _release_identity_checks(
    metadata: object,
    *,
    environment: str,
    expected_version: str | None,
    expected_revision: str | None,
    expected_release_id: str | None,
) -> list[dict[str, object]]:
    from app.release import UNAVAILABLE

    checks: list[dict[str, object]] = []
    fields = {
        "app_version": getattr(metadata, "app_version", UNAVAILABLE),
        "git_revision": getattr(metadata, "git_revision", UNAVAILABLE),
        "build_timestamp": getattr(metadata, "build_timestamp", UNAVAILABLE),
        "release_id": getattr(metadata, "release_id", UNAVAILABLE),
    }
    unavailable = sorted(field for field, value in fields.items() if value == UNAVAILABLE)
    if unavailable:
        severity_status = "FAIL" if environment in STRICT_ENVIRONMENTS else "WARN"
        checks.append(
            _check(
                check_id="release.identity_complete",
                name="release identity completeness",
                category="release",
                status=severity_status,
                reason=f"release metadata unavailable fields: {','.join(unavailable)}",
                remediation="Build with OGNIVAR_APP_REVISION, OGNIVAR_BUILD_TIMESTAMP and "
                "OGNIVAR_RELEASE_ID recorded in release metadata.",
            )
        )
    else:
        checks.append(
            _check(
                check_id="release.identity_complete",
                name="release identity completeness",
                category="release",
                status="PASS",
                reason="release version, revision, build timestamp and release id are available",
            )
        )
    expected = {
        "app_version": expected_version,
        "git_revision": expected_revision,
        "release_id": expected_release_id,
    }
    if any(value is not None for value in expected.values()):
        mismatches = [
            field
            for field, wanted in expected.items()
            if wanted is not None and fields[field] != wanted
        ]
        checks.append(
            _check(
                check_id="release.expected_identity",
                name="expected release identity",
                category="release",
                status="PASS" if not mismatches else "FAIL",
                reason=(
                    "release identity matches expected values"
                    if not mismatches
                    else f"release identity mismatch: {','.join(mismatches)}"
                ),
                remediation="Deploy only the release artifact built from the approved revision.",
            )
        )
    return checks


def run_deployment_preflight(
    *,
    settings: Settings | None = None,
    role: str = "api",
    environment: str | None = None,
    mode: str = "config-only",
    check_database: bool = False,
    check_schema: bool = False,
    skip_schema: bool = False,
    check_backup: bool = False,
    manifest_path: str | Path | None = None,
    manifest: dict[str, object] | None = None,
    image: str | None = None,
    expected_version: str | None = None,
    expected_revision: str | None = None,
    expected_release_id: str | None = None,
) -> dict[str, object]:
    """Run deployment preflight checks; never mutates databases, secrets or external state."""
    if mode not in VALID_MODES:
        raise ValueError(f"mode must be one of: {', '.join(VALID_MODES)}")
    settings = settings or get_settings()
    normalized_role = normalize_role(role)
    raw_env = environment if environment is not None else settings.app_env
    normalized_env = normalize_environment(raw_env)
    checks: list[dict[str, object]] = []

    runtime_validation = validate_runtime_configuration(
        settings, role=normalized_role, environment=normalized_env
    )
    for issue in runtime_validation.errors:
        checks.append(
            _check(
                check_id=f"configuration.{issue.code}.{issue.setting.lower()}",
                name=issue.setting,
                category="configuration",
                status="FAIL",
                reason=issue.message,
                remediation=(
                    "Correct runtime configuration; see "
                    "docs/operations/production-configuration.md."
                ),
            )
        )
    for issue in runtime_validation.warnings:
        checks.append(
            _check(
                check_id=f"configuration.{issue.code}.{issue.setting.lower()}",
                name=issue.setting,
                category="configuration",
                status="WARN",
                reason=issue.message,
                remediation="Review the warning before production launch.",
            )
        )
    if not runtime_validation.errors and not runtime_validation.warnings:
        checks.append(
            _check(
                check_id="configuration.valid",
                name="runtime configuration",
                category="configuration",
                status="PASS",
                reason="role-aware runtime configuration is valid",
            )
        )

    secret_report = validate_secret_contract(
        settings, role=normalized_role, environment=normalized_env
    )
    for entry in secret_report.get("errors", []):
        checks.append(
            _check(
                check_id=(
                    f"secrets.{str(entry.get('name', 'contract')).lower()}."
                    f"{entry.get('reason', 'error')}"
                ),
                name=str(entry.get("name", "secret contract")),
                category="secrets",
                status="FAIL",
                reason=str(entry.get("reason", "required secret missing or invalid")),
                remediation="Inject the required secret through the environment contract; never "
                "commit secrets or values.",
            )
        )
    for entry in secret_report.get("warnings", []):
        checks.append(
            _check(
                check_id=(
                    f"secrets.{str(entry.get('name', 'contract')).lower()}."
                    f"{entry.get('reason', 'warning')}"
                ),
                name=str(entry.get("name", "secret contract")),
                category="secrets",
                status="WARN",
                reason=str(entry.get("reason", "conditional secret not configured")),
                remediation="Review role-specific secret requirements before production launch.",
            )
        )
    if not secret_report.get("errors") and not secret_report.get("warnings"):
        checks.append(
            _check(
                check_id="secrets.contract",
                name="secret contract",
                category="secrets",
                status="PASS",
                reason="role-specific secret contract is satisfied",
            )
        )

    db_report = database_preflight_report(
        settings, role=normalized_role, environment=normalized_env
    )
    for entry in db_report["checks"]:
        checks.append(
            _normalize_external_check(entry, name="database configuration", category="database")
        )

    manifest_payload: dict[str, object] | None = None
    try:
        manifest_payload = build_deployment_manifest(
            settings,
            role=normalized_role,
            environment=normalized_env,
            image=image,
        )
    except ValueError as exc:
        checks.append(
            _check(
                check_id="manifest.build",
                name="deployment manifest",
                category="release",
                status="FAIL",
                reason=f"deployment manifest could not be built: {type(exc).__name__}",
                remediation="Validate release identity and configuration identifiers.",
            )
        )
    if manifest_payload is not None:
        manifest_errors = validate_manifest(manifest_payload)
        checks.append(
            _check(
                check_id="release.deployment_manifest",
                name="deployment manifest",
                category="release",
                status="PASS" if not manifest_errors else "FAIL",
                reason=(
                    "deterministic sanitized deployment manifest is valid"
                    if not manifest_errors
                    else "; ".join(manifest_errors)
                ),
                remediation="Correct manifest inputs before deployment.",
            )
        )
        heads = manifest_payload["schema"]["repository_heads"]  # type: ignore[index]
        single_head = bool(manifest_payload["schema"]["single_head"])  # type: ignore[index]
        checks.append(
            _check(
                check_id="release.repository_heads",
                name="Alembic repository heads",
                category="release",
                status="PASS" if single_head else "FAIL",
                reason=(
                    f"single repository head available: {', '.join(heads)}"
                    if single_head
                    else "repository must declare exactly one Alembic head"
                ),
                remediation="Resolve Alembic multiple heads before building or deploying.",
            )
        )
    from app.release import load_release_metadata

    try:
        metadata = load_release_metadata()
    except ValueError as exc:
        metadata = None
        checks.append(
            _check(
                check_id="release.metadata_invalid",
                name="release metadata",
                category="release",
                status="FAIL",
                reason=f"release metadata is invalid: {type(exc).__name__}",
                remediation="Set valid release metadata environment variables.",
            )
        )
    if metadata is not None:
        checks.extend(
            _release_identity_checks(
                metadata,
                environment=normalized_env,
                expected_version=expected_version,
                expected_revision=expected_revision,
                expected_release_id=expected_release_id,
            )
        )

    supplied_manifest: dict[str, object] | None = manifest
    if manifest_path is not None:
        try:
            supplied_manifest = load_manifest_file(manifest_path)
        except (OSError, ValueError) as exc:
            checks.append(
                _check(
                    check_id="manifest.supplied_load",
                    name="supplied deployment manifest",
                    category="release",
                    status="FAIL",
                    reason=f"supplied manifest could not be loaded: {type(exc).__name__}",
                    remediation="Provide a JSON deployment manifest generated by release tooling.",
                )
            )
    if supplied_manifest is not None:
        supplied_errors = validate_manifest(supplied_manifest)
        checks.append(
            _check(
                check_id="manifest.supplied_valid",
                name="supplied deployment manifest",
                category="release",
                status="PASS" if not supplied_errors else "FAIL",
                reason=(
                    "supplied deployment manifest is valid"
                    if not supplied_errors
                    else "; ".join(supplied_errors)
                ),
                remediation="Regenerate the deployment manifest with matching release tooling.",
            )
        )
        if manifest_payload is not None:
            comparison = compare_manifests(supplied_manifest, manifest_payload)
            differences = [str(item["field"]) for item in comparison.get("differences", [])]
            checks.append(
                _check(
                    check_id="manifest.matches_runtime",
                    name="deployment manifest compatibility",
                    category="release",
                    status="PASS" if comparison["compatible"] else "FAIL",
                    reason=(
                        "expected manifest matches built runtime manifest"
                        if comparison["compatible"]
                        else f"manifest differences: {','.join(differences) or 'validation'}"
                    ),
                    remediation="Verify environment, role, release identity, image digest, schema "
                    "revision and contract versions before deployment.",
                )
            )

    database_requested = check_database or check_schema or mode == "full-local-staging"
    if database_requested:
        if not (check_database or check_schema):
            checks.append(
                _check(
                    check_id="database.connectivity",
                    name="database connectivity",
                    category="database",
                    status="SKIPPED",
                    reason="database connectivity requires explicit --check-database authorization",
                    remediation="Run with --check-database against an authorized target.",
                )
            )
            checks.append(
                _check(
                    check_id="database.schema",
                    name="database schema compatibility",
                    category="database",
                    status="SKIPPED",
                    reason="schema compatibility requires an authorized read-only connection",
                    remediation=(
                        "Run with --check-database (or --check-schema) against an "
                        "authorized target."
                    ),
                )
            )
        else:
            run_schema = not skip_schema and (check_schema or check_database)
            connectivity = connectivity_preflight(
                settings,
                role=normalized_role,
                environment=normalized_env,
                check_schema=run_schema,
            )
            connection = connectivity.get("connection", {})
            connection_status = connection.get("status")
            if connection_status == "PASS":
                checks.append(
                    _check(
                        check_id="database.connectivity",
                        name="database connectivity",
                        category="database",
                        status="PASS",
                        reason=(
                            "read-only connection succeeded; latency_ms="
                            f"{connection.get('latency_ms')}"
                        ),
                    )
                )
            elif connection_status == "SKIPPED":
                checks.append(
                    _check(
                        check_id="database.connectivity",
                        name="database connectivity",
                        category="database",
                        status="SKIPPED",
                        reason=str(connection.get("reason", "connection skipped")),
                        remediation="Correct database configuration before connecting.",
                    )
                )
            else:
                checks.append(
                    _check(
                        check_id="database.connectivity",
                        name="database connectivity",
                        category="database",
                        status="FAIL",
                        reason=(
                            f"{connection.get('reason', 'connection failed')}:"
                            f"{connection.get('error_type', 'error')}"
                        ),
                        remediation="Verify network, TLS, credentials and database availability.",
                    )
                )
            if connection_status == "PASS":
                schema = connectivity.get("schema", {})
                if schema.get("status") == "not_checked":
                    checks.append(
                        _check(
                            check_id="database.schema",
                            name="database schema compatibility",
                            category="database",
                            status="SKIPPED",
                            reason="schema inspection skipped",
                            remediation="Run schema compatibility inspection before deployments.",
                        )
                    )
                elif schema.get("status") == "current":
                    checks.append(
                        _check(
                            check_id="database.schema",
                            name="database schema compatibility",
                            category="database",
                            status="PASS",
                            reason="database schema revision matches the single repository head",
                        )
                    )
                else:
                    checks.append(
                        _check(
                            check_id="database.schema",
                            name="database schema compatibility",
                            category="database",
                            status="FAIL",
                            reason=(
                                "database schema is incompatible: "
                                f"{schema.get('status', 'unknown')} "
                                "exit_code="
                                f"{schema.get('exit_code', connectivity.get('exit_code'))}"
                            ),
                            remediation="Run migration preflight and the dedicated migration role "
                            "before starting API/worker workloads.",
                        )
                    )
    else:
        checks.append(
            _check(
                check_id="database.connectivity",
                name="database connectivity",
                category="database",
                status="NOT_VERIFIED",
                reason="external database connectivity was not requested in config-only mode",
                remediation="Authorize --check-database to verify connectivity read-only.",
            )
        )
        checks.append(
            _check(
                check_id="database.schema",
                name="database schema compatibility",
                category="database",
                status="NOT_VERIFIED",
                reason="external database schema was not inspected in config-only mode",
                remediation="Authorize --check-database to inspect schema compatibility read-only.",
            )
        )

    backup_requested = check_backup or mode == "full-local-staging" or normalized_role == "backup"
    backup_report: dict[str, object] | None = None
    if backup_requested:
        backup_report = backup_readiness_report(
            environment=normalized_env,
            check_commands=mode == "full-local-staging",
            check_storage_path=mode == "full-local-staging",
        )
        for entry in backup_report["checks"]:
            checks.append(
                _check(
                    check_id=str(entry["id"]),
                    name="backup readiness",
                    category="backup",
                    status=str(entry["status"]),
                    reason=str(entry["reason"]),
                    remediation=str(entry.get("remediation", "")),
                )
            )
    else:
        checks.append(
            _check(
                check_id="backup.readiness",
                name="backup readiness",
                category="backup",
                status="NOT_VERIFIED",
                reason="backup prerequisites were not requested in config-only mode",
                remediation="Run with --check-backup or --mode full-local-staging.",
            )
        )

    failures = [check for check in checks if check["status"] == "FAIL"]
    skips = [check for check in checks if check["status"] in {"SKIPPED", "NOT_VERIFIED"}]
    warnings = [check for check in checks if check["status"] == "WARN"]
    if failures:
        overall_result = "FAIL"
        exit_code = EXIT_FAIL
    elif skips:
        overall_result = "NOT_VERIFIED"
        exit_code = EXIT_NOT_VERIFIED
    else:
        overall_result = "PASS"
        exit_code = EXIT_PASS
    return {
        "schema_version": PREFLIGHT_SCHEMA_VERSION,
        "mode": mode,
        "role": normalized_role,
        "environment": normalized_env,
        "overall_result": overall_result,
        "exit_code": exit_code,
        "fully_verified": not failures and not skips and not warnings,
        "passed": not failures and not skips,
        "check_count": len(checks),
        "failure_count": len(failures),
        "warning_count": len(warnings),
        "skipped_or_not_verified_count": len(skips),
        "checks": checks,
        "database_profile": build_database_profile(
            settings, role=normalized_role, environment=normalized_env
        ),
        "database_connection": (
            {
                "status": "not_performed",
                "reason": "database checks not requested",
            }
            if not database_requested
            else None
        ),
        "backup_readiness": backup_report,
        "deployment_manifest": manifest_payload,
        "deployment_manifest_digest": (
            manifest_digest(manifest_payload) if manifest_payload is not None else None
        ),
        "mutations_performed": False,
        "limitations": [
            "no migrations, table creation, role changes, secret rotation, image publication, "
            "deployment or destructive recovery are performed",
            "post-deploy smoke verification and authenticated monitoring checks require separate "
            "explicit execution",
            "provider network, firewall, DNS and backup storage reachability remain external",
        ],
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only OGNIVAR deployment preflight. Never applies migrations, creates tables, "
            "rotates secrets, publishes images, deploys workloads or performs recovery."
        )
    )
    parser.add_argument("--role", default="api")
    parser.add_argument("--environment", default=None)
    parser.add_argument("--mode", choices=VALID_MODES, default="config-only")
    parser.add_argument(
        "--check-database",
        action="store_true",
        help="explicitly authorize a read-only database connectivity and schema check",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="explicitly authorize a read-only database schema compatibility check",
    )
    parser.add_argument(
        "--skip-schema",
        action="store_true",
        help="skip schema inspection while authorizing connectivity only",
    )
    parser.add_argument("--check-backup", action="store_true")
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument("--image", default=None)
    parser.add_argument("--expected-version", default=None)
    parser.add_argument("--expected-revision", default=None)
    parser.add_argument("--expected-release-id", default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = run_deployment_preflight(
            role=args.role,
            environment=args.environment,
            mode=args.mode,
            check_database=args.check_database,
            check_schema=args.check_schema,
            skip_schema=args.skip_schema,
            check_backup=args.check_backup,
            manifest_path=args.manifest,
            image=args.image,
            expected_version=args.expected_version,
            expected_revision=args.expected_revision,
            expected_release_id=args.expected_release_id,
        )
    except ValueError as exc:
        print(f"deployment preflight: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"deployment preflight: result={report['overall_result']} "
            f"exit_code={report['exit_code']} mode={report['mode']} "
            f"role={report['role']} environment={report['environment']}"
        )
        for check in report["checks"]:
            if check["status"] != "PASS":
                print(f"{check['status']}: {check['id']} {check['reason']}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
