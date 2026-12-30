"""Conservative production launch readiness gate over 15 evidence categories."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.release import UNAVAILABLE, load_release_metadata

GATE_SCHEMA_VERSION = "1.0"
EVIDENCE_SCHEMA_VERSION = "1.0"
DEFAULT_MAX_EVIDENCE_AGE_HOURS = 72.0
EXIT_BLOCKED = 1
EXIT_USAGE_ERROR = 2
EXIT_READY_FOR_REHEARSAL = 10
EXIT_READY_FOR_OPERATOR_REVIEW = 20
EXIT_ACCEPTANCE_PENDING = 30

CATEGORY_DEFINITIONS: tuple[tuple[str, str], ...] = (
    ("source_ci", "Source and CI verification"),
    ("configuration", "Runtime configuration"),
    ("secrets", "Secret injection contract"),
    ("release_artifact", "Release artifact and checksums"),
    ("database", "Database configuration and connectivity"),
    ("migration", "Migration preflight and execution"),
    ("runtime", "Container runtime hardening and smoke"),
    ("network", "Network and trust boundaries"),
    ("monitoring", "Monitoring, metrics and alerts"),
    ("backup", "Backup readiness"),
    ("recovery", "Recovery and restore rehearsal"),
    ("security", "Security review"),
    ("rollback", "Rollback and forward recovery"),
    ("operator_approval", "External operator approval"),
    ("post_deploy_verification", "Post-deploy verification"),
)
CATEGORY_IDS: tuple[str, ...] = tuple(category for category, _ in CATEGORY_DEFINITIONS)
CATEGORY_TITLES: dict[str, str] = dict(CATEGORY_DEFINITIONS)
LOCAL_CATEGORIES: frozenset[str] = frozenset(
    {
        "source_ci",
        "configuration",
        "secrets",
        "release_artifact",
        "database",
        "migration",
        "runtime",
        "security",
        "rollback",
    }
)
EXTERNAL_CATEGORIES: frozenset[str] = frozenset(CATEGORY_IDS) - LOCAL_CATEGORIES
LOCAL_SCOPES: frozenset[str] = frozenset(
    {"local", "local_rehearsal", "rehearsal", "local_staging", "staging_rehearsal"}
)
PRODUCTION_EVIDENCE_SCOPES: frozenset[str] = frozenset({"production", "ci", "external", "operator"})
ALLOWED_STATUSES: frozenset[str] = frozenset(
    {"PASS", "FAIL", "WARN", "NOT_VERIFIED", "NOT_APPLICABLE"}
)
DECISIONS: tuple[str, ...] = (
    "READY_FOR_REHEARSAL",
    "BLOCKED",
    "READY_FOR_OPERATOR_REVIEW",
    "PRODUCTION_ACCEPTANCE_PENDING",
)
_SAFE_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}$")
_SAFE_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")
_SAFE_PERSON_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@+-]{0,127}$")


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _safe_reference(value: object) -> str:
    if isinstance(value, str) and _SAFE_REFERENCE_RE.fullmatch(value.strip()):
        return value.strip()
    return "redacted" if value not in (None, "") else ""


def _safe_identity(value: object) -> str:
    if isinstance(value, str) and _SAFE_IDENTITY_RE.fullmatch(value.strip()):
        return value.strip()
    return "unavailable"


def _global_check(check_id: str, status: str, reason: str) -> dict[str, object]:
    return {"id": check_id, "status": status, "reason": reason}


def _default_expected_release() -> dict[str, str] | None:
    try:
        metadata = load_release_metadata()
    except ValueError:
        return None
    values = metadata.as_dict()
    if any(value == UNAVAILABLE for value in values.values()):
        return None
    return values


def _evaluate_category(
    category_id: str,
    raw_entry: object,
    *,
    top_scope: str,
    expected_release: dict[str, str] | None,
    top_release: dict[str, str] | None,
    now: datetime,
    max_age: timedelta,
) -> tuple[dict[str, object], dict[str, object] | None]:
    title = CATEGORY_TITLES[category_id]
    raw_status = "NOT_VERIFIED"
    reason = "missing_evidence"
    reference = ""
    observed_at: str | None = None
    entry_scope = top_scope
    extra_approval_incomplete = False
    approval_metadata_present = False
    if not isinstance(raw_entry, dict):
        return (
            {
                "id": category_id,
                "name": title,
                "raw_status": raw_status,
                "status": raw_status,
                "reason": reason,
                "evidence_scope": entry_scope,
                "counts_as_production_evidence": False,
                "reference": reference,
                "observed_at": observed_at,
            },
            None,
        )
    status_value = raw_entry.get("status")
    if isinstance(status_value, str) and status_value.strip().upper() in ALLOWED_STATUSES:
        raw_status = status_value.strip().upper()
        reason = "provided"
    elif status_value in (None, ""):
        raw_status = "NOT_VERIFIED"
        reason = "missing_status"
    else:
        raw_status = "NOT_VERIFIED"
        reason = "unknown_status"
    raw_scope_value = raw_entry.get("evidence_scope", top_scope)
    entry_scope = (
        raw_scope_value.strip().lower()
        if isinstance(raw_scope_value, str) and raw_scope_value.strip()
        else "unknown"
    )
    reference = _safe_reference(raw_entry.get("reference"))
    observed_raw = raw_entry.get("observed_at")
    if observed_raw is not None:
        parsed = _parse_timestamp(observed_raw)
        if parsed is None:
            raw_status = "FAIL"
            reason = "category_timestamp_invalid"
        else:
            observed_at = _iso(parsed)
            if parsed > now + timedelta(minutes=5) or now - parsed > max_age:
                raw_status = "FAIL"
                reason = "category_evidence_stale"
    if raw_status == "PASS" and category_id == "operator_approval":
        approved_by = raw_entry.get("approved_by")
        approved_at = _parse_timestamp(raw_entry.get("approved_at"))
        approval_ref = raw_entry.get("approval_reference")
        if (
            isinstance(approved_by, str)
            and _SAFE_PERSON_RE.fullmatch(approved_by.strip())
            and approved_at is not None
            and isinstance(approval_ref, str)
            and _SAFE_REFERENCE_RE.fullmatch(approval_ref.strip())
            and approved_at <= now + timedelta(minutes=5)
            and now - approved_at <= max_age
        ):
            approval_metadata_present = True
        else:
            extra_approval_incomplete = True
    entry_release = raw_entry.get("release")
    if raw_status == "PASS" and isinstance(entry_release, dict):
        for field in ("app_version", "git_revision", "release_id"):
            value = entry_release.get(field)
            if not isinstance(value, str) or not value:
                raw_status = "FAIL"
                reason = "category_release_incomplete"
                break
            if top_release is not None and value != top_release.get(field):
                raw_status = "FAIL"
                reason = "category_release_mismatch"
                break
            if expected_release is not None and value != expected_release.get(field):
                raw_status = "FAIL"
                reason = "category_release_mismatch"
                break
    local_scope = entry_scope in LOCAL_SCOPES
    production_evidence = (
        not local_scope
        and (entry_scope in PRODUCTION_EVIDENCE_SCOPES or top_scope in PRODUCTION_EVIDENCE_SCOPES)
        and top_scope not in LOCAL_SCOPES
    )
    effective_status = raw_status
    effective_reason = reason
    if raw_status == "PASS" and not production_evidence:
        effective_status = "NOT_VERIFIED"
        effective_reason = (
            "local_rehearsal_not_production_evidence"
            if local_scope or top_scope in LOCAL_SCOPES
            else "non_production_evidence_scope"
        )
    if raw_status == "PASS" and category_id == "operator_approval" and extra_approval_incomplete:
        effective_status = "NOT_VERIFIED"
        effective_reason = "operator_approval_evidence_incomplete"
    category = {
        "id": category_id,
        "name": title,
        "raw_status": raw_status,
        "status": effective_status,
        "reason": effective_reason,
        "evidence_scope": entry_scope,
        "counts_as_production_evidence": production_evidence,
        "reference": reference,
        "observed_at": observed_at,
        "approval_metadata_present": approval_metadata_present
        if category_id == "operator_approval"
        else None,
    }
    return category, None


def evaluate_launch_readiness(
    evidence: dict[str, object],
    *,
    expected_release: dict[str, str] | None = None,
    environment: str = "production",
    role: str = "api",
    max_evidence_age_hours: float = DEFAULT_MAX_EVIDENCE_AGE_HOURS,
    now: datetime | None = None,
) -> dict[str, object]:
    """Evaluate launch readiness evidence conservatively; never emits PRODUCTION_READY."""
    if not isinstance(evidence, dict):
        raise ValueError("evidence must be a JSON object")
    if not 0.1 <= max_evidence_age_hours <= 720.0:
        raise ValueError("max_evidence_age_hours must be between 0.1 and 720")
    evaluated_at = (now or datetime.now(UTC)).astimezone(UTC)
    max_age = timedelta(hours=max_evidence_age_hours)
    checks: list[dict[str, object]] = []

    schema_version = evidence.get("schema_version")
    checks.append(
        _global_check(
            "evidence.schema",
            "PASS" if schema_version == EVIDENCE_SCHEMA_VERSION else "FAIL",
            "evidence schema version accepted"
            if schema_version == EVIDENCE_SCHEMA_VERSION
            else "evidence schema version missing or unsupported",
        )
    )
    raw_top_scope = evidence.get("evidence_scope", evidence.get("scope", "unknown"))
    top_scope = (
        raw_top_scope.strip().lower()
        if isinstance(raw_top_scope, str) and raw_top_scope.strip()
        else "unknown"
    )
    if top_scope in LOCAL_SCOPES:
        checks.append(
            _global_check(
                "evidence.scope",
                "NOT_VERIFIED",
                "local rehearsal evidence is not production acceptance evidence",
            )
        )
    elif top_scope == "production":
        checks.append(_global_check("evidence.scope", "PASS", "production evidence scope"))
    elif top_scope in {"ci", "external", "operator"}:
        checks.append(
            _global_check(
                "evidence.scope",
                "WARN",
                "evidence scope is not explicitly production acceptance scope",
            )
        )
    else:
        checks.append(
            _global_check(
                "evidence.scope",
                "NOT_VERIFIED",
                "evidence scope is missing or not production acceptance scope",
            )
        )

    generated_raw = evidence.get("generated_at")
    generated_at = _parse_timestamp(generated_raw)
    if generated_at is None:
        checks.append(
            _global_check(
                "evidence.timestamp",
                "NOT_VERIFIED",
                "evidence generation timestamp is missing or invalid",
            )
        )
    elif generated_at > evaluated_at + timedelta(minutes=5):
        checks.append(
            _global_check("evidence.timestamp", "FAIL", "evidence timestamp is in the future")
        )
    elif evaluated_at - generated_at > max_age:
        checks.append(_global_check("evidence.timestamp", "FAIL", "evidence is stale"))
    else:
        checks.append(_global_check("evidence.timestamp", "PASS", "evidence timestamp is fresh"))

    expected_env = environment.strip().lower()
    evidence_env = evidence.get("environment")
    if not isinstance(evidence_env, str) or not evidence_env.strip():
        checks.append(
            _global_check("evidence.environment", "NOT_VERIFIED", "evidence environment is missing")
        )
    elif evidence_env.strip().lower() != expected_env:
        checks.append(
            _global_check(
                "evidence.environment",
                "FAIL" if top_scope == "production" else "NOT_VERIFIED",
                "evidence environment does not match the target environment",
            )
        )
    else:
        checks.append(
            _global_check("evidence.environment", "PASS", "evidence environment matches target")
        )

    evidence_role = evidence.get("role")
    if not isinstance(evidence_role, str) or not evidence_role.strip():
        checks.append(_global_check("evidence.role", "NOT_VERIFIED", "evidence role is missing"))
    elif evidence_role.strip().lower() != role.strip().lower():
        checks.append(
            _global_check(
                "evidence.role",
                "FAIL" if top_scope == "production" else "NOT_VERIFIED",
                "evidence role does not match target role",
            )
        )
    else:
        checks.append(_global_check("evidence.role", "PASS", "evidence role matches target"))

    resolved_expected = (
        expected_release if expected_release is not None else _default_expected_release()
    )
    top_release_raw = evidence.get("release")
    top_release: dict[str, str] | None = None
    if isinstance(top_release_raw, dict):
        candidate: dict[str, str] = {}
        complete = True
        for field in ("app_version", "git_revision", "release_id"):
            value = top_release_raw.get(field)
            if isinstance(value, str) and _SAFE_IDENTITY_RE.fullmatch(value.strip()):
                candidate[field] = value.strip()
            else:
                complete = False
                break
        if complete:
            top_release = candidate
    if top_release is None:
        checks.append(
            _global_check(
                "evidence.release", "NOT_VERIFIED", "evidence release identity is missing"
            )
        )
    elif resolved_expected is None:
        checks.append(
            _global_check(
                "evidence.release",
                "NOT_VERIFIED",
                "expected release identity is unavailable for comparison",
            )
        )
    else:
        mismatched = [
            field
            for field in ("app_version", "git_revision", "release_id")
            if top_release.get(field) != resolved_expected.get(field)
        ]
        if mismatched:
            checks.append(
                _global_check(
                    "evidence.release",
                    "FAIL",
                    f"evidence release mismatch: {','.join(mismatched)}",
                )
            )
        else:
            checks.append(
                _global_check(
                    "evidence.release", "PASS", "evidence release matches expected identity"
                )
            )

    raw_categories = evidence.get("categories")
    category_entries = raw_categories if isinstance(raw_categories, dict) else {}
    categories: list[dict[str, object]] = []
    for category_id in CATEGORY_IDS:
        evaluated, _ = _evaluate_category(
            category_id,
            category_entries.get(category_id),
            top_scope=top_scope,
            expected_release=resolved_expected,
            top_release=top_release,
            now=evaluated_at,
            max_age=max_age,
        )
        categories.append(evaluated)

    summary = {
        status: sum(1 for category in categories if category["status"] == status)
        for status in ("PASS", "FAIL", "WARN", "NOT_VERIFIED", "NOT_APPLICABLE")
    }
    global_failures = [check for check in checks if check["status"] == "FAIL"]
    global_warnings = [check for check in checks if check["status"] == "WARN"]
    local_pass = all(
        category["status"] == "PASS"
        for category in categories
        if category["id"] in LOCAL_CATEGORIES
    )
    external_pass_count = sum(
        1
        for category in categories
        if category["id"] in EXTERNAL_CATEGORIES and category["status"] == "PASS"
    )
    blocking_reasons: list[str] = []
    if summary["FAIL"] > 0 or global_failures:
        decision = "BLOCKED"
        blocking_reasons = [f"{check['id']}: {check['reason']}" for check in global_failures] + [
            f"{category['id']}: {category['reason']}"
            for category in categories
            if category["status"] == "FAIL"
        ]
    elif summary["WARN"] > 0 or global_warnings:
        decision = "READY_FOR_OPERATOR_REVIEW"
        blocking_reasons = [f"{check['id']}: {check['reason']}" for check in global_warnings] + [
            f"{category['id']}: {category['reason']}"
            for category in categories
            if category["status"] == "WARN"
        ]
    elif top_scope in LOCAL_SCOPES:
        local_raw_pass = all(
            category["raw_status"] == "PASS"
            for category in categories
            if category["id"] in LOCAL_CATEGORIES
        )
        raw_pass_count = sum(1 for category in categories if category["raw_status"] == "PASS")
        if local_raw_pass:
            decision = "READY_FOR_REHEARSAL"
            blocking_reasons = ["local rehearsal evidence cannot satisfy production acceptance"]
        elif raw_pass_count > 0:
            decision = "READY_FOR_OPERATOR_REVIEW"
            blocking_reasons = ["local rehearsal evidence is incomplete for local categories"]
        else:
            decision = "BLOCKED"
            blocking_reasons = ["no category evidence was verified"]
    elif summary["PASS"] == len(CATEGORY_IDS) and all(
        check["status"] == "PASS" for check in checks
    ):
        decision = "PRODUCTION_ACCEPTANCE_PENDING"
        blocking_reasons = [
            "final production acceptance remains an explicit external operator action"
        ]
    elif local_pass and external_pass_count == 0:
        decision = "READY_FOR_REHEARSAL"
        blocking_reasons = ["external production evidence is not yet verified"]
    elif summary["PASS"] == 0:
        decision = "BLOCKED"
        blocking_reasons = ["no category evidence was verified"]
    else:
        decision = "READY_FOR_OPERATOR_REVIEW"
        missing = [
            category["id"]
            for category in categories
            if category["status"] in {"NOT_VERIFIED", "NOT_APPLICABLE"}
        ]
        blocking_reasons = [
            "evidence requires operator review; unverified categories: " + ",".join(missing)
        ]

    exit_codes = {
        "BLOCKED": EXIT_BLOCKED,
        "READY_FOR_REHEARSAL": EXIT_READY_FOR_REHEARSAL,
        "READY_FOR_OPERATOR_REVIEW": EXIT_READY_FOR_OPERATOR_REVIEW,
        "PRODUCTION_ACCEPTANCE_PENDING": EXIT_ACCEPTANCE_PENDING,
    }
    missing_evidence = [
        category["id"]
        for category in categories
        if category["status"] in {"NOT_VERIFIED", "NOT_APPLICABLE"}
    ]
    return {
        "schema_version": GATE_SCHEMA_VERSION,
        "environment": expected_env,
        "role": role.strip().lower(),
        "evaluated_at": _iso(evaluated_at),
        "decision": decision,
        "production_ready": False,
        "production_acceptance_granted": False,
        "requires_explicit_operator_acceptance": True,
        "exit_code": exit_codes[decision],
        "summary": summary,
        "checks": checks,
        "categories": categories,
        "missing_or_unverified_categories": missing_evidence,
        "blocking_reasons": blocking_reasons,
        "evidence_scope": top_scope,
        "evidence_release": top_release,
        "expected_release": resolved_expected,
        "operator_approval_required_separately": True,
        "limitations": [
            "PRODUCTION_READY is never emitted by this gate",
            "local rehearsal evidence is downgraded and cannot satisfy production acceptance",
            "operator approval must be supplied as its own category with approval metadata",
            "post-deploy verification evidence must be supplied after deployment",
        ],
    }


def evidence_template(
    *,
    environment: str = "production",
    role: str = "api",
    evidence_scope: str = "production",
    release: dict[str, str] | None = None,
) -> dict[str, object]:
    categories = {
        category_id: {"status": "NOT_VERIFIED", "evidence_scope": evidence_scope}
        for category_id in CATEGORY_IDS
    }
    return {
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "evidence_scope": evidence_scope,
        "environment": environment,
        "role": role,
        "release": release or {"app_version": "", "git_revision": "", "release_id": ""},
        "generated_at": "",
        "categories": categories,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Conservative OGNIVAR launch readiness gate. Never emits PRODUCTION_READY and "
            "never grants production acceptance automatically."
        )
    )
    parser.add_argument("--evidence", type=Path, default=None)
    parser.add_argument("--template", action="store_true")
    parser.add_argument("--environment", default="production")
    parser.add_argument("--role", default="api")
    parser.add_argument("--evidence-scope", default="production")
    parser.add_argument("--expected-version", default=None)
    parser.add_argument("--expected-revision", default=None)
    parser.add_argument("--expected-release-id", default=None)
    parser.add_argument("--max-age-hours", type=float, default=DEFAULT_MAX_EVIDENCE_AGE_HOURS)
    parser.add_argument("--now", default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        now = None
        if args.now:
            now = _parse_timestamp(args.now)
            if now is None:
                raise ValueError("--now must be an ISO-8601 timestamp with timezone")
        if args.template:
            payload = evidence_template(
                environment=args.environment,
                role=args.role,
                evidence_scope=args.evidence_scope,
            )
            print(json.dumps(payload, sort_keys=True))
            return 0
        if args.evidence is None:
            raise ValueError("--evidence FILE is required unless --template is used")
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        expected_release = None
        if any(
            value is not None
            for value in (
                args.expected_version,
                args.expected_revision,
                args.expected_release_id,
            )
        ):
            base = _default_expected_release() or {}
            expected_release = {
                "app_version": args.expected_version or base.get("app_version", ""),
                "git_revision": args.expected_revision or base.get("git_revision", ""),
                "release_id": args.expected_release_id or base.get("release_id", ""),
            }
        report = evaluate_launch_readiness(
            evidence,
            expected_release=expected_release,
            environment=args.environment,
            role=args.role,
            max_evidence_age_hours=args.max_age_hours,
            now=now,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"launch readiness: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(
            f"launch readiness: decision={report['decision']} "
            f"exit_code={report['exit_code']} environment={report['environment']}"
        )
        for category in report["categories"]:
            if category["status"] != "PASS":
                print(f"{category['status']}: {category['id']} {category['reason']}")
        for reason in report["blocking_reasons"]:
            print(f"reason: {reason}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
