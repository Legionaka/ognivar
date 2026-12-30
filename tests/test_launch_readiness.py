"""Tests for the conservative launch readiness gate."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from app.launch_readiness import (
    CATEGORY_IDS,
    EXIT_ACCEPTANCE_PENDING,
    EXIT_BLOCKED,
    EXIT_READY_FOR_OPERATOR_REVIEW,
    EXIT_READY_FOR_REHEARSAL,
    evaluate_launch_readiness,
    evidence_template,
)

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
RELEASE = {
    "app_version": "0.3.0",
    "git_revision": "0123456789abcdef0123456789abcdef01234567",
    "release_id": "0.3.0-0123456789ab",
}


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _cat(scope: str = "production", *, status: str = "PASS", observed_at: datetime | None = None):
    entry = {
        "status": status,
        "evidence_scope": scope,
        "reference": "docs/operations/release-evidence.md",
        "observed_at": _iso(observed_at or NOW - timedelta(hours=2)),
    }
    return entry


def _all_pass_evidence(
    *,
    scope: str = "production",
    generated_at: datetime | None = None,
    release: dict[str, str] | None = None,
    approval: bool = True,
):
    categories = {category_id: _cat(scope) for category_id in CATEGORY_IDS}
    if approval:
        categories["operator_approval"].update(
            {
                "approved_by": "Synthetic Operator",
                "approved_at": _iso(NOW - timedelta(hours=1)),
                "approval_reference": "change-0123",
            }
        )
    else:
        categories.pop("operator_approval")
    return {
        "schema_version": "1.0",
        "evidence_scope": scope,
        "environment": "production",
        "role": "api",
        "release": release or dict(RELEASE),
        "generated_at": _iso(generated_at or NOW - timedelta(hours=1)),
        "categories": categories,
    }


def _evaluate(evidence, **kwargs):
    return evaluate_launch_readiness(
        evidence,
        expected_release=kwargs.pop("expected_release", RELEASE),
        environment="production",
        role="api",
        now=kwargs.pop("now", NOW),
        **kwargs,
    )


def test_all_verified_categories_produce_acceptance_pending_never_ready():
    report = _evaluate(_all_pass_evidence())
    assert report["decision"] == "PRODUCTION_ACCEPTANCE_PENDING"
    assert report["exit_code"] == EXIT_ACCEPTANCE_PENDING
    assert report["production_ready"] is False
    assert report["production_acceptance_granted"] is False
    assert report["requires_explicit_operator_acceptance"] is True
    assert report["operator_approval_required_separately"] is True
    assert "PRODUCTION_READY" not in report["decision"]
    assert len(report["categories"]) == 15
    assert report["summary"]["PASS"] == 15
    assert report["missing_or_unverified_categories"] == []


def test_missing_external_evidence_is_not_acceptance():
    evidence = _all_pass_evidence()
    for category in (
        "network",
        "monitoring",
        "backup",
        "recovery",
        "operator_approval",
        "post_deploy_verification",
    ):
        evidence["categories"].pop(category)
    report = _evaluate(evidence)
    assert report["decision"] == "READY_FOR_REHEARSAL"
    assert report["exit_code"] == EXIT_READY_FOR_REHEARSAL
    assert report["production_acceptance_granted"] is False
    assert set(report["missing_or_unverified_categories"]) == {
        "network",
        "monitoring",
        "backup",
        "recovery",
        "operator_approval",
        "post_deploy_verification",
    }
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["network"]["status"] == "NOT_VERIFIED"


def test_failed_mandatory_evidence_blocks():
    evidence = _all_pass_evidence()
    evidence["categories"]["source_ci"]["status"] = "FAIL"
    report = _evaluate(evidence)
    assert report["decision"] == "BLOCKED"
    assert report["exit_code"] == EXIT_BLOCKED
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["source_ci"]["status"] == "FAIL"
    assert any("source_ci" in reason for reason in report["blocking_reasons"])


def test_warnings_are_not_promoted_to_pass():
    evidence = _all_pass_evidence()
    evidence["categories"]["monitoring"]["status"] = "WARN"
    report = _evaluate(evidence)
    assert report["decision"] == "READY_FOR_OPERATOR_REVIEW"
    assert report["exit_code"] == EXIT_READY_FOR_OPERATOR_REVIEW
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["monitoring"]["status"] == "WARN"
    assert by_id["monitoring"]["raw_status"] == "WARN"
    assert report["summary"]["PASS"] == 14
    assert report["decision"] != "PRODUCTION_ACCEPTANCE_PENDING"


def test_stale_global_or_category_evidence_blocks():
    evidence = _all_pass_evidence(generated_at=NOW - timedelta(days=10))
    report = _evaluate(evidence)
    assert report["decision"] == "BLOCKED"
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["evidence.timestamp"]["status"] == "FAIL"

    evidence = _all_pass_evidence()
    evidence["categories"]["database"]["observed_at"] = _iso(NOW - timedelta(days=10))
    report = _evaluate(evidence)
    assert report["decision"] == "BLOCKED"
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["database"]["status"] == "FAIL"
    assert by_id["database"]["reason"] == "category_evidence_stale"


def test_mismatched_release_evidence_blocks():
    wrong_release = {**RELEASE, "git_revision": "fedcba9876543210fedcba9876543210fedcba98"}
    report = _evaluate(_all_pass_evidence(release=wrong_release))
    assert report["decision"] == "BLOCKED"
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["evidence.release"]["status"] == "FAIL"
    assert "git_revision" in checks["evidence.release"]["reason"]

    evidence = _all_pass_evidence()
    evidence["categories"]["migration"]["release"] = wrong_release
    report = _evaluate(evidence)
    assert report["decision"] == "BLOCKED"
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["migration"]["status"] == "FAIL"
    assert by_id["migration"]["reason"] == "category_release_mismatch"

    evidence = _all_pass_evidence()
    report = _evaluate(
        evidence,
        expected_release={**RELEASE, "release_id": "0.3.0-different"},
    )
    assert report["decision"] == "BLOCKED"


def test_local_rehearsal_evidence_is_downgraded_and_never_acceptance():
    evidence = _all_pass_evidence(scope="local_rehearsal")
    report = _evaluate(evidence)
    assert report["decision"] == "READY_FOR_REHEARSAL"
    assert report["exit_code"] == EXIT_READY_FOR_REHEARSAL
    assert report["production_ready"] is False
    assert report["production_acceptance_granted"] is False
    for category in report["categories"]:
        assert category["raw_status"] == "PASS"
        assert category["status"] == "NOT_VERIFIED"
        assert category["counts_as_production_evidence"] is False
        assert category["reason"] in {
            "local_rehearsal_not_production_evidence",
            "operator_approval_evidence_incomplete",
        }
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["evidence.scope"]["status"] == "NOT_VERIFIED"


def test_operator_approval_is_separate_and_requires_metadata():
    evidence = _all_pass_evidence(approval=False)
    evidence["operator_approved"] = True
    evidence["approved_by"] = "Synthetic Operator"
    report = _evaluate(evidence)
    assert report["decision"] == "READY_FOR_OPERATOR_REVIEW"
    assert report["decision"] != "PRODUCTION_ACCEPTANCE_PENDING"
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["operator_approval"]["status"] == "NOT_VERIFIED"
    assert by_id["operator_approval"]["reason"] == "missing_evidence"

    evidence = _all_pass_evidence()
    evidence["categories"]["operator_approval"].pop("approved_by")
    report = _evaluate(evidence)
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["operator_approval"]["status"] == "NOT_VERIFIED"
    assert by_id["operator_approval"]["reason"] == "operator_approval_evidence_incomplete"
    assert report["decision"] != "PRODUCTION_ACCEPTANCE_PENDING"


def test_unknown_and_missing_evidence_remains_unknown():
    evidence = _all_pass_evidence()
    evidence["categories"]["secrets"] = {"status": "MAYBE", "evidence_scope": "production"}
    evidence["categories"]["runtime"] = {"evidence_scope": "production"}
    evidence["categories"].pop("rollback")
    report = _evaluate(evidence)
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["secrets"]["status"] == "NOT_VERIFIED"
    assert by_id["secrets"]["reason"] == "unknown_status"
    assert by_id["runtime"]["status"] == "NOT_VERIFIED"
    assert by_id["runtime"]["reason"] == "missing_status"
    assert by_id["rollback"]["status"] == "NOT_VERIFIED"
    assert report["decision"] == "READY_FOR_OPERATOR_REVIEW"


def test_empty_evidence_is_blocked():
    report = _evaluate({})
    assert report["decision"] == "BLOCKED"
    assert report["exit_code"] == EXIT_BLOCKED
    assert report["summary"]["NOT_VERIFIED"] == 15
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["evidence.schema"]["status"] == "FAIL"


def test_unknown_scope_stays_not_verified_and_does_not_count_as_production():
    evidence = _all_pass_evidence()
    evidence["evidence_scope"] = "somewhere_else"
    for category in evidence["categories"].values():
        category["evidence_scope"] = "somewhere_else"
    report = _evaluate(evidence)
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["evidence.scope"]["status"] == "NOT_VERIFIED"
    for category in report["categories"]:
        assert category["status"] == "NOT_VERIFIED"
        assert category["counts_as_production_evidence"] is False
    assert report["decision"] == "BLOCKED"


def test_report_is_sanitized_and_does_not_expose_secrets():
    synthetic_secret = "synthetic-secret-value-0123456789"
    evidence = _all_pass_evidence()
    evidence["categories"]["network"]["reference"] = (
        f"https://example.invalid/?token={synthetic_secret}"
    )
    evidence["categories"]["monitoring"]["detail"] = synthetic_secret
    evidence["categories"]["operator_approval"]["approved_by"] = (
        f"Synthetic Operator ({synthetic_secret})"
    )
    evidence["secret_token"] = synthetic_secret
    report = _evaluate(evidence)
    serialized = json.dumps(report, sort_keys=True)
    assert synthetic_secret not in serialized
    by_id = {category["id"]: category for category in report["categories"]}
    assert by_id["network"]["reference"] == "redacted"
    assert by_id["operator_approval"]["status"] == "NOT_VERIFIED"


def test_evidence_template_has_all_categories_not_verified():
    template = evidence_template(environment="production", role="api")
    assert template["schema_version"] == "1.0"
    assert set(template["categories"]) == set(CATEGORY_IDS)
    assert all(entry["status"] == "NOT_VERIFIED" for entry in template["categories"].values())


def test_launch_readiness_cli_template_and_exit_codes(tmp_path, capsys):
    from app import launch_readiness as module

    code = module.main(["--template", "--environment", "production"])
    captured = capsys.readouterr()
    assert code == 0
    template = json.loads(captured.out)
    assert len(template["categories"]) == 15

    evidence_file = tmp_path / "evidence.json"
    evidence_file.write_text(json.dumps(_all_pass_evidence()), encoding="utf-8")
    code = module.main(
        [
            "--evidence",
            str(evidence_file),
            "--expected-version",
            RELEASE["app_version"],
            "--expected-revision",
            RELEASE["git_revision"],
            "--expected-release-id",
            RELEASE["release_id"],
            "--now",
            _iso(NOW),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == EXIT_ACCEPTANCE_PENDING
    report = json.loads(captured.out)
    assert report["decision"] == "PRODUCTION_ACCEPTANCE_PENDING"
    assert report["production_acceptance_granted"] is False

    code = module.main(["--json"])
    assert code == 2
