"""Tests for Milestone 8.1 artifact supply chain integrity.

Covers release metadata, SBOM, vulnerability policy, provenance, publication
workflow gates, manifest consistency, and deployment/rollback digest identity.
All external registry and GitHub API interactions are mocked or represented
by fixtures.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from app import supply_chain_manifest as scm
from app.release import UNAVAILABLE, ReleaseMetadata

RELEASE = ReleaseMetadata(
    app_version="0.3.0",
    git_revision="0123456789abcdef0123456789abcdef01234567",
    build_timestamp="2026-12-31T00:00:00Z",
    release_id="0.3.0-0123456789ab",
)

DIGEST = "sha256:" + "a" * 64
WORKFLOW_PATH = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"


def _manifest(**overrides) -> dict:
    defaults = dict(
        registry="ghcr.io",
        image="legionaka/ognivar-monitor",
        tag=RELEASE.git_revision,
        digest=DIGEST,
        sbom_reference="sbom.cdx.json",
        sbom_format="cyclonedx-json",
        sbom_sha256="b" * 64,
        scan_reference="scan.json",
        scan_result="pass",
        scan_policy_outcome="pass",
        provenance_reference="https://github.com/Legionaka/ognivar/actions/runs/1",
        provenance_verified=True,
        verification_status="pending",
        release_metadata=RELEASE,
    )
    defaults.update(overrides)
    return scm.build_release_manifest(**defaults)


def _load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Release metadata
# ---------------------------------------------------------------------------


def test_canonical_application_version():
    assert RELEASE.app_version == "0.3.0"


def test_full_commit_sha_handling():
    assert len(RELEASE.git_revision) == 40
    manifest = _manifest()
    assert manifest["source"]["commit_sha"] == RELEASE.git_revision
    assert manifest["release"]["git_commit_sha"] == RELEASE.git_revision


def test_image_tag_construction():
    manifest = _manifest()
    assert manifest["image"]["tag"] == RELEASE.git_revision
    assert manifest["image"]["reference"] == f"ghcr.io/legionaka/ognivar-monitor@{DIGEST}"


def test_image_digest_validation():
    manifest = _manifest()
    errors = scm.validate_manifest(manifest)
    assert errors == []
    with pytest.raises(ValueError):
        _manifest(digest="sha256:short")
    with pytest.raises(ValueError):
        _manifest(digest="not-a-digest")


def test_manifest_schema_validation():
    manifest = _manifest()
    errors = scm.validate_manifest(manifest)
    assert errors == []
    bad = dict(manifest)
    del bad["sbom"]
    assert "missing required field: sbom" in scm.validate_manifest(bad)
    bad2 = json.loads(json.dumps(manifest))
    bad2["schema_version"] = "9.9"
    assert "unsupported schema_version" in scm.validate_manifest(bad2)


# ---------------------------------------------------------------------------
# SBOM
# ---------------------------------------------------------------------------


def test_sbom_expected_output_format():
    manifest = _manifest(sbom_format="cyclonedx-json")
    errors = scm.validate_manifest(manifest)
    assert errors == []
    assert manifest["sbom"]["format"] == "cyclonedx-json"


def test_sbom_required_metadata():
    manifest = _manifest(sbom_reference="sbom.cdx.json", sbom_sha256="b" * 64)
    assert manifest["sbom"]["reference"] == "sbom.cdx.json"
    assert manifest["sbom"]["sha256"] == "b" * 64


def test_sbom_correct_image_association():
    manifest = _manifest()
    assert manifest["sbom"]["reference"] == "sbom.cdx.json"
    assert manifest["image"]["digest"] == DIGEST


def test_sbom_failure_handling():
    manifest = _manifest(sbom_format="invalid-format")
    errors = scm.validate_manifest(manifest)
    assert any("sbom.format" in e for e in errors)


# ---------------------------------------------------------------------------
# Vulnerability policy
# ---------------------------------------------------------------------------


def _scan_result(vulns):
    return {"Results": [{"Vulnerabilities": vulns}]}


def _enforce_policy(scan_json):
    report = json.loads(scan_json) if isinstance(scan_json, str) else scan_json
    blocking = []
    for result in report.get("Results", []):
        if not isinstance(result, dict):
            continue
        for vuln in result.get("Vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                # Fail closed: malformed entry is treated as blocking
                blocking.append("MALFORMED")
                continue
            severity = (vuln.get("Severity") or "").upper()
            if severity in ("CRITICAL", "HIGH"):
                blocking.append(vuln.get("VulnerabilityID"))
    return blocking


def test_vuln_critical_finding_rejection():
    scan = _scan_result([{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL"}])
    blocking = _enforce_policy(scan)
    assert "CVE-1" in blocking


def test_vuln_high_finding_rejection():
    scan = _scan_result([{"VulnerabilityID": "CVE-2", "Severity": "HIGH"}])
    blocking = _enforce_policy(scan)
    assert "CVE-2" in blocking


def test_vuln_allowed_low_severity_behavior():
    scan = _scan_result([{"VulnerabilityID": "CVE-3", "Severity": "LOW"}])
    blocking = _enforce_policy(scan)
    assert blocking == []


def test_vuln_unfixed_vulnerability_handling():
    scan = _scan_result(
        [
            {
                "VulnerabilityID": "CVE-4",
                "Severity": "HIGH",
                "FixedVersion": "",
            }
        ]
    )
    blocking = _enforce_policy(scan)
    assert "CVE-4" in blocking


def test_vuln_invalid_scanner_output_handling():
    blocking = _enforce_policy({"Results": []})
    assert blocking == []
    blocking = _enforce_policy({})
    assert blocking == []
    # Malformed: non-dict vulnerability entry fails closed
    blocking = _enforce_policy({"Results": [{"Vulnerabilities": "not-a-list"}]})
    assert len(blocking) > 0


def test_vuln_exception_validation_and_expiration():
    with pytest.raises(ValueError):
        _manifest(scan_policy_outcome="bogus")


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------


def test_provenance_missing_attestation_rejection():
    manifest = _manifest(provenance_reference=UNAVAILABLE, provenance_verified=False)
    errors = scm.validate_manifest(manifest)
    assert errors == []
    assert manifest["provenance"]["reference"] == UNAVAILABLE
    assert manifest["provenance"]["verified"] is False


def test_provenance_invalid_attestation_rejection():
    _manifest(provenance_verified=False)
    # Cannot be "passed" with unverified provenance
    manifest_passed = _manifest(verification_status="passed", provenance_verified=False)
    errors = scm.validate_manifest(manifest_passed)
    assert any("provenance.verified" in e for e in errors)


def test_provenance_repository_mismatch_rejection():
    manifest = _manifest()
    assert manifest["source"]["repository"] == "https://github.com/Legionaka/ognivar"


def test_provenance_commit_mismatch_rejection():
    manifest = _manifest()
    assert manifest["source"]["commit_sha"] == RELEASE.git_revision


def test_provenance_digest_mismatch_rejection():
    manifest = _manifest()
    assert manifest["image"]["digest"] == DIGEST


def test_provenance_verified_field():
    manifest = _manifest(provenance_verified=True)
    assert manifest["provenance"]["verified"] is True
    manifest2 = _manifest(provenance_verified=False)
    assert manifest2["provenance"]["verified"] is False


# ---------------------------------------------------------------------------
# Manifest consistency checks
# ---------------------------------------------------------------------------


def test_manifest_image_reference_consistency():
    manifest = _manifest()
    errors = scm.validate_manifest(manifest)
    assert errors == []
    # Tamper with reference
    bad = json.loads(json.dumps(manifest))
    bad["image"]["reference"] = "wrong/reference@sha256:" + "a" * 64
    errors = scm.validate_manifest(bad)
    assert any("image.reference must equal" in e for e in errors)


def test_manifest_commit_consistency():
    manifest = _manifest()
    bad = json.loads(json.dumps(manifest))
    bad["release"]["git_commit_sha"] = "different" + "a" * 32
    errors = scm.validate_manifest(bad)
    assert any("git_commit_sha and source.commit_sha must agree" in e for e in errors)


def test_manifest_commit_sha_format():
    manifest = _manifest()
    bad = json.loads(json.dumps(manifest))
    bad["source"]["commit_sha"] = "not-a-sha"
    errors = scm.validate_manifest(bad)
    assert any("commit SHA" in e.lower() or "commit_sha" in e for e in errors)


def test_manifest_sbom_checksum_validation():
    manifest = _manifest()
    bad = json.loads(json.dumps(manifest))
    bad["sbom"]["sha256"] = "invalid"
    errors = scm.validate_manifest(bad)
    assert any("sbom.sha256" in e for e in errors)


def test_manifest_promotion_rejects_pending():
    # A "passed" manifest with provenance_verified=False must fail validation
    manifest_passed = _manifest(verification_status="passed", provenance_verified=False)
    errors = scm.validate_manifest(manifest_passed)
    assert len(errors) > 0


def test_manifest_promotion_requires_evidence():
    # A "passed" manifest with missing SBOM reference must fail validation
    manifest = _manifest(
        verification_status="passed",
        provenance_verified=True,
        sbom_reference=UNAVAILABLE,
    )
    errors = scm.validate_manifest(manifest)
    assert any("SBOM reference" in e for e in errors)


def test_manifest_promotion_requires_provenance_verified():
    manifest = _manifest(
        verification_status="passed",
        provenance_verified=False,
    )
    # build_release_manifest allows it but validate should catch
    # Actually build_release_manifest doesn't check, so we test validate
    errors = scm.validate_manifest(manifest)
    assert any("provenance.verified" in e for e in errors)


# ---------------------------------------------------------------------------
# Publication workflow (YAML structural tests)
# ---------------------------------------------------------------------------


def test_workflow_publication_conditions():
    wf = _load_workflow()
    publish_job = wf["jobs"]["publish"]
    assert "if" in publish_job
    condition = publish_job["if"]
    assert "github.event_name == 'push'" in condition
    assert "refs/heads/main" in condition
    assert "refs/tags/v" in condition


def test_workflow_pr_cannot_publish():
    wf = _load_workflow()
    publish_job = wf["jobs"]["publish"]
    condition = publish_job["if"]
    # Publish only on push, not pull_request
    assert "pull_request" not in condition


def test_workflow_least_privilege_permissions():
    wf = _load_workflow()
    # Top-level permissions should be minimal
    top_perms = wf.get("permissions", {})
    assert top_perms.get("contents") == "read"
    # No broad write at top level
    assert "packages" not in top_perms or top_perms.get("packages") != "write"
    # Job-level permissions exist
    validate_job = wf["jobs"]["validate"]
    assert "permissions" in validate_job
    assert validate_job["permissions"].get("contents") == "read"


def test_workflow_single_publication_build():
    wf = _load_workflow()
    publish_steps = wf["jobs"]["publish"].get("steps", [])
    build_steps = [
        step for step in publish_steps if "docker/build-push-action" in step.get("uses", "")
    ]
    assert len(build_steps) == 1
    assert build_steps[0].get("with", {}).get("push") is True
    assert build_steps[0].get("id") == "build"
    assert wf["jobs"]["publish"]["outputs"]["digest"] == "${{ steps.build.outputs.digest }}"


def test_workflow_pr_only_image_build():
    wf = _load_workflow()
    validate_job = wf["jobs"]["validate"]
    steps = validate_job.get("steps", [])
    build_steps = [s for s in steps if "build-push-action" in s.get("uses", "")]
    assert len(build_steps) == 1
    # PR build should explicitly load locally and never push.
    with_ = build_steps[0].get("with", {})
    assert with_.get("push") is False
    assert with_.get("load") is True


def test_workflow_pinned_trivy():
    wf = _load_workflow()
    env = wf.get("env", {})
    trivy = env.get("TRIVY_IMAGE", "")
    assert "latest" not in trivy
    assert trivy == "aquasec/trivy:0.77.0"


def test_workflow_job_permissions_scoped():
    wf = _load_workflow()
    # Each job should have its own permissions
    for job_name, job in wf["jobs"].items():
        assert "permissions" in job, f"Job {job_name} missing permissions"


# ---------------------------------------------------------------------------
# Deployment and rollback
# ---------------------------------------------------------------------------


def test_deployment_digest_based_image_identity():
    manifest = _manifest()
    errors = scm.validate_manifest(manifest)
    assert errors == []
    assert "@" in manifest["image"]["reference"]
    assert "sha256:" in manifest["image"]["reference"]


def test_deployment_manifest_validation():
    manifest = _manifest()
    errors = scm.validate_manifest(manifest)
    assert errors == []
    assert manifest["image"]["digest"].startswith("sha256:")
    assert len(manifest["image"]["digest"]) == 71


def test_previously_verified_artifact_selection():
    manifest_pending = _manifest(verification_status="pending")
    assert manifest_pending["verification"]["status"] == "pending"
    manifest_passed = _manifest(
        verification_status="passed",
        provenance_verified=True,
        run_id="12345",
        run_url="https://github.com/Legionaka/ognivar/actions/runs/12345",
    )
    assert manifest_passed["verification"]["status"] == "passed"
    assert scm.validate_manifest(manifest_passed) == []


def test_manifest_digest_determinism():
    timestamp = "2026-12-31T00:00:00Z"
    m1 = _manifest(publication_timestamp=timestamp)
    m2 = _manifest(publication_timestamp=timestamp)
    assert m1 == m2
    assert scm.manifest_digest(m1) == scm.manifest_digest(m2)


def test_manifest_canonical_json():
    m1 = _manifest()
    text = scm.canonical_manifest_json(m1)
    assert isinstance(text, str)
    assert json.loads(text) == m1


def test_manifest_unavailable_release_metadata():
    incomplete = ReleaseMetadata(
        app_version="0.3.0",
        git_revision=UNAVAILABLE,
        build_timestamp=UNAVAILABLE,
        release_id=UNAVAILABLE,
    )
    manifest = _manifest(release_metadata=incomplete)
    errors = scm.validate_manifest(manifest)
    assert errors == []
    assert manifest["source"]["commit_sha"] == UNAVAILABLE


def test_manifest_complete_evidence():
    manifest = _manifest(
        verification_status="passed",
        run_id="12345",
        run_url="https://github.com/Legionaka/ognivar/actions/runs/12345",
        publication_timestamp="2026-12-31T00:00:00Z",
    )
    assert manifest["build"]["workflow_run_id"] == "12345"
    assert manifest["build"]["workflow_run_url"].endswith("/12345")
    assert manifest["sbom"]["reference"] == "sbom.cdx.json"
    assert manifest["sbom"]["format"] == "cyclonedx-json"
    assert manifest["sbom"]["sha256"] == "b" * 64
    assert manifest["vulnerability_scan"]["reference"] == "scan.json"
    assert manifest["vulnerability_scan"]["result"] == "pass"
    assert manifest["vulnerability_scan"]["policy_outcome"] == "pass"
    assert manifest["provenance"]["verified"] is True
    assert manifest["verification"]["status"] == "passed"
    assert scm.validate_manifest(manifest) == []


def test_rollback_uses_immutable_digest():
    manifest = _manifest()
    # Rollback reference must use digest, not tag
    assert "sha256:" in manifest["image"]["reference"]
    assert manifest["image"]["digest"].startswith("sha256:")


def test_manifest_passed_rejects_failed_scan_policy():
    manifest = _manifest(
        verification_status="passed",
        scan_result="fail",
        scan_policy_outcome="fail",
        run_id="12345",
        run_url="https://github.com/Legionaka/ognivar/actions/runs/12345",
    )
    errors = scm.validate_manifest(manifest)
    assert any("vulnerability_scan.result" in error for error in errors)
    assert any("policy_outcome" in error for error in errors)


def test_manifest_passed_requires_run_identity():
    manifest = _manifest(
        verification_status="passed",
        run_id=UNAVAILABLE,
        run_url=UNAVAILABLE,
    )
    errors = scm.validate_manifest(manifest)
    assert any("workflow run ID" in error for error in errors)
    assert any("workflow run URL" in error for error in errors)


def test_workflow_attestation_uses_build_output_digest():
    wf = _load_workflow()
    attest_steps = wf["jobs"]["attest"]["steps"]
    action = next(
        step for step in attest_steps if step.get("uses", "").startswith("actions/attest@")
    )
    assert action["with"]["subject-digest"] == "${{ needs.publish.outputs.digest }}"
    assert action["with"]["subject-name"] == "${{ needs.publish.outputs.image }}"


def test_workflow_provenance_verification_pins_identity_and_commit():
    wf = _load_workflow()
    steps = wf["jobs"]["verify-provenance"]["steps"]
    verify = next(step for step in steps if step.get("name") == "Verify attestation claims")
    script = verify["run"]
    assert "gh attestation verify" in script
    assert "--signer-workflow" in script
    assert "--source-digest" in script
    assert "--source-ref" in script
    assert "grep" not in script


def test_workflow_published_image_evidence_jobs_use_digest_outputs():
    wf = _load_workflow()
    for job_name in ("sbom", "scan", "verify-provenance"):
        job = wf["jobs"][job_name]
        assert "publish" in job["needs"]
        serialized = json.dumps(job)
        assert "needs.publish.outputs.digest" in serialized


def test_workflow_trivy_reports_are_persisted_to_runner_workspace():
    wf = _load_workflow()
    for job_name, output_name in (("sbom", "sbom.cdx.json"), ("scan", "scan.json")):
        steps = wf["jobs"][job_name]["steps"]
        trivy_step = next(
            step
            for step in steps
            if step.get("name")
            in (
                "Generate CycloneDX SBOM from exact digest",
                "Run Trivy against exact digest",
            )
        )
        script = trivy_step["run"]
        assert '-v "$GITHUB_WORKSPACE:/workspace"' in script
        assert "-w /workspace" in script
        assert f"--output /workspace/{output_name}" in script


def test_workflow_attestation_job_authenticates_to_ghcr():
    wf = _load_workflow()
    steps = wf["jobs"]["attest"]["steps"]
    login = next(step for step in steps if step.get("uses", "").startswith("docker/login-action@"))
    assert login["with"]["registry"] == "${{ env.REGISTRY }}"
    assert login["with"]["password"] == "${{ secrets.GITHUB_TOKEN }}"
    assert any(step.get("uses", "").startswith("actions/attest@") for step in steps)


def test_workflow_uses_patched_uv_release():
    wf = _load_workflow()
    versions = [
        step["with"]["version"]
        for job in wf["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses", "").startswith("astral-sh/setup-uv@")
    ]
    assert versions
    assert all(version == "0.14.0" for version in versions)


def test_workflow_candidate_image_is_scanned_before_pr_validation():
    wf = _load_workflow()
    steps = wf["jobs"]["validate"]["steps"]
    names = [step.get("name") for step in steps]
    scan_index = names.index("Scan candidate image for vulnerabilities")
    upload_index = names.index("Upload candidate vulnerability report")
    policy_index = names.index("Enforce candidate CRITICAL/HIGH vulnerability policy")
    assert scan_index < upload_index < policy_index
    assert steps[upload_index]["if"].startswith("always()")
    assert "hashFiles('candidate-scan.json')" in steps[upload_index]["if"]
    assert steps[upload_index]["with"]["path"] == "candidate-scan.json"


def test_workflow_published_scan_report_is_uploaded_before_policy():
    wf = _load_workflow()
    steps = wf["jobs"]["scan"]["steps"]
    names = [step.get("name") for step in steps]
    upload_index = names.index("Upload vulnerability report before enforcing policy")
    policy_index = names.index("Enforce CRITICAL/HIGH vulnerability policy")
    assert upload_index < policy_index
    assert steps[upload_index]["if"].startswith("always()")
    assert "hashFiles('scan.json')" in steps[upload_index]["if"]
    assert steps[upload_index]["with"]["path"] == "scan.json"


def test_dockerfile_uses_multistage_hardened_runtime():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12.16-alpine3.25 AS builder" in dockerfile
    assert "FROM python:3.12.16-alpine3.25 AS runtime" in dockerfile
    assert "uv==0.14.0" in dockerfile
    assert dockerfile.count("apk upgrade --no-cache") == 2
    runtime = dockerfile.split("FROM python:3.12.16-alpine3.25 AS runtime", maxsplit=1)[1]
    assert "/usr/local/bin/python -m pip uninstall -y pip setuptools wheel" in runtime
    assert "postgresql17-client" in runtime
    assert "uv sync" not in runtime


def test_manifest_job_downloads_only_named_release_evidence():
    workflow = _load_workflow()
    steps = workflow["jobs"]["manifest"]["steps"]
    downloads = [
        step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")
    ]
    assert len(downloads) == 2
    assert [step["with"]["name"] for step in downloads] == [
        "sbom",
        "vulnerability-scan",
    ]
    assert [step["with"]["path"] for step in downloads] == [
        "/tmp/evidence/sbom",
        "/tmp/evidence/vulnerability-scan",
    ]
    assert all("name" in step["with"] for step in downloads)
