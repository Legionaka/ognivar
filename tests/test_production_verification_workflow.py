"""Structural and security tests for the manual deployment verification workflow."""

from pathlib import Path

import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = REPOSITORY_ROOT / ".github" / "workflows" / "production-verification.yml"


def _load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


def _triggers(workflow: dict) -> dict:
    # PyYAML's YAML 1.1 resolver may parse the unquoted key "on" as True.
    return workflow.get("on", workflow.get(True, {}))


def test_verification_is_manual_only_and_inputs_are_constrained():
    workflow = _load_workflow()
    triggers = _triggers(workflow)
    assert set(triggers) == {"workflow_dispatch"}
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert inputs["target_environment"]["type"] == "choice"
    assert inputs["target_environment"]["options"] == ["staging", "production"]
    for name in (
        "base_url",
        "expected_version",
        "expected_revision",
        "expected_release_id",
    ):
        assert inputs[name]["required"] is True


def test_verification_only_runs_from_main_with_read_only_permissions():
    workflow = _load_workflow()
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["verify"]
    assert job["if"] == "github.ref == 'refs/heads/main'"
    assert job["environment"]["name"] == "${{ inputs.target_environment }}"
    assert job["permissions"] == {"contents": "read"}


def test_verification_uses_the_existing_non_mutating_smoke_checker():
    job = _load_workflow()["jobs"]["verify"]
    steps = job["steps"]
    smoke = next(step for step in steps if step.get("id") == "verify")
    command = smoke["run"]
    assert "uv run python -m app.smoke" in command
    for argument in (
        "--base-url",
        "--expected-version",
        "--expected-revision",
        "--expected-release-id",
        "--expected-environment",
        "--check-metrics",
        "--json",
    ):
        assert argument in command
    assert "app.migrations" not in command
    assert "docker push" not in command
    assert "docker/build-push-action" not in str(steps)


def test_optional_authentication_secrets_are_passed_by_variable_name_only():
    job = _load_workflow()["jobs"]["verify"]
    env = job["env"]
    assert "secrets.OGNIVAR_METRICS_TOKEN" in env["OGNIVAR_METRICS_TOKEN"]
    assert "secrets.OGNIVAR_VERIFICATION_API_KEY" in env["OGNIVAR_VERIFICATION_API_KEY"]
    smoke = next(step for step in job["steps"] if step.get("id") == "verify")
    assert "--metrics-token-env OGNIVAR_METRICS_TOKEN" in smoke["run"]
    assert "--api-key-env OGNIVAR_VERIFICATION_API_KEY" in smoke["run"]
    assert "echo \"$OGNIVAR_METRICS_TOKEN\"" not in smoke["run"]
    assert "echo \"$OGNIVAR_VERIFICATION_API_KEY\"" not in smoke["run"]


def test_verification_report_is_uploaded_even_when_checks_fail():
    job = _load_workflow()["jobs"]["verify"]
    upload = next(
        step for step in job["steps"] if step.get("name") == "Upload sanitized verification report"
    )
    assert upload["if"] == "always()"
    assert upload["with"]["path"] == "production-verification.json"
    assert upload["with"]["retention-days"] == 90
    gate = next(step for step in job["steps"] if step.get("name") == "Enforce verification result")
    assert gate["if"] == "always()"
    assert "VERIFICATION_EXIT_CODE" in gate["env"]


def test_workflow_has_no_deployment_or_publication_privileges():
    workflow = _load_workflow()
    serialized = str(workflow).lower()
    assert "contents: write" not in serialized
    assert "packages: write" not in serialized
    assert "deployments: write" not in serialized
    assert "id-token: write" not in serialized
    assert "ghcr.io" not in serialized
