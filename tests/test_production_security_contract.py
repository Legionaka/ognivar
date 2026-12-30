"""Focused regression tests for production security contracts and static safeguards."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.smoke import validate_target

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def test_smoke_target_rejects_credentials_untrusted_origins_and_unsafe_http():
    for target in (
        "https://user:password@monitor.example.test",
        "https://monitor.example.test/path",
        "https://monitor.example.test/?token=value",
        "https://monitor.example.test/#fragment",
        "http://monitor.example.test",
        "http://127.0.0.1:8000",
        "ftp://monitor.example.test",
    ):
        with pytest.raises(ValueError):
            validate_target(target, allow_local_http=False)
    origin, host = validate_target("https://monitor.example.test:8443", allow_local_http=False)
    assert origin == "https://monitor.example.test:8443"
    assert host == "monitor.example.test"
    origin, host = validate_target("http://127.0.0.1:8000", allow_local_http=True)
    assert origin == "http://127.0.0.1:8000"
    assert host == "127.0.0.1"


def test_smoke_http_client_disables_redirects_and_keeps_tls_verification():
    source = (REPOSITORY_ROOT / "app/smoke.py").read_text(encoding="utf-8")
    assert "follow_redirects=False" in source
    assert "verify=True" in source
    assert "verify=False" not in source
    assert "follow_redirects=True" not in source


def test_production_compose_has_no_privileged_or_host_daemon_access():
    source = (REPOSITORY_ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")
    for forbidden in (
        "privileged: true",
        "network_mode: host",
        "pid: host",
        "ipc: host",
        "/var/run/docker.sock",
        "docker.sock",
        "cap_add:",
        "devices:",
        "security_opt:\n      - seccomp:unconfined",
        "apparmor:unconfined",
    ):
        assert forbidden not in source


def test_ci_workflow_keeps_least_privilege_and_never_publishes_or_deploys():
    workflow = (REPOSITORY_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in workflow
    for forbidden in (
        "pull_request_target",
        "docker push",
        "docker login",
        "ghcr.io",
        "${{ secrets.",
        "secrets: inherit",
        "environment:",
        "kubectl",
        "helm upgrade",
        "--insecure",
    ):
        assert forbidden not in workflow
    for line in workflow.splitlines():
        if "docs/operations/" in line:
            continue
        assert "secrets." not in line, f"unexpected secret reference: {line.strip()}"


def test_launch_readiness_never_grants_production_ready_or_acceptance():
    source = (REPOSITORY_ROOT / "app/launch_readiness.py").read_text(encoding="utf-8")
    assert '"PRODUCTION_READY"' not in source
    assert '"production_ready": False' in source or '"production_ready": False' in source
    assert "production_acceptance_granted" in source
    assert "local_rehearsal_not_production_evidence" in source


def test_new_modules_do_not_embed_shell_invocations_or_eval():
    for name in (
        "environment_inventory.py",
        "secret_contract.py",
        "database_preflight.py",
        "deployment_manifest.py",
        "deployment_preflight.py",
        "launch_readiness.py",
        "release_artifacts.py",
        "backup_readiness.py",
    ):
        source = (REPOSITORY_ROOT / "app" / name).read_text(encoding="utf-8")
        for forbidden in ("shell=True", "eval(", "exec(", "os.system("):
            assert forbidden not in source, f"{name} contains {forbidden}"
