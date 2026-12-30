"""Consistency checks for production operations documentation and alert metadata."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
OPERATIONS = REPOSITORY_ROOT / "docs/operations"
CANONICAL_DOCS = (
    "production-environment.md",
    "production-deployment.md",
    "production-secrets.md",
    "production-database.md",
    "production-networking.md",
    "production-monitoring.md",
    "production-backups.md",
    "production-rollback.md",
    "controlled-launch.md",
    "production-acceptance-checklist.md",
    "release-evidence.md",
    "release-acceptance-checklist.md",
    "rollback-and-forward-recovery.md",
    "production-configuration.md",
    "health-and-readiness.md",
    "release-management.md",
    "deployment-troubleshooting.md",
)


def _read(name: str) -> str:
    return (OPERATIONS / name).read_text(encoding="utf-8")


def test_canonical_operations_docs_exist_and_are_not_empty():
    for name in CANONICAL_DOCS:
        text = _read(name)
        assert text.strip(), f"{name} is empty"
    index = _read("README.md")
    for name in CANONICAL_DOCS:
        assert f"({name})" in index, f"{name} missing from docs/operations/README.md"


def test_operations_and_readme_links_resolve():
    documents = [*OPERATIONS.glob("*.md"), REPOSITORY_ROOT / "README.md"]
    for path in documents:
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if "](../" not in line and "](./" not in line:
                continue
            start = line.find("](")
            while start != -1:
                end = line.find(")", start + 2)
                if end == -1:
                    break
                target = line[start + 2 : end].split("#", 1)[0]
                start = line.find("](", end)
                if not target or urlsplit(target).scheme:
                    continue
                resolved = (path.parent / target).resolve()
                assert resolved.exists(), f"{path} links to missing {target}"


def test_docs_cover_required_controls_without_overclaiming():
    environment = _read("production-environment.md")
    assert "staging" in environment and "production" in environment
    assert "inventory" in environment and "never emits values" in environment

    secrets = _read("production-secrets.md")
    for phrase in (
        "provider-neutral",
        "placeholder",
        "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS",
        "OGNIVAR_BACKUP_ENCRYPTION_KEY",
        "decryption",
        "rotation",
        "DATABASE_URL_UNPOOLED",
    ):
        assert phrase in secrets

    database = _read("production-database.md")
    for phrase in (
        "no new migration",
        "0022_mfa_lifecycle_maintenance",
        "TLS",
        "pool_pre_ping",
        "NullPool",
        "mutations_performed",
        "read-only",
        "advisory lock",
        "forward-fix",
        "backup",
    ):
        assert phrase.lower() in database.lower()

    networking = _read("production-networking.md")
    for phrase in (
        "Forwarded headers",
        "OGNIVAR_TRUSTED_PROXY_HOSTS",
        "OGNIVAR_METRICS_ALLOWED_HOSTS",
        "NOT VERIFIED",
        "loopback",
    ):
        assert phrase.lower() in networking.lower()

    monitoring = _read("production-monitoring.md")
    for phrase in (
        "Emission",
        "Collection",
        "Evaluation",
        "Routing",
        "Delivery",
        "Acknowledgement",
        "25 rules",
        "promtool",
        "NOT VERIFIED",
    ):
        assert phrase.lower() in monitoring.lower()

    backups = _read("production-backups.md")
    for phrase in (
        "provider PITR",
        "NOT_VERIFIED",
        "encryption key",
        "S3",
        "never uploads",
        "local_rehearsal",
    ):
        assert phrase.lower() in backups.lower()

    rollback = _read("production-rollback.md")
    for phrase in (
        "forward-fix",
        "not implemented",
        "downgrade",
        "Owner",
        "Evidence",
        "MFA",
        "Isolated rehearsal",
    ):
        assert phrase.lower() in rollback.lower()

    launch = _read("controlled-launch.md")
    for phrase in (
        "PRODUCTION_READY",
        "PRODUCTION_ACCEPTANCE_PENDING",
        "READY_FOR_OPERATOR_REVIEW",
        "READY_FOR_REHEARSAL",
        "BLOCKED",
        "NOT_VERIFIED",
        "operator",
        "migration",
    ):
        assert phrase in launch

    checklist = _read("production-acceptance-checklist.md")
    for phrase in (
        "15 evidence categories",
        "operator_approval",
        "post_deploy_verification",
        "never emits",
        "local_rehearsal",
    ):
        assert phrase.lower() in checklist.lower()

    evidence = _read("release-evidence.md")
    for phrase in (
        "app_version",
        "git_revision",
        "release_id",
        "sanitized",
        "72-hour",
        "local_rehearsal",
    ):
        assert phrase.lower() in evidence.lower()

    acceptance = _read("release-acceptance-checklist.md")
    assert "production acceptance checklist" in acceptance.lower()
    legacy_rollback = _read("rollback-and-forward-recovery.md")
    assert "production-rollback.md" in legacy_rollback


def test_alert_rules_have_actionable_metadata_and_bounded_count():
    alerts = (REPOSITORY_ROOT / "monitoring/alerts/ognivar-alerts.yml").read_text(encoding="utf-8")
    assert alerts.count("      - alert: ") == 25
    assert alerts.count("  - name: ") == 4
    assert alerts.count("severity: critical") + alerts.count("severity: warning") >= 25
    assert alerts.count("summary:") >= 25
    assert alerts.count("description:") >= 25
    assert alerts.count("runbook:") >= 25
    for forbidden in ("password", "token=", "postgresql://", "tenant_id"):
        assert forbidden not in alerts


def test_ci_workflow_references_new_documentation():
    workflow = (REPOSITORY_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for name in (
        "production-environment.md",
        "production-secrets.md",
        "production-database.md",
        "production-networking.md",
        "production-monitoring.md",
        "production-backups.md",
        "production-rollback.md",
        "controlled-launch.md",
        "production-acceptance-checklist.md",
        "release-evidence.md",
    ):
        assert f"docs/operations/{name}" in workflow
