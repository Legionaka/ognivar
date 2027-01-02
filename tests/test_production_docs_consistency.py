"""Consistency checks for production operations documentation and alert metadata."""

from __future__ import annotations

import importlib.metadata
import tomllib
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


def _root_doc(name: str) -> str:
    return (REPOSITORY_ROOT / name).read_text(encoding="utf-8")


def _assert_all(text: str, values: set[str] | list[str], label: str) -> None:
    missing = [value for value in values if value not in text]
    assert not missing, f"{label} is missing: {missing}"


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
        "0023_browser_onboarding",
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


def test_canonical_version_alignment():
    from app.release import APP_VERSION

    assert APP_VERSION == "0.3.0"
    project = tomllib.loads((REPOSITORY_ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"
    ]
    if "version" in project:
        assert project["version"] == APP_VERSION
    else:
        assert "version" in project.get("dynamic", [])
        assert importlib.metadata.version("ognivar-monitor") == APP_VERSION

    lock = tomllib.loads((REPOSITORY_ROOT / "uv.lock").read_text(encoding="utf-8"))
    root = next(package for package in lock["package"] if package["name"] == "ognivar-monitor")
    assert root.get("version", APP_VERSION) == APP_VERSION


def test_api_key_scope_documentation_matches_implementation():
    from app.auth import API_KEY_SCOPES, ROLE_SCOPES

    assert len(API_KEY_SCOPES) == 13
    readme = _root_doc("README.md")
    architecture = _root_doc("docs/architecture.md")
    _assert_all(readme, API_KEY_SCOPES, "README API-key scopes")
    _assert_all(architecture, API_KEY_SCOPES, "architecture API-key scopes")
    assert ROLE_SCOPES["owner"] == API_KEY_SCOPES
    assert ROLE_SCOPES["admin"] == API_KEY_SCOPES
    assert ROLE_SCOPES["member"] < API_KEY_SCOPES
    assert ROLE_SCOPES["viewer"] < API_KEY_SCOPES
    for migration in (
        "0005_webhook_notifications",
        "0007_github_deployments",
        "0009_telemetry_ingestion",
        "0010_service_level_objectives",
        "0018_oncall_escalation",
    ):
        assert migration in readme and migration in architecture


def test_database_table_inventory_matches_models():
    from app.models import Base

    tables = set(Base.metadata.tables)
    assert len(tables) == 43
    architecture = _root_doc("docs/architecture.md")
    _assert_all(architecture, tables, "architecture table inventory")
    required = {
        "rate_limit_buckets",
        "slo_alert_states",
        "slo_alert_events",
        "public_status_pages",
        "github_integrations",
        "github_deployments",
        "github_deployment_events",
    }
    assert required <= tables


def test_m80_verification_and_pre_commit_rehearsal_labels():
    verification = _root_doc("docs/verification.md")
    for value in (
        "37c7447b30d52c862550234da42807eb7555d147",
        "52797525347",
        "52797536178",
        "694",
        "86%",
        "0022_mfa_lifecycle_maintenance",
    ):
        assert value in verification
    assert "M7.9" in verification and "historical" in verification.lower()
    assert "1,621" not in verification and "1,645" not in verification

    evidence = _read("release-evidence.md")
    rollback = _read("production-rollback.md")
    for text in (evidence, rollback):
        lowered = text.lower()
        assert "pre-commit" in lowered
        assert "a25bb7c" in text
        assert "PENDING" in text
    assert "37c7447b30d52c862550234da42807eb7555d147" in evidence
    assert "37c7447b30d52c862550234da42807eb7555d147" in rollback


def test_production_readiness_links_acceptance_documents():
    text = _root_doc("docs/production-readiness.md")
    for name in (
        "production-acceptance-checklist.md",
        "release-evidence.md",
        "controlled-launch.md",
    ):
        assert f"operations/{name}" in text


def test_trusted_proxy_documentation_covers_untrusted_and_trusted_headers():
    documents = [
        _root_doc("README.md"),
        _root_doc("docs/architecture.md"),
        _read("production-networking.md"),
    ]
    for text in documents:
        lowered = text.lower()
        assert "x-forwarded-for" in lowered
        assert "untrusted" in lowered
        assert "trusted proxy" in lowered or "trusted-proxy" in lowered
        assert "client identity" in lowered
    networking = _read("production-networking.md")
    assert "forwarded headers ignored" in networking.lower()
    assert "can supply client identity" in networking.lower()


def test_secret_fallback_behavior(monkeypatch):
    from app.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setenv("OGNIVAR_IDENTITY_TOKEN_KEY", "")
    monkeypatch.setenv("OGNIVAR_RATE_LIMIT_HASH_KEY", "rate-limit-key")
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "bootstrap-key")
    settings = get_settings()
    assert settings.ognivar_rate_limit_hash_key == "rate-limit-key"
    assert settings.ognivar_identity_token_key == "rate-limit-key"

    get_settings.cache_clear()
    monkeypatch.delenv("OGNIVAR_RATE_LIMIT_HASH_KEY")
    settings = get_settings()
    assert settings.ognivar_rate_limit_hash_key == "bootstrap-key"
    assert settings.ognivar_identity_token_key == "bootstrap-key"

    get_settings.cache_clear()
    monkeypatch.setenv("OGNIVAR_IDENTITY_TOKEN_KEY", "identity-key")
    settings = get_settings()
    assert settings.ognivar_identity_token_key == "identity-key"
    get_settings.cache_clear()


def test_backup_direct_url_indirection_documented_and_defaulted():
    from app.backup_config import BackupSettings

    assert BackupSettings().source_env == "DATABASE_URL_UNPOOLED"
    backups = _read("production-backups.md")
    readiness = _root_doc("docs/production-readiness.md")
    secrets = _read("production-secrets.md")
    for text in (backups, readiness, secrets):
        assert "OGNIVAR_BACKUP_SOURCE_ENV" in text
    assert (
        "OGNIVAR_BACKUP_SOURCE_DATABASE_URL" in backups
        or "OGNIVAR_BACKUP_SOURCE_DATABASE_URL" in readiness
    )


def test_invitation_ingress_rate_limit_documented_and_enforced():
    from app.rate_limiting import get_rate_limit_policy

    policy = get_rate_limit_policy("POST", "/api/v1/invitations/accept")
    assert policy is not None
    assert (policy.limit, policy.window_seconds) == (5, 300)

    readiness = _root_doc("docs/production-readiness.md")
    assert "location = /api/v1/invitations/accept" in readiness
    assert "limit_req zone=ognivar_login" in readiness
