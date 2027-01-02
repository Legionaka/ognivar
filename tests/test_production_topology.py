"""Static and contract tests for production process topology and container hardening."""

from __future__ import annotations

import re
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _production_compose() -> str:
    return (REPOSITORY_ROOT / "docker-compose.production.yml").read_text(encoding="utf-8")


def test_production_compose_uses_external_immutable_image_and_configuration():
    text = _production_compose()
    assert "build:" not in text
    assert "${OGNIVAR_IMAGE:?" in text
    assert "${OGNIVAR_ENV_FILE:?" in text
    assert "env_file: .env" not in text
    assert "postgresql+psycopg://" not in text
    assert "POSTGRES_PASSWORD" not in text
    assert "db:" not in text
    assert "prometheus:" not in text


def test_production_compose_declares_expected_roles_and_commands():
    text = _production_compose()
    for service in ("migrate:", "api:", "worker:", "backup:"):
        assert service in text
    assert '["python", "-m", "app.migrations", "apply"]' in text
    assert '["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]' in text
    assert '["python", "-m", "app.worker"]' in text
    assert '["python", "-m", "app.backup", "create"]' in text
    assert 'profiles: ["backup"]' in text
    assert "alembic upgrade" not in text


def test_production_compose_hardening_and_dependency_order():
    text = _production_compose()
    assert text.count("init: true") >= 1
    assert text.count("read_only: true") >= 1
    assert text.count("no-new-privileges:true") >= 1
    assert text.count("cap_drop:") >= 1
    assert text.count("- ALL") >= 1
    assert "- /tmp" in text
    assert "privileged:" not in text
    assert "cap_add:" not in text
    assert "docker.sock" not in text
    assert "devices:" not in text
    assert "restart: always" not in text
    assert "restart: unless-stopped" in text
    assert "stop_grace_period: 45s" in text
    assert "stop_grace_period: 120s" in text
    assert "stop_grace_period: 330s" in text
    assert text.count("condition: service_completed_successfully") == 2
    assert "healthcheck:\n      disable: true" in text
    assert text.count("127.0.0.1:${OGNIVAR_API_PUBLISHED_PORT:-8000}:8000") == 1
    assert "0.0.0.0:" not in text


def test_production_compose_keeps_database_url_roles_separate():
    text = _production_compose()
    assert text.count("${DATABASE_URL_UNPOOLED:?") == 4
    assert text.count("${DATABASE_URL:?Set DATABASE_URL to the application PostgreSQL URL}") == 2
    assert 'DATABASE_URL_UNPOOLED: ""' in text
    assert 'OGNIVAR_MFA_ENCRYPTION_KEY: ""' in text
    assert 'OGNIVAR_BOOTSTRAP_KEY: ""' in text
    assert 'OGNIVAR_BOOTSTRAP_ENABLED: "false"' in text
    assert "OGNIVAR_BACKUP_DIR: /var/lib/ognivar/backups" in text
    assert "ognivar_backups:/var/lib/ognivar/backups" in text


def test_dockerfile_runtime_hardening_and_release_identity():
    dockerfile = (REPOSITORY_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12.16-alpine3.25 AS builder" in dockerfile
    assert "FROM python:3.12.16-alpine3.25 AS runtime" in dockerfile
    assert "uv sync --locked --no-dev --no-install-project --no-cache" in dockerfile
    assert "--no-cache-dir" in dockerfile
    assert "postgresql17-client" in dockerfile
    assert "ca-certificates" in dockerfile
    assert dockerfile.count("apk upgrade --no-cache") == 2
    assert "adduser -S -D -H -u 10001" in dockerfile
    assert "USER appuser" in dockerfile
    assert "STOPSIGNAL SIGTERM" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert 'org.opencontainers.image.title="ognivar-monitor"' in dockerfile
    assert "org.opencontainers.image.version" in dockerfile
    assert "org.opencontainers.image.revision" in dockerfile
    assert "org.opencontainers.image.created" in dockerfile
    assert "com.ognivar.release.id" in dockerfile
    for forbidden in (
        ".git",
        'pip install --no-cache-dir "uv==0.10.0" && uv sync --locked --all-groups',
        "ARG DATABASE",
        "ARG OGNIVAR_MFA",
        "ARG OGNIVAR_BACKUP",
        "USER root",
        "curl | sh",
        "docker.sock",
        "apt-get",
        "useradd",
    ):
        assert forbidden not in dockerfile


def test_dockerignore_excludes_local_state_secrets_and_build_noise():
    dockerignore = (REPOSITORY_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for excluded in (".git", ".env", ".env.*", ".venv", "__pycache__", "backups", "tests", "docs"):
        assert excluded in dockerignore.splitlines()


def test_production_topology_and_migration_contract_documented():
    deployment = (REPOSITORY_ROOT / "docs/operations/production-deployment.md").read_text(
        encoding="utf-8"
    )
    database = (REPOSITORY_ROOT / "docs/operations/production-database.md").read_text(
        encoding="utf-8"
    )
    for phrase in (
        "docker-compose.production.yml",
        "immutable",
        "worker",
        "replica",
        "no distributed",
        "monitoring",
    ):
        assert phrase.lower() in deployment.lower()
    for phrase in (
        "preflight",
        "apply",
        "advisory lock",
        "backup",
        "backward-compatible",
        "forward-fix",
        "0023_browser_onboarding",
        "0022_mfa_lifecycle_maintenance",
    ):
        assert phrase.lower() in database.lower()


def test_no_plaintext_secrets_in_production_compose():
    text = _production_compose()
    assert not re.search(r"(?i)(password|secret|token)\s*[:=]\s*[A-Za-z0-9+/]{16,}", text)
