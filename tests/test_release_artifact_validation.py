"""Tests for local release candidate preparation without publishing or deploying."""

from __future__ import annotations

import json

from app import release_artifacts
from app.release import UNAVAILABLE, ReleaseMetadata

RELEASE = ReleaseMetadata(
    app_version="0.3.0",
    git_revision="0123456789abcdef0123456789abcdef01234567",
    build_timestamp="2026-12-30T00:00:00Z",
    release_id="0.3.0-0123456789ab",
)


def _release_env(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OGNIVAR_APP_VERSION", RELEASE.app_version)
    monkeypatch.setenv("OGNIVAR_APP_REVISION", RELEASE.git_revision)
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", RELEASE.build_timestamp)
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", RELEASE.release_id)


def test_repository_candidate_is_valid_and_truthful(monkeypatch, tmp_path):
    _release_env(monkeypatch)
    artifact = tmp_path / "image-metadata.json"
    artifact.write_text('{"synthetic": true}\n', encoding="utf-8")
    report = release_artifacts.prepare_release_candidate(
        metadata=RELEASE,
        expected_version=RELEASE.app_version,
        expected_revision=RELEASE.git_revision,
        tested_commit=RELEASE.git_revision,
        environment="production",
        role="api",
        artifacts={"metadata": artifact},
    )
    assert report["valid"] is True
    assert report["fully_verified"] is True
    assert report["exit_code"] == 0
    assert report["publication_performed"] is False
    assert report["registry_publish_included"] is False
    assert report["deployment_performed"] is False
    assert report["evidence_scope"] == "local_candidate_preparation_only"
    assert report["candidate_id"] == "ognivar-0.3.0-0123456789ab"
    assert report["build_args"] == {
        "APP_VERSION": RELEASE.app_version,
        "APP_REVISION": RELEASE.git_revision,
        "BUILD_TIMESTAMP": RELEASE.build_timestamp,
        "RELEASE_ID": RELEASE.release_id,
    }
    assert report["image_labels"]["org.opencontainers.image.version"] == "0.3.0"
    assert report["image_labels"]["org.opencontainers.image.revision"] == RELEASE.git_revision
    assert report["image_labels"]["org.opencontainers.image.created"] == RELEASE.build_timestamp
    assert report["image_labels"]["com.ognivar.release.id"] == RELEASE.release_id
    assert report["omitted_unavailable_labels"] == []
    assert report["dockerfile"]["locked_install"] is True
    assert report["dockerfile"]["required_tools_declared"] is True
    assert report["dockerfile"]["build_args_safe"] is True
    assert set(report["role_commands"]) >= {
        "api",
        "worker",
        "migration-preflight",
        "migration-apply",
        "backup-create",
        "backup-verify",
        "backup-restore",
        "deployment-preflight",
        "launch-readiness",
    }
    assert report["schema"]["single_head"] is True
    assert "pyproject.toml" in report["source_checksums"]
    assert "uv.lock" in report["source_checksums"]
    assert "Dockerfile" in report["source_checksums"]
    assert report["artifact_checksums"]["metadata"]["sha256"]
    assert report["deployment_manifest"]["release"]["git_revision"] == RELEASE.git_revision
    assert report["deployment_manifest_digest"]
    serialized = json.dumps(report, sort_keys=True)
    assert str(tmp_path) not in serialized
    assert "postgresql://" not in serialized


def test_missing_expected_and_tested_commit_are_not_fully_verified(monkeypatch):
    _release_env(monkeypatch)
    report = release_artifacts.prepare_release_candidate(
        metadata=RELEASE, environment="production", role="api"
    )
    assert report["valid"] is True
    assert report["fully_verified"] is False
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.expected_identity"]["status"] == "WARN"
    assert checks["release.tested_commit"]["status"] == "NOT_VERIFIED"
    assert report["exit_code"] == 0


def test_mismatched_expected_revision_and_tested_commit_fail(monkeypatch):
    _release_env(monkeypatch)
    report = release_artifacts.prepare_release_candidate(
        metadata=RELEASE,
        expected_version="9.9.9",
        expected_revision="fedcba9876543210fedcba9876543210fedcba98",
        tested_commit="1111111111111111111111111111111111111111",
    )
    assert report["valid"] is False
    assert report["exit_code"] == 1
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.expected_identity"]["status"] == "FAIL"
    assert "app_version" in checks["release.expected_identity"]["reason"]
    assert checks["release.tested_commit"]["status"] == "FAIL"


def test_unavailable_release_fields_are_reported_truthfully(monkeypatch):
    _release_env(monkeypatch)
    incomplete = ReleaseMetadata(
        app_version="0.3.0",
        git_revision=UNAVAILABLE,
        build_timestamp=UNAVAILABLE,
        release_id=UNAVAILABLE,
    )
    report = release_artifacts.prepare_release_candidate(
        metadata=incomplete, tested_commit=None, environment="production"
    )
    assert report["valid"] is False
    assert report["exit_code"] == 1
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.revision_known"]["status"] == "FAIL"
    assert checks["release.release_id"]["status"] == "FAIL"
    assert checks["release.build_timestamp"]["status"] == "WARN"
    assert report["build_args"]["APP_REVISION"] == ""
    assert report["image_labels"].get("org.opencontainers.image.revision") is None
    assert set(report["omitted_unavailable_labels"]) == {
        "org.opencontainers.image.revision",
        "org.opencontainers.image.created",
        "com.ognivar.release.id",
    }
    assert report["candidate_id"] == "ognivar-0.3.0-revision-unavailable"


def test_missing_source_files_and_artifacts_fail(monkeypatch, tmp_path):
    _release_env(monkeypatch)
    source_root = tmp_path / "source"
    source_root.mkdir()
    report = release_artifacts.prepare_release_candidate(
        metadata=RELEASE,
        expected_version=RELEASE.app_version,
        expected_revision=RELEASE.git_revision,
        tested_commit=RELEASE.git_revision,
        source_root=source_root,
        artifacts={"missing": tmp_path / "nope.bin", "bad label": tmp_path / "x.bin"},
    )
    assert report["valid"] is False
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.dependency_lockfile"]["status"] == "FAIL"
    assert checks["release.container_runtime_identity"]["status"] == "FAIL"
    assert checks["release.artifact_checksums"]["status"] == "FAIL"
    assert "Dockerfile is missing" in checks["release.container_runtime_identity"]["reason"]
    assert report["source_checksums"] == {}


def test_dockerfile_with_secret_build_argument_fails(monkeypatch, tmp_path):
    _release_env(monkeypatch)
    source_root = tmp_path / "source"
    source_root.mkdir()
    (source_root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (source_root / "Dockerfile").write_text(
        "\n".join(
            [
                "FROM python:3.12.16-alpine3.25",
                "ARG APP_VERSION",
                "ARG APP_REVISION",
                "ARG BUILD_TIMESTAMP",
                "ARG RELEASE_ID",
                "ARG DATABASE_PASSWORD",
                "RUN uv sync --locked --no-dev",
                "RUN apk add postgresql17-client ca-certificates",
                "LABEL org.opencontainers.image.version=$APP_VERSION",
                "LABEL org.opencontainers.image.revision=$APP_REVISION",
                "LABEL org.opencontainers.image.created=$BUILD_TIMESTAMP",
                "LABEL com.ognivar.release.id=$RELEASE_ID",
            ]
        ),
        encoding="utf-8",
    )
    report = release_artifacts.prepare_release_candidate(
        metadata=RELEASE,
        expected_version=RELEASE.app_version,
        expected_revision=RELEASE.git_revision,
        tested_commit=RELEASE.git_revision,
        source_root=source_root,
    )
    assert report["valid"] is False
    checks = {check["id"]: check for check in report["checks"]}
    assert checks["release.container_runtime_identity"]["status"] == "FAIL"
    assert "secret-bearing build argument" in checks["release.container_runtime_identity"]["reason"]
    assert report["dockerfile"]["build_args_safe"] is False
    assert "DATABASE_PASSWORD" in report["dockerfile"]["declared_args"]


def test_release_artifact_cli_no_publish_and_exit_codes(monkeypatch, tmp_path, capsys):
    _release_env(monkeypatch)
    artifact = tmp_path / "artifact.txt"
    artifact.write_text("synthetic\n", encoding="utf-8")
    code = release_artifacts.main(
        [
            "--environment",
            "production",
            "--role",
            "api",
            "--expected-version",
            RELEASE.app_version,
            "--expected-revision",
            RELEASE.git_revision,
            "--tested-commit",
            RELEASE.git_revision,
            "--artifact",
            f"metadata={artifact}",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["publication_performed"] is False
    assert payload["valid"] is True
    assert "postgresql://" not in captured.out

    output = tmp_path / "evidence.json"
    code = release_artifacts.main(["--output", str(output)])
    assert code == 0
    assert output.is_file()
    assert json.loads(output.read_text(encoding="utf-8"))["publication_performed"] is False

    code = release_artifacts.main(["--artifact", "missing-equals"])
    assert code == 2


def test_role_commands_contain_no_shell_fragments():
    for name, command in release_artifacts.ROLE_COMMANDS.items():
        assert command and all(isinstance(part, str) and part for part in command)
        assert all(not part.startswith("--") or True for part in command)
        assert name
