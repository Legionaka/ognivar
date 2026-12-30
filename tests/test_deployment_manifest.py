"""Tests for deterministic sanitized deployment manifests and comparison."""

from __future__ import annotations

import json

import pytest

from app import deployment_manifest as manifest_module
from app.config import Settings
from app.deployment_manifest import (
    APP_NAME,
    MANIFEST_SCHEMA_VERSION,
    build_deployment_manifest,
    canonical_manifest_json,
    compare_manifests,
    manifest_digest,
    validate_manifest,
)
from app.release import ReleaseMetadata

RELEASE = ReleaseMetadata(
    app_version="0.3.0",
    git_revision="0123456789abcdef0123456789abcdef01234567",
    build_timestamp="2026-12-30T00:00:00Z",
    release_id="0.3.0-0123456789ab",
)


def _settings(**overrides):
    values = {
        "app_env": "production",
        "database_url": (
            "postgresql+psycopg://api_user:synthetic-api-pass@db.example.internal:5432/ognivar"
            "?sslmode=verify-full"
        ),
        "database_url_unpooled": (
            "postgresql+psycopg://migration_user:synthetic-mig-pass@db.example.internal:5432/ognivar"
            "?sslmode=verify-full"
        ),
        "schema_compatibility_check": True,
    }
    values.update(overrides)
    return Settings(**values)


def test_manifest_is_deterministic_and_sanitized():
    settings = _settings()
    first = build_deployment_manifest(
        settings, role="api", environment="production", release_metadata=RELEASE
    )
    second = build_deployment_manifest(
        settings, role="api", environment="production", release_metadata=RELEASE
    )
    assert first == second
    assert canonical_manifest_json(first) == canonical_manifest_json(second)
    assert manifest_digest(first) == manifest_digest(second)
    assert first["schema_version"] == MANIFEST_SCHEMA_VERSION
    assert first["manifest_type"] == "ognivar-deployment-manifest"
    assert first["app"]["name"] == APP_NAME
    assert first["app"]["version"] == "0.3.0"
    assert first["release"]["release_id"] == RELEASE.release_id
    assert first["release"]["git_revision"] == RELEASE.git_revision
    assert first["release"]["build_timestamp"] == RELEASE.build_timestamp
    assert first["release"]["image"] == "unavailable"
    assert first["environment"] == "production"
    assert first["role"] == "api"
    assert first["schema"]["single_head"] is True
    assert first["schema"]["revision"] == first["schema"]["repository_heads"][0]
    assert first["config_contract_version"] == "1.0"
    assert first["tooling_version"] == "1.0"
    assert "runtime_configuration" in first["required_checks"]
    assert first["compatibility"]["strict_configuration"] is True
    assert first["compatibility"]["migration_required_before_workloads"] is True
    assert first["compatibility"]["release_identity_complete"] is True
    serialized = json.dumps(first, sort_keys=True)
    assert "synthetic-api-pass" not in serialized
    assert "synthetic-mig-pass" not in serialized
    assert "db.example.internal" not in serialized
    assert "api_user" not in serialized
    assert validate_manifest(first) == []


def test_manifest_accepts_immutable_image_reference_only():
    settings = _settings()
    digest = "sha256:" + "a" * 64
    image = f"registry.example.test/ognivar/monitor@ {digest}".replace(" ", "")
    manifest = build_deployment_manifest(
        settings,
        role="api",
        environment="production",
        image=image,
        release_metadata=RELEASE,
    )
    assert manifest["release"]["image"] == image
    assert validate_manifest(manifest) == []
    for bad in (
        "https://registry.example.test/ognivar/monitor:0.3.0",
        "user:password@registry.example.test/ognivar/monitor:0.3.0",
        "registry.example.test/ognivar/monitor@sha256:nothex",
        "registry.example.test/ognivar/monitor:0.3.0 extra",
    ):
        with pytest.raises(ValueError):
            build_deployment_manifest(
                settings,
                role="api",
                environment="production",
                image=bad,
                release_metadata=RELEASE,
            )


def test_manifest_marks_unavailable_release_fields():
    incomplete = ReleaseMetadata(
        app_version="0.3.0",
        git_revision="unavailable",
        build_timestamp="unavailable",
        release_id="unavailable",
    )
    manifest = build_deployment_manifest(
        _settings(), role="migration", environment="production", release_metadata=incomplete
    )
    assert manifest["release"]["git_revision"] == "unavailable"
    assert manifest["compatibility"]["release_identity_complete"] is False
    assert "backup_readiness" in manifest["required_checks"]
    assert validate_manifest(manifest) == []


def test_role_required_checks_differ():
    settings = _settings()
    api = build_deployment_manifest(
        settings, role="api", environment="production", release_metadata=RELEASE
    )
    backup = build_deployment_manifest(
        settings, role="backup", environment="production", release_metadata=RELEASE
    )
    assert "post_deploy_smoke" in api["required_checks"]
    assert "backup_readiness" not in api["required_checks"]
    assert "backup_readiness" in backup["required_checks"]
    assert "post_deploy_smoke" not in backup["required_checks"]


def test_validate_manifest_rejects_missing_keys_and_secret_fields():
    manifest = build_deployment_manifest(
        _settings(), role="api", environment="production", release_metadata=RELEASE
    )
    broken = dict(manifest)
    broken.pop("release")
    errors = validate_manifest(broken)
    assert any("missing required field: release" in error for error in errors)
    leaked = dict(manifest)
    leaked["database_url"] = "postgresql://user:pass@example.invalid/db"
    errors = validate_manifest(leaked)
    assert "manifest contains forbidden secret-bearing fields" in errors
    nested = json.loads(json.dumps(manifest))
    nested["release"]["token"] = "synthetic"
    assert "manifest contains forbidden secret-bearing fields" in validate_manifest(nested)
    assert validate_manifest([]) == ["manifest must be a JSON object"]


def test_compare_manifests_equal_and_differences():
    settings = _settings()
    expected = build_deployment_manifest(
        settings, role="api", environment="production", release_metadata=RELEASE
    )
    same = compare_manifests(expected, expected)
    assert same["compatible"] is True
    assert same["differences"] == []

    other_release = ReleaseMetadata(
        app_version="0.3.0",
        git_revision="fedcba9876543210fedcba9876543210fedcba98",
        build_timestamp="2026-12-30T01:00:00Z",
        release_id="0.3.0-fedcba987654",
    )
    observed = build_deployment_manifest(
        settings, role="api", environment="production", release_metadata=other_release
    )
    diff = compare_manifests(expected, observed)
    assert diff["compatible"] is False
    fields = {entry["field"] for entry in diff["differences"]}
    assert {"git_revision", "release_id", "build_timestamp"} <= fields
    assert "schema_revision" not in fields


def test_compare_manifests_treats_unavailable_as_mismatch():
    expected = build_deployment_manifest(
        _settings(), role="api", environment="production", release_metadata=RELEASE
    )
    observed = build_deployment_manifest(
        _settings(),
        role="api",
        environment="production",
        image="registry.example.test/ognivar/monitor:0.3.0",
        release_metadata=RELEASE,
    )
    diff = compare_manifests(expected, observed)
    assert diff["compatible"] is False
    image_diff = next(entry for entry in diff["differences"] if entry["field"] == "image")
    assert image_diff["expected"] == "unavailable"


def test_manifest_cli_build_validate_compare(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OGNIVAR_APP_VERSION", "0.3.0")
    monkeypatch.setenv("OGNIVAR_APP_REVISION", RELEASE.git_revision)
    monkeypatch.setenv("OGNIVAR_BUILD_TIMESTAMP", RELEASE.build_timestamp)
    monkeypatch.setenv("OGNIVAR_RELEASE_ID", RELEASE.release_id)
    code = manifest_module.main(["--role", "api", "--environment", "production", "--json"])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["valid"] is True
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(json.dumps(payload["manifest"]), encoding="utf-8")

    code = manifest_module.main(["--validate", str(manifest_file), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["valid"] is True

    envelope_file = tmp_path / "envelope.json"
    envelope_file.write_text(json.dumps(payload), encoding="utf-8")
    code = manifest_module.main(["--validate", str(envelope_file), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["valid"] is True

    second_file = tmp_path / "second.json"
    second_file.write_text(json.dumps(payload["manifest"]), encoding="utf-8")
    code = manifest_module.main(["--compare", str(manifest_file), str(second_file), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["compatible"] is True

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("not-json", encoding="utf-8")
    code = manifest_module.main(["--validate", str(bad_file)])
    assert code == 2
