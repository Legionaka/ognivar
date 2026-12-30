"""Deterministic, sanitized deployment manifest and release comparison."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path

from app.config import Settings, get_settings, is_neon_pooled_url
from app.migrations import repository_heads
from app.release import UNAVAILABLE, ReleaseMetadata, load_release_metadata
from app.runtime_config import (
    RUNTIME_CONFIG_CONTRACT_VERSION,
    normalize_environment,
    normalize_role,
)

APP_NAME = "ognivar-monitor"
MANIFEST_SCHEMA_VERSION = "1.0"
TOOLING_VERSION = "1.0"
_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_REQUIRED_CHECK_SETS: dict[str, tuple[str, ...]] = {
    "api": (
        "database_configuration",
        "database_connectivity",
        "post_deploy_smoke",
        "release_identity",
        "runtime_configuration",
        "schema_compatibility",
        "secret_contract",
    ),
    "worker": (
        "database_configuration",
        "database_connectivity",
        "post_deploy_smoke",
        "release_identity",
        "runtime_configuration",
        "schema_compatibility",
        "secret_contract",
    ),
    "migration": (
        "backup_readiness",
        "database_configuration",
        "database_connectivity",
        "release_identity",
        "runtime_configuration",
        "schema_compatibility",
        "secret_contract",
    ),
    "backup": (
        "backup_readiness",
        "database_configuration",
        "database_connectivity",
        "release_identity",
        "runtime_configuration",
        "secret_contract",
    ),
    "operations": (
        "backup_readiness",
        "database_configuration",
        "release_identity",
        "runtime_configuration",
        "secret_contract",
    ),
}


def _validate_image_reference(image: str | None) -> str:
    if not image:
        return UNAVAILABLE
    value = image.strip()
    if not value:
        return UNAVAILABLE
    lowered = value.lower()
    if (
        "://" in lowered
        or "@" in value.split("/")[-1]
        and not value.split("@", 1)[1].startswith("sha256:")
    ):
        # Reject URL forms and non-digest credential-like user@host references.
        if "://" in lowered or "@sha256:" not in value:
            raise ValueError("image must be an immutable container image reference without URL")
    if any(char.isspace() for char in value) or not _IMAGE_RE.fullmatch(value):
        raise ValueError("image reference contains unsupported characters")
    if value.count("@") > 1:
        raise ValueError("image reference must contain at most one digest separator")
    if "@" in value:
        digest = value.split("@", 1)[1]
        if not digest.startswith("sha256:") or not _SHA256_RE.fullmatch(
            digest.removeprefix("sha256:")
        ):
            raise ValueError("image digest must be a sha256 digest")
    return value


def build_deployment_manifest(
    settings: Settings | None = None,
    *,
    role: str = "api",
    environment: str | None = None,
    image: str | None = None,
    release_metadata: ReleaseMetadata | None = None,
) -> dict[str, object]:
    """Build a deterministic sanitized manifest from configuration and repository metadata."""
    settings = settings or get_settings()
    normalized_role = normalize_role(role)
    raw_environment = environment if environment is not None else settings.app_env
    normalized_environment = normalize_environment(raw_environment)
    metadata = release_metadata or load_release_metadata()
    image_reference = _validate_image_reference(image)
    heads = repository_heads()
    single_head = len(heads) == 1
    schema_revision = heads[0] if single_head else UNAVAILABLE
    release_identity_complete = (
        metadata.app_version != UNAVAILABLE
        and metadata.git_revision != UNAVAILABLE
        and metadata.build_timestamp != UNAVAILABLE
        and metadata.release_id != UNAVAILABLE
    )
    pooled_runtime_endpoint = is_neon_pooled_url(settings.database_url)
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_type": "ognivar-deployment-manifest",
        "app": {
            "name": APP_NAME,
            "version": metadata.app_version,
        },
        "release": {
            "release_id": metadata.release_id,
            "git_revision": metadata.git_revision,
            "build_timestamp": metadata.build_timestamp,
            "image": image_reference,
        },
        "environment": normalized_environment,
        "role": normalized_role,
        "schema": {
            "revision": schema_revision,
            "repository_heads": list(heads),
            "single_head": single_head,
        },
        "config_contract_version": RUNTIME_CONFIG_CONTRACT_VERSION,
        "tooling_version": TOOLING_VERSION,
        "required_checks": list(_REQUIRED_CHECK_SETS[normalized_role]),
        "compatibility": {
            "strict_configuration": normalized_environment in {"staging", "production"},
            "schema_compatibility_check_enabled": bool(settings.schema_compatibility_check),
            "pooled_runtime_endpoint": pooled_runtime_endpoint,
            "migration_required_before_workloads": True,
            "release_identity_complete": release_identity_complete,
            "single_schema_head": single_head,
            "worker_backup_schedule_configured": bool(
                getattr(settings, "backup_schedule_enabled", False)
            ),
        },
    }


def canonical_manifest_json(manifest: Mapping[str, object]) -> str:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def manifest_digest(manifest: Mapping[str, object]) -> str:
    return hashlib.sha256(canonical_manifest_json(manifest).encode("utf-8")).hexdigest()


def validate_manifest(manifest: object) -> list[str]:
    """Return deterministic validation errors for a sanitized deployment manifest."""
    errors: list[str] = []
    if not isinstance(manifest, Mapping):
        return ["manifest must be a JSON object"]
    required_top = {
        "schema_version",
        "manifest_type",
        "app",
        "release",
        "environment",
        "role",
        "schema",
        "config_contract_version",
        "tooling_version",
        "required_checks",
        "compatibility",
    }
    for key in sorted(required_top):
        if key not in manifest:
            errors.append(f"missing required field: {key}")
    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        errors.append("unsupported schema_version")
    if manifest.get("manifest_type") != "ognivar-deployment-manifest":
        errors.append("unsupported manifest_type")
    app = manifest.get("app")
    if not isinstance(app, Mapping):
        errors.append("app must be an object")
    else:
        if app.get("name") != APP_NAME:
            errors.append("app.name must be ognivar-monitor")
        version = app.get("version")
        if not isinstance(version, str) or not version:
            errors.append("app.version must be a non-empty string")
    release = manifest.get("release")
    if not isinstance(release, Mapping):
        errors.append("release must be an object")
    else:
        for field in ("release_id", "git_revision", "build_timestamp", "image"):
            value = release.get(field)
            if not isinstance(value, str) or not value:
                errors.append(f"release.{field} must be a non-empty string")
        image = release.get("image")
        if isinstance(image, str) and image != UNAVAILABLE:
            try:
                _validate_image_reference(image)
            except ValueError as exc:
                errors.append(f"release.image invalid: {exc}")
    environment = manifest.get("environment")
    try:
        if not isinstance(environment, str):
            raise ValueError
        normalize_environment(environment)
    except ValueError:
        errors.append("environment must be development, test, staging, or production")
    role = manifest.get("role")
    try:
        if not isinstance(role, str):
            raise ValueError
        normalize_role(role)
    except ValueError:
        errors.append("role must be api, worker, migration, backup, or operations")
    schema = manifest.get("schema")
    if not isinstance(schema, Mapping):
        errors.append("schema must be an object")
    else:
        heads = schema.get("repository_heads")
        if not isinstance(heads, list) or not all(isinstance(item, str) for item in heads):
            errors.append("schema.repository_heads must be a list of strings")
        if not isinstance(schema.get("single_head"), bool):
            errors.append("schema.single_head must be a boolean")
        revision = schema.get("revision")
        if not isinstance(revision, str) or not revision:
            errors.append("schema.revision must be a non-empty string")
    for field in ("config_contract_version", "tooling_version"):
        value = manifest.get(field)
        if not isinstance(value, str) or not value:
            errors.append(f"{field} must be a non-empty string")
    checks = manifest.get("required_checks")
    if not isinstance(checks, list) or not all(isinstance(item, str) for item in checks):
        errors.append("required_checks must be a list of strings")
    compatibility = manifest.get("compatibility")
    if not isinstance(compatibility, Mapping):
        errors.append("compatibility must be an object")
    elif not all(isinstance(value, (bool, int, str)) for value in compatibility.values()):
        errors.append("compatibility values must be scalar")
    forbidden = {
        "database_url",
        "database_url_unpooled",
        "password",
        "secret",
        "token",
        "credentials",
        "connection_string",
        "authorization",
    }
    if _contains_forbidden_key(manifest, forbidden):
        errors.append("manifest contains forbidden secret-bearing fields")
    return errors


def _contains_forbidden_key(value: object, forbidden: set[str]) -> bool:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            if str(key).lower() in forbidden:
                return True
            if _contains_forbidden_key(nested, forbidden):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_key(item, forbidden) for item in value)
    return False


_COMPARISON_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("app_version", ("app", "version")),
    ("git_revision", ("release", "git_revision")),
    ("release_id", ("release", "release_id")),
    ("build_timestamp", ("release", "build_timestamp")),
    ("image", ("release", "image")),
    ("environment", ("environment",)),
    ("role", ("role",)),
    ("schema_revision", ("schema", "revision")),
    ("config_contract_version", ("config_contract_version",)),
    ("tooling_version", ("tooling_version",)),
)


def _lookup(manifest: Mapping[str, object], path: tuple[str, ...]) -> object:
    current: object = manifest
    for key in path:
        if not isinstance(current, Mapping) or key not in current:
            return UNAVAILABLE
        current = current[key]
    return current


def compare_manifests(
    expected: Mapping[str, object], observed: Mapping[str, object]
) -> dict[str, object]:
    """Compare two manifests deterministically, treating unavailable values as mismatches."""
    differences: list[dict[str, object]] = []
    for name, path in _COMPARISON_FIELDS:
        expected_value = _lookup(expected, path)
        observed_value = _lookup(observed, path)
        if expected_value != observed_value:
            differences.append(
                {
                    "field": name,
                    "expected": expected_value,
                    "actual": observed_value,
                }
            )
    expected_error = validate_manifest(expected)
    observed_error = validate_manifest(observed)
    return {
        "compatible": not differences and not expected_error and not observed_error,
        "differences": differences,
        "expected_valid": not expected_error,
        "observed_valid": not observed_error,
        "expected_errors": expected_error,
        "observed_errors": observed_error,
    }


def load_manifest_file(path: str | Path) -> dict[str, object]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("manifest file must contain a JSON object")
    if set(payload).issubset({"manifest", "digest", "valid"}) and isinstance(
        payload.get("manifest"), dict
    ):
        return payload["manifest"]
    return payload


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build or validate deterministic sanitized deployment manifests."
    )
    parser.add_argument("--role", default="api")
    parser.add_argument("--environment", default=None)
    parser.add_argument("--image", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--validate", metavar="FILE", default=None)
    parser.add_argument("--compare", nargs=2, metavar=("EXPECTED", "OBSERVED"), default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.validate:
            manifest = load_manifest_file(args.validate)
            errors = validate_manifest(manifest)
            payload: dict[str, object] = {
                "valid": not errors,
                "errors": errors,
                "digest": manifest_digest(manifest) if not errors else None,
            }
            exit_code = 0 if not errors else 1
        elif args.compare:
            comparison = compare_manifests(
                load_manifest_file(args.compare[0]), load_manifest_file(args.compare[1])
            )
            payload = comparison
            exit_code = 0 if comparison["compatible"] else 1
        else:
            manifest = build_deployment_manifest(
                role=args.role,
                environment=args.environment,
                image=args.image,
            )
            payload = {
                "manifest": manifest,
                "digest": manifest_digest(manifest),
                "valid": not validate_manifest(manifest),
            }
            exit_code = 0 if payload["valid"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"deployment manifest: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(json.dumps(payload, indent=2, sort_keys=True))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
