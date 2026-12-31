"""Local release candidate preparation and validation without publishing or deploying."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from app.config import get_settings
from app.deployment_manifest import build_deployment_manifest, manifest_digest, validate_manifest
from app.migrations import repository_heads
from app.release import UNAVAILABLE, ReleaseMetadata, load_release_metadata

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
RELEASE_EVIDENCE_SCHEMA_VERSION = "1.0"
_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}$")
_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ALLOWED_BUILD_ARGS = {"APP_VERSION", "APP_REVISION", "BUILD_TIMESTAMP", "RELEASE_ID"}
_FORBIDDEN_BUILD_ARG_RE = re.compile(
    r"ARG\s+[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|DATABASE_URL|CREDENTIAL)[A-Z0-9_]*"
)
_REQUIRED_DOCKERFILE_MARKERS = (
    "FROM python:3.12.16-alpine3.25 AS builder",
    "FROM python:3.12.16-alpine3.25 AS runtime",
    "apk upgrade --no-cache",
    "ARG APP_VERSION",
    "ARG APP_REVISION",
    "ARG BUILD_TIMESTAMP",
    "ARG RELEASE_ID",
    "uv sync --locked --no-dev",
    "postgresql17-client",
    "ca-certificates",
    "org.opencontainers.image.version",
    "org.opencontainers.image.revision",
    "org.opencontainers.image.created",
    "com.ognivar.release.id",
)
ROLE_COMMANDS: dict[str, list[str]] = {
    "api": ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"],
    "worker": ["python", "-m", "app.worker"],
    "migration-preflight": ["python", "-m", "app.migrations", "preflight"],
    "migration-apply": ["python", "-m", "app.migrations", "apply"],
    "backup-create": ["python", "-m", "app.backup", "create"],
    "backup-verify": ["python", "-m", "app.backup", "verify"],
    "backup-restore": ["python", "-m", "app.backup", "restore"],
    "deployment-preflight": ["python", "-m", "app.deployment_preflight"],
    "launch-readiness": ["python", "-m", "app.launch_readiness"],
}


def sha256_file(path: str | Path) -> dict[str, object]:
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return {"sha256": digest.hexdigest(), "size_bytes": size}


def _check(check_id: str, status: str, reason: str, remediation: str = "") -> dict[str, object]:
    return {
        "id": check_id,
        "status": status,
        "reason": reason,
        "remediation": remediation,
    }


def _candidate_id(metadata: ReleaseMetadata) -> str:
    if metadata.git_revision == UNAVAILABLE:
        return f"ognivar-{metadata.app_version}-revision-unavailable"
    return f"ognivar-{metadata.app_version}-{metadata.git_revision[:12]}"


def _build_args(metadata: ReleaseMetadata) -> dict[str, str]:
    return {
        "APP_VERSION": metadata.app_version,
        "APP_REVISION": "" if metadata.git_revision == UNAVAILABLE else metadata.git_revision,
        "BUILD_TIMESTAMP": (
            "" if metadata.build_timestamp == UNAVAILABLE else metadata.build_timestamp
        ),
        "RELEASE_ID": "" if metadata.release_id == UNAVAILABLE else metadata.release_id,
    }


def _image_labels(metadata: ReleaseMetadata) -> tuple[dict[str, str], list[str]]:
    labels = {
        "org.opencontainers.image.title": "ognivar-monitor",
        "org.opencontainers.image.version": metadata.app_version,
    }
    omitted: list[str] = []
    if metadata.git_revision != UNAVAILABLE:
        labels["org.opencontainers.image.revision"] = metadata.git_revision
    else:
        omitted.append("org.opencontainers.image.revision")
    if metadata.build_timestamp != UNAVAILABLE:
        labels["org.opencontainers.image.created"] = metadata.build_timestamp
    else:
        omitted.append("org.opencontainers.image.created")
    if metadata.release_id != UNAVAILABLE:
        labels["com.ognivar.release.id"] = metadata.release_id
    else:
        omitted.append("com.ognivar.release.id")
    return labels, omitted


def _source_checksums(root: Path) -> dict[str, dict[str, object]]:
    checksums: dict[str, dict[str, object]] = {}
    for name in ("pyproject.toml", "uv.lock", "Dockerfile", ".dockerignore", "alembic.ini"):
        candidate = root / name
        if candidate.is_file():
            checksums[name] = sha256_file(candidate)
    return checksums


def _validate_dockerfile(root: Path) -> tuple[list[str], dict[str, object]]:
    path = root / "Dockerfile"
    info: dict[str, object] = {
        "present": path.is_file(),
        "locked_install": False,
        "required_tools_declared": False,
        "build_args_safe": False,
        "declared_args": [],
    }
    if not path.is_file():
        return ["Dockerfile is missing"], info
    content = path.read_text(encoding="utf-8")
    errors: list[str] = []
    for marker in _REQUIRED_DOCKERFILE_MARKERS:
        if marker not in content:
            errors.append(f"Dockerfile missing required marker: {marker}")
    if _FORBIDDEN_BUILD_ARG_RE.search(content):
        errors.append("Dockerfile declares a secret-bearing build argument")
        info["build_args_safe"] = False
    else:
        info["build_args_safe"] = True
    declared_args = re.findall(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)", content, flags=re.MULTILINE)
    info["declared_args"] = sorted(declared_args)
    unexpected = [name for name in declared_args if name not in _ALLOWED_BUILD_ARGS]
    if unexpected:
        errors.append("Dockerfile declares unexpected build arguments")
    info["locked_install"] = "uv sync --locked --no-dev" in content
    info["required_tools_declared"] = (
        "postgresql17-client" in content and "ca-certificates" in content
    )
    if not info["locked_install"]:
        errors.append("Dockerfile does not install locked production dependencies")
    if not info["required_tools_declared"]:
        errors.append("Dockerfile is missing required runtime tools")
    return errors, info


def prepare_release_candidate(
    *,
    metadata: ReleaseMetadata | None = None,
    expected_version: str | None = None,
    expected_revision: str | None = None,
    tested_commit: str | None = None,
    environment: str = "production",
    role: str = "api",
    source_root: str | Path | None = None,
    artifacts: dict[str, str | Path] | None = None,
) -> dict[str, object]:
    """Validate a local release candidate and return sanitized, revision-tied evidence.

    This function never authenticates to a registry, builds/pushes images, deploys
    workloads, or performs any remote operation.
    """
    root = Path(source_root) if source_root is not None else REPOSITORY_ROOT
    checks: list[dict[str, object]] = []
    limitations = [
        "immutable registry publication, retention policy, image scanning and build "
        "provenance are external release pipeline responsibilities",
        "registry authentication, image push and deployment are explicitly out of scope",
        "post-deploy smoke verification must be executed separately against the target",
    ]
    if metadata is None:
        try:
            metadata = load_release_metadata()
        except ValueError as exc:
            checks.append(
                _check(
                    "release.metadata_valid",
                    "FAIL",
                    f"release metadata invalid: {type(exc).__name__}",
                    "Set OGNIVAR_APP_VERSION, OGNIVAR_APP_REVISION, OGNIVAR_BUILD_TIMESTAMP "
                    "and OGNIVAR_RELEASE_ID to valid identifiers.",
                )
            )
            return {
                "schema_version": RELEASE_EVIDENCE_SCHEMA_VERSION,
                "evidence_scope": "local_candidate_preparation_only",
                "publication_performed": False,
                "valid": False,
                "fully_verified": False,
                "exit_code": 1,
                "candidate_id": None,
                "checks": checks,
                "limitations": limitations,
            }
    revision_known = metadata.git_revision != UNAVAILABLE and bool(metadata.git_revision)
    checks.append(
        _check(
            "release.revision_known",
            "PASS" if revision_known else "FAIL",
            "git revision is known" if revision_known else "git revision is unavailable",
            "Provide OGNIVAR_APP_REVISION or build from a repository checkout.",
        )
    )
    expected_mismatches: list[str] = []
    if expected_version is not None and metadata.app_version != expected_version:
        expected_mismatches.append("app_version")
    if expected_revision is not None and metadata.git_revision != expected_revision:
        expected_mismatches.append("git_revision")
    if expected_version is None and expected_revision is None:
        checks.append(
            _check(
                "release.expected_identity",
                "WARN",
                "no expected version or revision was supplied for comparison",
                "Supply expected identity from the approved release record.",
            )
        )
    elif expected_mismatches:
        checks.append(
            _check(
                "release.expected_identity",
                "FAIL",
                f"release identity mismatches expected fields: {','.join(expected_mismatches)}",
                "Rebuild from the approved revision and verify the release record.",
            )
        )
    else:
        checks.append(
            _check(
                "release.expected_identity",
                "PASS",
                "release identity matches expected fields",
            )
        )
    checks.append(
        _check(
            "release.build_timestamp",
            "PASS" if metadata.build_timestamp != UNAVAILABLE else "WARN",
            "build timestamp is known"
            if metadata.build_timestamp != UNAVAILABLE
            else "build timestamp is unavailable and will be omitted from labels",
            "Provide OGNIVAR_BUILD_TIMESTAMP in CI image builds.",
        )
    )
    release_id_known = metadata.release_id != UNAVAILABLE and bool(metadata.release_id)
    checks.append(
        _check(
            "release.release_id",
            "PASS" if release_id_known else "FAIL",
            "release id is known" if release_id_known else "release id is unavailable",
            "Derive release id from a known revision or set OGNIVAR_RELEASE_ID.",
        )
    )

    lockfile = root / "uv.lock"
    lock_exists = lockfile.is_file() and lockfile.stat().st_size > 0
    checks.append(
        _check(
            "release.dependency_lockfile",
            "PASS" if lock_exists else "FAIL",
            "locked dependency file is present" if lock_exists else "uv.lock is missing or empty",
            "Commit uv.lock and install with uv sync --locked --no-dev.",
        )
    )

    dockerfile_errors, dockerfile_info = _validate_dockerfile(root)
    checks.append(
        _check(
            "release.container_runtime_identity",
            "FAIL" if dockerfile_errors else "PASS",
            "; ".join(dockerfile_errors)
            if dockerfile_errors
            else "Dockerfile references truthful release args, locked deps and required tools",
            "Correct Dockerfile ARG/ENV/LABEL wiring and locked production install.",
        )
    )

    labels, omitted_labels = _image_labels(metadata)
    build_args = _build_args(metadata)
    try:
        manifest = build_deployment_manifest(
            get_settings(),
            role=role,
            environment=environment,
            release_metadata=metadata,
        )
        manifest_errors = validate_manifest(manifest)
        manifest_payload: dict[str, object] | None = manifest
        manifest_digest_value = manifest_digest(manifest) if not manifest_errors else None
    except ValueError as exc:
        manifest_errors = [f"deployment manifest unavailable: {type(exc).__name__}"]
        manifest_payload = None
        manifest_digest_value = None
    checks.append(
        _check(
            "release.deployment_manifest",
            "FAIL" if manifest_errors else "PASS",
            "; ".join(manifest_errors)
            if manifest_errors
            else "sanitized deployment manifest is valid and deterministic",
            "Correct role/environment/release metadata and inspect the manifest errors.",
        )
    )

    if tested_commit is None or not tested_commit.strip():
        checks.append(
            _check(
                "release.tested_commit",
                "NOT_VERIFIED",
                "tested commit evidence was not supplied",
                "Supply the exact tested commit after CI verification completes.",
            )
        )
        tested_commit_value: str | None = None
    else:
        tested_commit_value = tested_commit.strip()
        if not _IDENTIFIER_RE.fullmatch(tested_commit_value):
            checks.append(
                _check(
                    "release.tested_commit",
                    "FAIL",
                    "tested commit identifier is invalid",
                    "Supply the exact commit SHA from the passing CI run.",
                )
            )
        elif revision_known and tested_commit_value == metadata.git_revision:
            checks.append(
                _check(
                    "release.tested_commit",
                    "PASS",
                    "tested commit matches the candidate revision",
                )
            )
        else:
            checks.append(
                _check(
                    "release.tested_commit",
                    "FAIL",
                    "tested commit does not match the candidate revision",
                    "Only certify evidence tied to the exact candidate revision.",
                )
            )

    artifact_checksums: dict[str, dict[str, object]] = {}
    artifact_errors: list[str] = []
    for name, raw_path in sorted((artifacts or {}).items()):
        if not _ARTIFACT_NAME_RE.fullmatch(name):
            artifact_errors.append(f"invalid artifact label: {name}")
            continue
        path = Path(raw_path)
        if not path.is_file():
            artifact_errors.append(f"artifact not found: {name}")
            continue
        artifact_checksums[name] = sha256_file(path)
    checks.append(
        _check(
            "release.artifact_checksums",
            "FAIL" if artifact_errors else "PASS",
            "; ".join(artifact_errors)
            if artifact_errors
            else (
                "local artifact checksums computed"
                if artifact_checksums
                else "no local artifacts were supplied for checksumming"
            ),
            "Provide existing local artifact files with safe labels.",
        )
    )

    failures = [check for check in checks if check["status"] == "FAIL"]
    unverified = [check for check in checks if check["status"] == "NOT_VERIFIED"]
    warnings = [check for check in checks if check["status"] == "WARN"]
    return {
        "schema_version": RELEASE_EVIDENCE_SCHEMA_VERSION,
        "evidence_scope": "local_candidate_preparation_only",
        "publication_performed": False,
        "registry_publish_included": False,
        "deployment_performed": False,
        "candidate_id": _candidate_id(metadata),
        "valid": not failures,
        "fully_verified": not failures and not unverified and not warnings,
        "exit_code": 0 if not failures else 1,
        "failure_count": len(failures),
        "warning_count": len(warnings),
        "not_verified_count": len(unverified),
        "release": metadata.as_dict(),
        "build_args": build_args,
        "image_labels": labels,
        "omitted_unavailable_labels": omitted_labels,
        "role_commands": ROLE_COMMANDS,
        "schema": {
            "repository_heads": list(repository_heads()),
            "single_head": len(repository_heads()) == 1,
        },
        "dockerfile": dockerfile_info,
        "source_checksums": _source_checksums(root),
        "artifact_checksums": artifact_checksums,
        "tested_commit": tested_commit_value,
        "deployment_manifest": manifest_payload,
        "deployment_manifest_digest": manifest_digest_value,
        "checks": checks,
        "limitations": limitations,
    }


def _parse_artifacts(values: list[str]) -> dict[str, str]:
    artifacts: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise ValueError("--artifact must use NAME=PATH")
        name, path = value.split("=", 1)
        if not name or not path:
            raise ValueError("--artifact must use NAME=PATH")
        artifacts[name] = path
    return artifacts


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a local OGNIVAR release candidate. Never authenticates to registries, "
            "builds/pushes images, deploys, or executes post-deploy checks."
        )
    )
    parser.add_argument("--environment", default="production")
    parser.add_argument("--role", default="api")
    parser.add_argument("--expected-version", default=None)
    parser.add_argument("--expected-revision", default=None)
    parser.add_argument("--tested-commit", default=None)
    parser.add_argument("--artifact", action="append", default=[], metavar="NAME=PATH")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = prepare_release_candidate(
            expected_version=args.expected_version,
            expected_revision=args.expected_revision,
            tested_commit=args.tested_commit,
            environment=args.environment,
            role=args.role,
            artifacts=_parse_artifacts(args.artifact),
        )
    except ValueError as exc:
        print(f"release artifacts: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, sort_keys=True)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    elif args.json:
        print(text)
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
