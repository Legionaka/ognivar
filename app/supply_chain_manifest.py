"""Structured release manifest for artifact supply chain integrity.

Generates and validates a JSON release manifest that binds a published
container image to its source commit, SBOM, vulnerability scan, and build
provenance. The manifest is the authoritative record used by operators and
automation to verify and promote an artifact without rebuilding it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from app.deployment_manifest import UNAVAILABLE, _validate_image_reference
from app.release import ReleaseMetadata, load_release_metadata

MANIFEST_SCHEMA_VERSION = "1.0"
TOOLING_VERSION = "1.0"
MANIFEST_TYPE = "ognivar-release-manifest"
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERIFICATION_STATES = {"pending", "passed", "failed", "not_applicable"}
_POLICY_OUTCOMES = {"pass", "fail", "warn", "not_applicable"}
_PROMOTABLE_STATES = {"passed"}
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,64}$")


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _require_nonempty(value: str | None, field: str) -> str:
    if not value or not str(value).strip():
        raise ValueError(f"{field} must be a non-empty string")
    return str(value).strip()


def build_release_manifest(
    *,
    registry: str,
    image: str,
    tag: str,
    digest: str,
    sbom_reference: str | None = None,
    sbom_format: str | None = None,
    sbom_sha256: str | None = None,
    scan_reference: str | None = None,
    scan_result: str | None = None,
    scan_policy_outcome: str | None = None,
    provenance_reference: str | None = None,
    provenance_verified: bool = False,
    verification_status: str = "pending",
    release_metadata: ReleaseMetadata | None = None,
    repository: str | None = None,
    run_id: str | None = None,
    run_url: str | None = None,
    publication_timestamp: str | None = None,
) -> dict[str, object]:
    """Build a deterministic release manifest for a published artifact.

    All fields are derived from supplied evidence; nothing is fabricated.
    Fields without available evidence are recorded as ``unavailable`` or
    omitted rather than guessed.
    """
    metadata = release_metadata or load_release_metadata()
    _require_nonempty(registry, "registry")
    _require_nonempty(image, "image")
    _require_nonempty(tag, "tag")
    if not _IMAGE_DIGEST_RE.fullmatch(digest.strip()):
        raise ValueError("digest must be a sha256 digest (sha256:<64 hex>)")
    if verification_status not in _VERIFICATION_STATES:
        raise ValueError(f"verification_status must be one of {sorted(_VERIFICATION_STATES)}")
    if scan_policy_outcome is not None and scan_policy_outcome not in _POLICY_OUTCOMES:
        raise ValueError(f"scan_policy_outcome must be one of {sorted(_POLICY_OUTCOMES)}")

    image_reference = f"{registry}/{image}@{digest}"
    _validate_image_reference(image_reference)

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "manifest_type": MANIFEST_TYPE,
        "tooling_version": TOOLING_VERSION,
        "generated_at": publication_timestamp or _utc_now(),
        "app": {
            "name": "ognivar-monitor",
            "version": metadata.app_version,
        },
        "release": {
            "release_id": metadata.release_id,
            "git_commit_sha": metadata.git_revision,
            "build_timestamp": metadata.build_timestamp,
            "release_id_field": metadata.release_id,
        },
        "source": {
            "repository": repository or "https://github.com/Legionaka/ognivar",
            "commit_sha": metadata.git_revision,
        },
        "image": {
            "registry": registry,
            "name": image,
            "tag": tag,
            "digest": digest,
            "reference": image_reference,
        },
        "build": {
            "workflow_run_id": run_id or UNAVAILABLE,
            "workflow_run_url": run_url or UNAVAILABLE,
        },
        "sbom": {
            "reference": sbom_reference or UNAVAILABLE,
            "format": sbom_format or UNAVAILABLE,
            "sha256": sbom_sha256 or UNAVAILABLE,
        },
        "vulnerability_scan": {
            "reference": scan_reference or UNAVAILABLE,
            "result": scan_result or UNAVAILABLE,
            "policy_outcome": scan_policy_outcome or "not_applicable",
        },
        "provenance": {
            "reference": provenance_reference or UNAVAILABLE,
            "verified": provenance_verified,
        },
        "publication": {
            "timestamp": publication_timestamp or _utc_now(),
            "image_reference": image_reference,
        },
        "verification": {
            "status": verification_status,
        },
    }


def canonical_manifest_json(manifest: Mapping[str, object]) -> str:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def manifest_digest(manifest: Mapping[str, object]) -> str:
    return hashlib.sha256(canonical_manifest_json(manifest).encode("utf-8")).hexdigest()


def validate_manifest(manifest: object) -> list[str]:
    """Return deterministic validation errors for a release manifest."""
    errors: list[str] = []
    if not isinstance(manifest, Mapping):
        return ["manifest must be a JSON object"]

    required_top = {
        "schema_version",
        "manifest_type",
        "tooling_version",
        "generated_at",
        "app",
        "release",
        "source",
        "image",
        "build",
        "sbom",
        "vulnerability_scan",
        "provenance",
        "publication",
        "verification",
    }
    for key in sorted(required_top):
        if key not in manifest:
            errors.append(f"missing required field: {key}")

    if manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        errors.append("unsupported schema_version")
    if manifest.get("manifest_type") != MANIFEST_TYPE:
        errors.append("unsupported manifest_type")

    app = manifest.get("app")
    if not isinstance(app, Mapping):
        errors.append("app must be an object")
    else:
        if app.get("name") != "ognivar-monitor":
            errors.append("app.name must be ognivar-monitor")
        version = app.get("version")
        if not isinstance(version, str) or not version:
            errors.append("app.version must be a non-empty string")

    release = manifest.get("release")
    if not isinstance(release, Mapping):
        errors.append("release must be an object")
    else:
        for field in ("release_id", "git_commit_sha", "build_timestamp"):
            value = release.get(field)
            if not isinstance(value, str) or not value:
                errors.append(f"release.{field} must be a non-empty string")

    source = manifest.get("source")
    if not isinstance(source, Mapping):
        errors.append("source must be an object")
    else:
        repo = source.get("repository")
        if not isinstance(repo, str) or not repo:
            errors.append("source.repository must be a non-empty string")
        commit = source.get("commit_sha")
        if not isinstance(commit, str) or not commit:
            errors.append("source.commit_sha must be a non-empty string")

    image = manifest.get("image")
    if not isinstance(image, Mapping):
        errors.append("image must be an object")
    else:
        for field in ("registry", "name", "tag", "digest", "reference"):
            value = image.get(field)
            if not isinstance(value, str) or not value:
                errors.append(f"image.{field} must be a non-empty string")
        digest = image.get("digest")
        if isinstance(digest, str) and not _IMAGE_DIGEST_RE.fullmatch(digest.strip()):
            errors.append("image.digest must be a sha256 digest")

    build = manifest.get("build")
    if not isinstance(build, Mapping):
        errors.append("build must be an object")

    sbom = manifest.get("sbom")
    if not isinstance(sbom, Mapping):
        errors.append("sbom must be an object")
    else:
        sbom_format = sbom.get("format")
        if sbom_format not in (UNAVAILABLE, "cyclonedx-json", "spdx-json", None):
            errors.append("sbom.format must be cyclonedx-json, spdx-json, or unavailable")
        sha256 = sbom.get("sha256")
        if sha256 not in (UNAVAILABLE, None) and not _SHA256_RE.fullmatch(str(sha256)):
            errors.append("sbom.sha256 must be a 64-character hex digest")

    scan = manifest.get("vulnerability_scan")
    if not isinstance(scan, Mapping):
        errors.append("vulnerability_scan must be an object")
    else:
        outcome = scan.get("policy_outcome")
        if outcome not in _POLICY_OUTCOMES:
            errors.append(
                f"vulnerability_scan.policy_outcome must be one of {sorted(_POLICY_OUTCOMES)}"
            )

    provenance = manifest.get("provenance")
    if not isinstance(provenance, Mapping):
        errors.append("provenance must be an object")

    publication = manifest.get("publication")
    if not isinstance(publication, Mapping):
        errors.append("publication must be an object")
    else:
        ts = publication.get("timestamp")
        if not isinstance(ts, str) or not ts:
            errors.append("publication.timestamp must be a non-empty string")

    verification = manifest.get("verification")
    if not isinstance(verification, Mapping):
        errors.append("verification must be an object")
    else:
        status = verification.get("status")
        if status not in _VERIFICATION_STATES:
            errors.append(f"verification.status must be one of {sorted(_VERIFICATION_STATES)}")

    # Consistency: image reference must agree with registry, image name, and digest
    image = manifest.get("image")
    if isinstance(image, Mapping):
        registry = image.get("registry")
        name = image.get("name")
        digest = image.get("digest")
        reference = image.get("reference")
        if isinstance(registry, str) and isinstance(name, str) and isinstance(digest, str):
            expected_ref = f"{registry}/{name}@{digest}"
            if isinstance(reference, str) and reference != expected_ref:
                errors.append(f"image.reference must equal {expected_ref}, got {reference}")

    # Consistency: release commit and source commit must agree
    release = manifest.get("release")
    source = manifest.get("source")
    if isinstance(release, Mapping) and isinstance(source, Mapping):
        release_commit = release.get("git_commit_sha")
        source_commit = source.get("commit_sha")
        if (
            isinstance(release_commit, str)
            and isinstance(source_commit, str)
            and release_commit != source_commit
        ):
            errors.append("release.git_commit_sha and source.commit_sha must agree")

    # Commit SHA format validation (or explicitly unavailable)
    if isinstance(source, Mapping):
        commit = source.get("commit_sha")
        if isinstance(commit, str) and commit != UNAVAILABLE:
            if not _COMMIT_SHA_RE.fullmatch(commit):
                errors.append("source.commit_sha must be a valid commit SHA or 'unavailable'")

    # SBOM checksum validation when supplied
    sbom = manifest.get("sbom")
    if isinstance(sbom, Mapping):
        sha256 = sbom.get("sha256")
        if sha256 not in (UNAVAILABLE, None) and not _SHA256_RE.fullmatch(str(sha256)):
            errors.append("sbom.sha256 must be a 64-character hex digest or 'unavailable'")

    # Provenance verification state
    provenance = manifest.get("provenance")
    if isinstance(provenance, Mapping):
        verified = provenance.get("verified")
        if not isinstance(verified, bool):
            errors.append("provenance.verified must be a boolean")

    # Promotion gate: passed status requires all mandatory evidence
    verification = manifest.get("verification")
    if isinstance(verification, Mapping) and verification.get("status") == "passed":
        if isinstance(sbom, Mapping) and sbom.get("reference") in (UNAVAILABLE, None, ""):
            errors.append("verification.status 'passed' requires SBOM reference")
        if isinstance(scan, Mapping) and scan.get("reference") in (UNAVAILABLE, None, ""):
            errors.append("verification.status 'passed' requires scan reference")
        if isinstance(provenance, Mapping):
            if provenance.get("reference") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires provenance reference")
            if provenance.get("verified") is not True:
                errors.append("verification.status 'passed' requires provenance.verified=true")
        if isinstance(scan, Mapping):
            if scan.get("result") != "pass":
                errors.append(
                    "verification.status 'passed' requires vulnerability_scan.result='pass'"
                )
            if scan.get("policy_outcome") != "pass":
                errors.append(
                    "verification.status 'passed' requires vulnerability_scan.policy_outcome='pass'"
                )
            if scan.get("reference") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires scan reference")
        if isinstance(build, Mapping):
            if build.get("workflow_run_id") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires workflow run ID")
            if build.get("workflow_run_url") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires workflow run URL")
        if isinstance(sbom, Mapping):
            if sbom.get("format") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires SBOM format")
            checksum = sbom.get("sha256")
            if not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum):
                errors.append("verification.status 'passed' requires valid SBOM SHA-256")
        if isinstance(image, Mapping) and image.get("digest") in (UNAVAILABLE, None, ""):
            errors.append("verification.status 'passed' requires image digest")
        if isinstance(source, Mapping):
            if source.get("commit_sha") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires source commit SHA")
            if source.get("repository") in (UNAVAILABLE, None, ""):
                errors.append("verification.status 'passed' requires source repository")

    return errors


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate and validate OGNIVAR release manifests for supply chain integrity."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate a release manifest JSON document.")
    gen.add_argument("--registry", required=True)
    gen.add_argument("--image", required=True)
    gen.add_argument("--tag", required=True)
    gen.add_argument("--digest", required=True)
    gen.add_argument("--sbom-reference", default=None)
    gen.add_argument("--sbom-format", default=None)
    gen.add_argument("--sbom-sha256", default=None)
    gen.add_argument("--scan-reference", default=None)
    gen.add_argument("--scan-result", default=None)
    gen.add_argument("--scan-policy-outcome", default=None)
    gen.add_argument("--provenance-reference", default=None)
    gen.add_argument("--provenance-verified", action="store_true", default=False)
    gen.add_argument(
        "--verification-status",
        default="pending",
        choices=sorted(_VERIFICATION_STATES),
    )
    gen.add_argument("--repository", default=None)
    gen.add_argument("--run-id", default=None)
    gen.add_argument("--run-url", default=None)
    gen.add_argument("--publication-timestamp", default=None)
    gen.add_argument("--output", type=Path, required=True)

    val = sub.add_parser("validate", help="Validate a release manifest JSON document.")
    val.add_argument("file", type=Path)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "generate":
            manifest = build_release_manifest(
                registry=args.registry,
                image=args.image,
                tag=args.tag,
                digest=args.digest,
                sbom_reference=args.sbom_reference,
                sbom_format=args.sbom_format,
                sbom_sha256=args.sbom_sha256,
                scan_reference=args.scan_reference,
                scan_result=args.scan_result,
                scan_policy_outcome=args.scan_policy_outcome,
                provenance_reference=args.provenance_reference,
                provenance_verified=args.provenance_verified,
                verification_status=args.verification_status,
                repository=args.repository,
                run_id=args.run_id,
                run_url=args.run_url,
                publication_timestamp=args.publication_timestamp,
            )
            errors = validate_manifest(manifest)
            if errors:
                for error in errors:
                    print(f"release manifest: {error}", file=sys.stderr)
                return 1
            text = json.dumps(manifest, indent=2, sort_keys=True)
            args.output.write_text(text + "\n", encoding="utf-8")
            print(f"release manifest written to {args.output}")
            print(f"manifest digest: {manifest_digest(manifest)}")
            return 0
        if args.command == "validate":
            payload = json.loads(args.file.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("manifest file must contain a JSON object")
            errors = validate_manifest(payload)
            if errors:
                print(json.dumps({"valid": False, "errors": errors}, indent=2))
                return 1
            print(
                json.dumps(
                    {
                        "valid": True,
                        "digest": manifest_digest(payload),
                        "schema_version": MANIFEST_SCHEMA_VERSION,
                    },
                    indent=2,
                )
            )
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"release manifest: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
