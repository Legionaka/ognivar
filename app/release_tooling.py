"""Cross-platform release metadata, preflight, runtime verification, and image build helpers."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import httpx

from app.config import get_settings
from app.migrations import EXIT_CURRENT, preflight_migrations, repository_heads
from app.release import UNAVAILABLE, ReleaseMetadata, load_release_metadata
from app.runtime_config import (
    VALID_ROLES,
    build_sanitized_summary,
    validate_runtime_configuration,
)
from app.smoke import _request_json, validate_target

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent


def release_manifest() -> dict[str, object]:
    metadata = load_release_metadata()
    artifact_id = (
        f"ognivar-{metadata.app_version}-{metadata.git_revision[:12]}"
        if metadata.git_revision != UNAVAILABLE
        else f"ognivar-{metadata.app_version}-revision-unavailable"
    )
    build_args = {
        "APP_VERSION": metadata.app_version,
        "APP_REVISION": "" if metadata.git_revision == UNAVAILABLE else metadata.git_revision,
        "BUILD_TIMESTAMP": (
            "" if metadata.build_timestamp == UNAVAILABLE else metadata.build_timestamp
        ),
        "RELEASE_ID": "" if metadata.release_id == UNAVAILABLE else metadata.release_id,
    }
    return {
        "artifact_id": artifact_id,
        "release": metadata.as_dict(),
        "build_args": build_args,
        "git_required_at_runtime": False,
    }


def run_preflight(
    *,
    role: str = "api",
    environment: str | None = None,
    check_database: bool = False,
) -> dict[str, object]:
    settings = get_settings()
    validation = validate_runtime_configuration(settings, role=role, environment=environment)
    heads = repository_heads()
    payload: dict[str, object] = {
        "role": role,
        "environment": validation.environment,
        "configuration": validation.to_dict(),
        "repository_heads": list(heads),
        "summary": build_sanitized_summary(settings, role=role, environment=environment),
        "release": release_manifest(),
    }
    if len(heads) != 1:
        payload["exit_code"] = 11
        payload["status"] = "multiple_heads"
        return payload
    if check_database:
        migration = preflight_migrations()
        payload["migration_preflight"] = migration.to_dict()
        if validation.valid:
            payload["exit_code"] = migration.exit_code
        elif migration.exit_code != EXIT_CURRENT:
            payload["exit_code"] = migration.exit_code
        else:
            payload["exit_code"] = 1
        payload["status"] = "ready" if payload["exit_code"] == 0 else "not_ready"
        return payload
    if not validation.valid:
        payload["exit_code"] = 1
        payload["status"] = "configuration_invalid"
        return payload
    payload["exit_code"] = 0
    payload["status"] = "ready"
    return payload


def verify_runtime(
    base_url: str,
    *,
    expected_version: str | None = None,
    expected_revision: str | None = None,
    expected_release_id: str | None = None,
    timeout_seconds: float = 5.0,
    allow_local_http: bool = False,
    client: httpx.Client | None = None,
) -> tuple[int, dict[str, object]]:
    if not 0.1 <= timeout_seconds <= 30.0:
        raise ValueError("timeout must be between 0.1 and 30 seconds")
    origin, _host = validate_target(base_url, allow_local_http=allow_local_http)
    owned = client is None
    active = client or httpx.Client(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
        verify=True,
    )
    try:
        status_code, payload, error = _request_json(active, url=f"{origin}/status")
    finally:
        if owned:
            active.close()
    if error is not None:
        return 1, {
            "verified": False,
            "target": origin,
            "error": error,
            "status_code": status_code,
        }
    if status_code != 200 or payload is None:
        return 1, {
            "verified": False,
            "target": origin,
            "error": "unexpected status",
            "status_code": status_code,
        }
    release = payload.get("release")
    if not isinstance(release, dict):
        return 1, {
            "verified": False,
            "target": origin,
            "error": "missing release metadata",
            "status_code": status_code,
        }
    comparisons = {
        "app_version": expected_version,
        "git_revision": expected_revision,
        "release_id": expected_release_id,
    }
    mismatches = []
    for field, expected in comparisons.items():
        if expected is None:
            continue
        if release.get(field) != expected:
            mismatches.append(field)
    matched = not mismatches
    return (0 if matched else 1), {
        "verified": matched,
        "target": origin,
        "release": {
            field: release.get(field)
            for field in ("app_version", "git_revision", "build_timestamp", "release_id")
        },
        "mismatched_fields": mismatches,
        "status_code": status_code,
    }


def build_image(*, tag: str, dry_run: bool = False, no_cache: bool = False) -> int:
    if not tag or any(character.isspace() for character in tag):
        raise ValueError("image tag must be a non-empty identifier without whitespace")
    manifest = release_manifest()
    metadata: ReleaseMetadata = load_release_metadata()
    command = [
        "docker",
        "build",
        "-t",
        tag,
        "--build-arg",
        f"APP_VERSION={manifest['build_args']['APP_VERSION']}",
        "--build-arg",
        f"APP_REVISION={manifest['build_args']['APP_REVISION']}",
        "--build-arg",
        f"BUILD_TIMESTAMP={manifest['build_args']['BUILD_TIMESTAMP']}",
        "--build-arg",
        f"RELEASE_ID={manifest['build_args']['RELEASE_ID']}",
        "--label",
        f"org.opencontainers.image.version={metadata.app_version}",
        "--label",
        "org.opencontainers.image.title=ognivar-monitor",
    ]
    if metadata.git_revision != UNAVAILABLE:
        command.extend(["--label", f"org.opencontainers.image.revision={metadata.git_revision}"])
    if metadata.build_timestamp != UNAVAILABLE:
        command.extend(["--label", f"org.opencontainers.image.created={metadata.build_timestamp}"])
    if metadata.release_id != UNAVAILABLE:
        command.extend(["--label", f"com.ognivar.release.id={metadata.release_id}"])
    if no_cache:
        command.append("--no-cache")
    command.append(str(REPOSITORY_ROOT))
    if dry_run:
        print(
            json.dumps({"command": command, "artifact_id": manifest["artifact_id"]}, sort_keys=True)
        )
        return 0
    completed = subprocess.run(command, cwd=REPOSITORY_ROOT, check=False)
    return completed.returncode


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OGNIVAR release readiness tooling.")
    sub = parser.add_subparsers(dest="command", required=True)
    manifest = sub.add_parser("manifest", help="emit sanitized release metadata and build args")
    manifest.add_argument("--output", type=Path, default=None)
    preflight = sub.add_parser(
        "preflight",
        help="validate runtime configuration, repository heads, and optionally DB migrations",
    )
    preflight.add_argument("--role", choices=VALID_ROLES, default="api")
    preflight.add_argument("--environment", default=None)
    preflight.add_argument("--check-database", action="store_true")
    preflight.add_argument("--json", action="store_true")
    verify = sub.add_parser("verify-runtime", help="verify live /status release identity")
    verify.add_argument("--base-url", required=True)
    verify.add_argument("--expected-version", default=None)
    verify.add_argument("--expected-revision", default=None)
    verify.add_argument("--expected-release-id", default=None)
    verify.add_argument("--timeout-seconds", type=float, default=5.0)
    verify.add_argument("--allow-local-http", action="store_true")
    verify.add_argument("--json", action="store_true")
    build = sub.add_parser(
        "build-image", help="build a local release image candidate without publishing"
    )
    build.add_argument("--tag", required=True)
    build.add_argument("--dry-run", action="store_true")
    build.add_argument("--no-cache", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "manifest":
            payload = release_manifest()
            text = json.dumps(payload, sort_keys=True)
            if args.output:
                args.output.write_text(text + "\n", encoding="utf-8")
            else:
                print(text)
            return 0
        if args.command == "preflight":
            try:
                payload = run_preflight(
                    role=args.role,
                    environment=args.environment,
                    check_database=args.check_database,
                )
            except Exception as exc:  # noqa: BLE001 - sanitized failure
                payload = {
                    "status": "error",
                    "exit_code": 14,
                    "error_type": type(exc).__name__,
                }
            if args.json:
                print(json.dumps(payload, sort_keys=True))
            else:
                print(
                    "release preflight: "
                    f"status={payload.get('status')} exit_code={payload.get('exit_code')}"
                )
                configuration = payload.get("configuration")
                if isinstance(configuration, dict):
                    for issue in configuration.get("errors", []):
                        print(f"error: {issue['code']} [{issue['setting']}] {issue['message']}")
            return int(payload.get("exit_code", 1))
        if args.command == "verify-runtime":
            code, payload = verify_runtime(
                args.base_url,
                expected_version=args.expected_version,
                expected_revision=args.expected_revision,
                expected_release_id=args.expected_release_id,
                timeout_seconds=args.timeout_seconds,
                allow_local_http=args.allow_local_http,
            )
            if args.json:
                print(json.dumps(payload, sort_keys=True))
            else:
                print(
                    f"runtime verification: target={payload['target']} "
                    f"verified={str(payload.get('verified')).lower()}"
                )
                if payload.get("error"):
                    print(f"error: {payload['error']}")
                if payload.get("mismatched_fields"):
                    print(f"mismatched_fields: {','.join(payload['mismatched_fields'])}")
            return code
        if args.command == "build-image":
            return build_image(tag=args.tag, dry_run=args.dry_run, no_cache=args.no_cache)
    except ValueError as exc:
        print(f"release tooling: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
