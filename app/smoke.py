"""Safe, explicit-target deployment smoke checks for a running OGNIVAR API."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import httpx

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")


@dataclass(frozen=True)
class SmokeCheck:
    name: str
    required: bool
    status: str
    detail: str
    status_code: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "required": self.required,
            "status": self.status,
            "detail": self.detail,
            "status_code": self.status_code,
        }


def validate_target(base_url: str, *, allow_local_http: bool) -> tuple[str, str]:
    raw = base_url.strip()
    if not raw:
        raise ValueError("base URL is required")
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("base URL must use http or https")
    if not parsed.hostname:
        raise ValueError("base URL must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("base URL must not contain a query or fragment")
    if parsed.path not in {"", "/"}:
        raise ValueError("base URL must be an origin without a path")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("base URL contains an invalid port") from exc
    if port is not None and port < 1:
        raise ValueError("base URL contains an invalid port")
    host = parsed.hostname.lower()
    is_local = host in LOCAL_HOSTS
    if parsed.scheme == "http" and not is_local:
        raise ValueError("non-local smoke targets must use HTTPS")
    if parsed.scheme == "http" and is_local and not allow_local_http:
        raise ValueError("loopback HTTP targets require --allow-local-http")
    authority = host if port is None else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        authority = f"[{host}]" if port is None else f"[{host}]:{port}"
    origin = urlunsplit((parsed.scheme, authority, "", "", ""))
    return origin, host


def _client_for(timeout_seconds: float) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
        verify=True,
    )


def _request_status(
    client: httpx.Client,
    *,
    url: str,
    headers: dict[str, str] | None = None,
) -> tuple[int | None, str | None]:
    try:
        response = client.get(url, headers=headers)
    except httpx.TimeoutException:
        return None, "request timed out"
    except httpx.ConnectError as exc:
        message = str(exc).lower()
        if any(marker in message for marker in ("certificate", "ssl", "tls")):
            return None, "TLS connection failed"
        return None, "connection failed"
    except httpx.HTTPError as exc:
        name = type(exc).__name__.lower()
        if "ssl" in name or "certificate" in name:
            return None, "TLS verification failed"
        if "timeout" in name:
            return None, "request timed out"
        return None, "request failed"
    if response.status_code in REDIRECT_STATUS_CODES:
        return response.status_code, "unexpected redirect response"
    return response.status_code, None


def _validate_env_name(env_name: str, *, flag: str) -> str:
    name = env_name.strip()
    if not _ENV_NAME_RE.fullmatch(name):
        raise ValueError(f"{flag} must be an uppercase environment variable name")
    return name


def _request_json(
    client: httpx.Client,
    *,
    url: str,
    headers: dict[str, str] | None = None,
    allow_list: bool = False,
) -> tuple[int | None, dict[str, object] | list[object] | None, str | None]:
    try:
        response = client.get(url, headers=headers)
    except httpx.TimeoutException:
        return None, None, "request timed out"
    except httpx.ConnectError as exc:
        message = str(exc).lower()
        if any(marker in message for marker in ("certificate", "ssl", "tls")):
            return None, None, "TLS connection failed"
        return None, None, "connection failed"
    except httpx.HTTPError as exc:
        name = type(exc).__name__.lower()
        if "ssl" in name or "certificate" in name:
            return None, None, "TLS verification failed"
        if "timeout" in name:
            return None, None, "request timed out"
        return None, None, "request failed"
    status_code = response.status_code
    if status_code in REDIRECT_STATUS_CODES:
        return status_code, None, "unexpected redirect response"
    try:
        parsed = response.json()
    except ValueError:
        return status_code, None, "invalid JSON response"
    if not isinstance(parsed, dict) and not (allow_list and isinstance(parsed, list)):
        return status_code, None, "invalid response shape"
    return status_code, parsed, None


def run_smoke(
    base_url: str,
    *,
    timeout_seconds: float = 5.0,
    allow_local_http: bool = False,
    check_metrics: bool = False,
    expected_version: str | None = None,
    expected_revision: str | None = None,
    expected_release_id: str | None = None,
    expected_environment: str | None = None,
    metrics_token_env: str | None = None,
    api_key_env: str | None = None,
    client: httpx.Client | None = None,
) -> dict[str, object]:
    """Run non-mutating smoke checks against an explicitly provided API origin."""
    if not 0.1 <= timeout_seconds <= 30.0:
        raise ValueError("timeout must be between 0.1 and 30 seconds")
    origin, _host = validate_target(base_url, allow_local_http=allow_local_http)
    metrics_env = (
        _validate_env_name(metrics_token_env, flag="--metrics-token-env")
        if metrics_token_env
        else None
    )
    api_key_env_name = (
        _validate_env_name(api_key_env, flag="--api-key-env") if api_key_env else None
    )
    check_metrics = check_metrics or bool(metrics_env)
    checks: list[SmokeCheck] = []
    owned_client = client is None
    active_client = client or _client_for(timeout_seconds)
    try:
        status_code, payload, error = _request_json(active_client, url=f"{origin}/health")
        if error is not None:
            checks.append(SmokeCheck("liveness", True, "failed", error, status_code))
        elif status_code != 200:
            checks.append(SmokeCheck("liveness", True, "failed", "unexpected status", status_code))
        elif (
            payload is None
            or payload.get("status") != "ok"
            or payload.get("service") != "ognivar-monitor-api"
        ):
            checks.append(
                SmokeCheck("liveness", True, "failed", "invalid health contract", status_code)
            )
        else:
            checks.append(SmokeCheck("liveness", True, "passed", "healthy", status_code))

        status_code, payload, error = _request_json(active_client, url=f"{origin}/ready")
        if error is not None:
            checks.append(SmokeCheck("readiness", True, "failed", error, status_code))
        elif status_code != 200:
            checks.append(SmokeCheck("readiness", True, "failed", "unexpected status", status_code))
        elif payload is None or payload.get("status") != "ready" or payload.get("database") != "ok":
            checks.append(
                SmokeCheck("readiness", True, "failed", "invalid readiness contract", status_code)
            )
        else:
            checks.append(SmokeCheck("readiness", True, "passed", "ready", status_code))

        status_code, payload, error = _request_json(active_client, url=f"{origin}/status")
        if error is not None:
            checks.append(SmokeCheck("diagnostics", True, "failed", error, status_code))
        elif status_code != 200 or payload is None:
            checks.append(
                SmokeCheck("diagnostics", True, "failed", "unexpected status", status_code)
            )
        else:
            release = payload.get("release")
            lifecycle = payload.get("lifecycle")
            components = payload.get("components")
            release_valid = isinstance(release, dict) and all(
                isinstance(release.get(field), str) and bool(release.get(field))
                for field in ("app_version", "git_revision", "build_timestamp", "release_id")
            )
            lifecycle_state = lifecycle.get("state") if isinstance(lifecycle, dict) else None
            database_state = components.get("database") if isinstance(components, dict) else None
            schema_state = components.get("schema") if isinstance(components, dict) else None
            environment = payload.get("environment")
            schema_ok = schema_state == "current" or (
                schema_state == "not_checked" and environment != "production"
            )
            release_mismatch = False
            if release_valid:
                expected_release_fields = {
                    "app_version": expected_version,
                    "git_revision": expected_revision,
                    "release_id": expected_release_id,
                }
                release_mismatch = any(
                    wanted is not None and release.get(field) != wanted
                    for field, wanted in expected_release_fields.items()
                )
            environment_mismatch = (
                expected_environment is not None
                and payload.get("environment") != expected_environment
            )
            if not release_valid:
                detail = "missing release metadata"
            elif lifecycle_state != "ready":
                detail = "lifecycle is not ready"
            elif database_state != "ok":
                detail = "database component is not ready"
            elif not schema_ok:
                detail = "database schema is not compatible"
            elif release_mismatch:
                detail = "release identity mismatch"
            elif environment_mismatch:
                detail = "environment mismatch"
            else:
                detail = "diagnostics contract valid"
            status = "passed" if detail == "diagnostics contract valid" else "failed"
            checks.append(SmokeCheck("diagnostics", True, status, detail, status_code))

        status_code, _payload, error = _request_json(active_client, url=f"{origin}/api/v1/services")
        if error is not None:
            checks.append(SmokeCheck("auth_protection", True, "failed", error, status_code))
        elif status_code != 401:
            checks.append(
                SmokeCheck(
                    "auth_protection",
                    True,
                    "failed",
                    "unauthenticated API request was not rejected",
                    status_code,
                )
            )
        else:
            checks.append(
                SmokeCheck(
                    "auth_protection",
                    True,
                    "passed",
                    "unauthenticated request rejected",
                    status_code,
                )
            )

        if check_metrics:
            status_code, _payload, error = _request_json(active_client, url=f"{origin}/metrics")
            if error is not None:
                checks.append(SmokeCheck("metrics_protection", False, "failed", error, status_code))
            elif status_code not in {401, 403}:
                checks.append(
                    SmokeCheck(
                        "metrics_protection",
                        False,
                        "failed",
                        "metrics endpoint is not access-restricted",
                        status_code,
                    )
                )
            else:
                checks.append(
                    SmokeCheck(
                        "metrics_protection",
                        False,
                        "passed",
                        "metrics endpoint requires authorization",
                        status_code,
                    )
                )
        else:
            checks.append(
                SmokeCheck(
                    "metrics_protection",
                    False,
                    "skipped",
                    "optional check not requested",
                    None,
                )
            )

        if metrics_env is not None:
            token = os.environ.get(metrics_env, "").strip()
            if not token:
                checks.append(
                    SmokeCheck(
                        "metrics_authenticated",
                        False,
                        "failed",
                        "metrics token environment variable is empty",
                        None,
                    )
                )
            else:
                status_code, error = _request_status(
                    active_client,
                    url=f"{origin}/metrics",
                    headers={"Authorization": f"Bearer {token}"},
                )
                if error is not None:
                    checks.append(
                        SmokeCheck("metrics_authenticated", False, "failed", error, status_code)
                    )
                elif status_code != 200:
                    checks.append(
                        SmokeCheck(
                            "metrics_authenticated",
                            False,
                            "failed",
                            "authenticated metrics access returned unexpected status",
                            status_code,
                        )
                    )
                else:
                    checks.append(
                        SmokeCheck(
                            "metrics_authenticated",
                            False,
                            "passed",
                            "authenticated metrics access succeeded",
                            status_code,
                        )
                    )

        if api_key_env_name is not None:
            api_key = os.environ.get(api_key_env_name, "").strip()
            if not api_key:
                checks.append(
                    SmokeCheck(
                        "authenticated_api",
                        False,
                        "failed",
                        "API key environment variable is empty",
                        None,
                    )
                )
            else:
                status_code, _payload, error = _request_json(
                    active_client,
                    url=f"{origin}/api/v1/services",
                    headers={"X-API-Key": api_key},
                    allow_list=True,
                )
                if error is not None:
                    checks.append(
                        SmokeCheck("authenticated_api", False, "failed", error, status_code)
                    )
                elif status_code != 200:
                    checks.append(
                        SmokeCheck(
                            "authenticated_api",
                            False,
                            "failed",
                            "authenticated API access returned unexpected status",
                            status_code,
                        )
                    )
                else:
                    checks.append(
                        SmokeCheck(
                            "authenticated_api",
                            False,
                            "passed",
                            "authenticated API access succeeded",
                            status_code,
                        )
                    )
    finally:
        if owned_client:
            active_client.close()

    required_failures = [
        check.name for check in checks if check.required and check.status == "failed"
    ]
    optional_failures = [
        check.name for check in checks if not check.required and check.status == "failed"
    ]
    return {
        "target": origin,
        "passed": not required_failures and not optional_failures,
        "required_failures": required_failures,
        "optional_failures": optional_failures,
        "checks": [check.to_dict() for check in checks],
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run safe non-mutating smoke checks against an explicit OGNIVAR API origin."
    )
    parser.add_argument("--base-url", required=True, help="explicit API origin, e.g. https://host")
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument(
        "--allow-local-http",
        action="store_true",
        help="allow plain HTTP only for explicit loopback development targets",
    )
    parser.add_argument(
        "--check-metrics",
        action="store_true",
        help="optionally verify the metrics endpoint requires authorization",
    )
    parser.add_argument("--expected-version", default=None)
    parser.add_argument("--expected-revision", default=None)
    parser.add_argument("--expected-release-id", default=None)
    parser.add_argument("--expected-environment", default=None)
    parser.add_argument(
        "--metrics-token-env",
        default=None,
        help="name of env var holding a synthetic test metrics token for authenticated check",
    )
    parser.add_argument(
        "--api-key-env",
        default=None,
        help="name of env var holding a synthetic test API key for authenticated check",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = run_smoke(
            args.base_url,
            timeout_seconds=args.timeout_seconds,
            allow_local_http=args.allow_local_http,
            check_metrics=args.check_metrics,
            expected_version=args.expected_version,
            expected_revision=args.expected_revision,
            expected_release_id=args.expected_release_id,
            expected_environment=args.expected_environment,
            metrics_token_env=args.metrics_token_env,
            api_key_env=args.api_key_env,
        )
    except ValueError as exc:
        print(f"smoke: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"smoke: target={report['target']} passed={str(report['passed']).lower()}")
        for check in report["checks"]:
            print(
                f"{check['status']}: {check['name']} "
                f"(required={str(check['required']).lower()}) {check['detail']}"
            )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
