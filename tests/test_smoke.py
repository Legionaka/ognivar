import json

import httpx
import pytest

from app.smoke import main as smoke_main
from app.smoke import run_smoke, validate_target


def _health() -> dict:
    return {"status": "ok", "service": "ognivar-monitor-api"}


def _ready() -> dict:
    return {"status": "ready", "database": "ok"}


def _status(**overrides) -> dict:
    payload = {
        "status": "ok",
        "service": "ognivar-monitor-api",
        "role": "api",
        "environment": "production",
        "release": {
            "app_version": "0.3.0",
            "git_revision": "abc1234",
            "build_timestamp": "2026-12-29T00:00:00Z",
            "release_id": "0.3.0+abc1234",
        },
        "lifecycle": {
            "state": "ready",
            "failure_code": None,
            "database": "ok",
            "schema": "current",
        },
        "components": {"api": "ok", "database": "ok", "schema": "current"},
    }
    payload.update(overrides)
    return payload


def _client(routes: dict[str, httpx.Response | Exception]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        route = routes.get(request.url.path)
        if route is None:
            return httpx.Response(404, json={"detail": "not found"})
        if isinstance(route, Exception):
            if isinstance(route, httpx.ConnectError):
                raise httpx.ConnectError(str(route), request=request)
            raise route
        return route

    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _healthy_routes():
    return {
        "/health": httpx.Response(200, json=_health()),
        "/ready": httpx.Response(200, json=_ready()),
        "/status": httpx.Response(200, json=_status()),
        "/api/v1/services": httpx.Response(401, json={"detail": "Invalid API key"}),
    }


def test_run_smoke_healthy_required_checks_and_optional_skipped_by_default():
    report = run_smoke(
        "https://monitor.example.com",
        client=_client(_healthy_routes()),
    )
    assert report["passed"] is True
    assert report["target"] == "https://monitor.example.com"
    assert report["required_failures"] == []
    assert report["optional_failures"] == []
    by_name = {check["name"]: check for check in report["checks"]}
    assert by_name["liveness"]["status"] == "passed"
    assert by_name["readiness"]["status"] == "passed"
    assert by_name["diagnostics"]["status"] == "passed"
    assert by_name["auth_protection"]["status"] == "passed"
    assert by_name["metrics_protection"]["status"] == "skipped"
    assert by_name["metrics_protection"]["required"] is False


@pytest.mark.parametrize(
    ("route_path", "response", "failed_check", "detail"),
    [
        (
            "/ready",
            httpx.Response(503, json={"detail": "Database is unavailable"}),
            "readiness",
            "unexpected status",
        ),
        (
            "/health",
            httpx.Response(200, json={"status": "bad"}),
            "liveness",
            "invalid health contract",
        ),
        (
            "/ready",
            httpx.Response(200, json={"status": "ready", "database": "bad"}),
            "readiness",
            "invalid readiness contract",
        ),
        (
            "/status",
            httpx.Response(200, json=_status(release={})),
            "diagnostics",
            "missing release metadata",
        ),
        (
            "/status",
            httpx.Response(200, json=_status(lifecycle={"state": "draining"})),
            "diagnostics",
            "lifecycle is not ready",
        ),
        (
            "/status",
            httpx.Response(
                200, json=_status(components={"database": "unavailable", "schema": "current"})
            ),
            "diagnostics",
            "database component is not ready",
        ),
        (
            "/status",
            httpx.Response(
                200, json=_status(components={"database": "ok", "schema": "not_checked"})
            ),
            "diagnostics",
            "database schema is not compatible",
        ),
        (
            "/api/v1/services",
            httpx.Response(200, json={"detail": "should not be accessible"}),
            "auth_protection",
            "unauthenticated API request was not rejected",
        ),
    ],
)
def test_run_smoke_required_failures_fail_closed(route_path, response, failed_check, detail):
    routes = _healthy_routes()
    routes[route_path] = response
    report = run_smoke("https://monitor.example.com", client=_client(routes))
    assert report["passed"] is False
    assert failed_check in report["required_failures"]
    by_name = {check["name"]: check for check in report["checks"]}
    assert by_name[failed_check]["status"] == "failed"
    assert by_name[failed_check]["detail"] == detail


def test_run_smoke_diagnostics_allows_not_checked_only_outside_production():
    routes = _healthy_routes()
    routes["/status"] = httpx.Response(
        200,
        json=_status(
            environment="development",
            components={"database": "ok", "schema": "not_checked"},
        ),
    )
    report = run_smoke("https://monitor.example.com", client=_client(routes))
    assert report["passed"] is True


def test_run_smoke_optional_metrics_check_passes_on_401_or_403_and_fails_otherwise():
    for code in (401, 403):
        routes = _healthy_routes()
        routes["/metrics"] = httpx.Response(code, json={"detail": "auth"})
        report = run_smoke(
            "https://monitor.example.com", check_metrics=True, client=_client(routes)
        )
        assert report["passed"] is True
        metrics_check = next(
            check for check in report["checks"] if check["name"] == "metrics_protection"
        )
        assert metrics_check["status"] == "passed"
        assert metrics_check["required"] is False

    routes = _healthy_routes()
    routes["/metrics"] = httpx.Response(200, text="ognivar_http_requests_total 1")
    report = run_smoke("https://monitor.example.com", check_metrics=True, client=_client(routes))
    assert report["passed"] is False
    assert report["optional_failures"] == ["metrics_protection"]
    assert report["required_failures"] == []


@pytest.mark.parametrize(
    ("exception", "detail"),
    [
        (httpx.ReadTimeout("timed out talking to secret-host"), "request timed out"),
        (httpx.ConnectTimeout("timed out"), "request timed out"),
        (httpx.ConnectError("SSL certificate verify failed"), "TLS connection failed"),
        (httpx.ConnectError("CERTIFICATE_VERIFY_FAILED"), "TLS connection failed"),
        (httpx.ConnectError("tls handshake failed"), "TLS connection failed"),
        (httpx.ConnectError("connection refused for secret-host"), "connection failed"),
        (httpx.NetworkError("secret network detail"), "request failed"),
    ],
)
def test_request_failures_are_classified_generically_without_network_details(exception, detail):
    routes = {path: exception for path in _healthy_routes()}
    report = run_smoke("https://monitor.example.com", client=_client(routes))
    assert report["passed"] is False
    assert len(report["required_failures"]) == 4
    serialized = json.dumps(report)
    assert "secret-host" not in serialized
    assert "secret network" not in serialized
    for check in report["checks"]:
        if check["required"]:
            assert check["detail"] == detail


def test_invalid_json_invalid_shape_and_redirects_fail_without_exposing_bodies():
    routes = _healthy_routes()
    routes["/health"] = httpx.Response(200, text="<html>secret body</html>")
    routes["/ready"] = httpx.Response(200, json=["secret list"])
    routes["/status"] = httpx.Response(302, headers={"Location": "https://secret.example/next"})
    report = run_smoke("https://monitor.example.com", client=_client(routes))
    by_name = {check["name"]: check for check in report["checks"]}
    assert by_name["liveness"]["detail"] == "invalid JSON response"
    assert by_name["readiness"]["detail"] == "invalid response shape"
    assert by_name["diagnostics"]["detail"] == "unexpected redirect response"
    serialized = json.dumps(report)
    assert "secret body" not in serialized
    assert "secret list" not in serialized
    assert "secret.example" not in serialized


def test_run_smoke_rejects_invalid_timeout_and_target_without_network_calls():
    with pytest.raises(ValueError, match="timeout"):
        run_smoke("https://monitor.example.com", timeout_seconds=0)
    with pytest.raises(ValueError, match="timeout"):
        run_smoke("https://monitor.example.com", timeout_seconds=60)


@pytest.mark.parametrize(
    ("url", "allow_local_http", "message"),
    [
        ("", False, "required"),
        ("ftp://monitor.example.com", False, "http or https"),
        ("https:///status", False, "hostname"),
        ("https://user:pass@monitor.example.com", False, "credentials"),
        ("https://monitor.example.com?token=secret", False, "query or fragment"),
        ("https://monitor.example.com#secret", False, "query or fragment"),
        ("https://monitor.example.com/api", False, "without a path"),
        ("http://monitor.example.com", False, "must use HTTPS"),
        ("http://127.0.0.1:8000", False, "--allow-local-http"),
        ("http://localhost:8000", False, "--allow-local-http"),
        ("https://monitor.example.com:99999", False, "invalid port"),
        ("https://monitor.example.com:0", False, "invalid port"),
    ],
)
def test_validate_target_rejects_unsafe_or_ambiguous_targets(url, allow_local_http, message):
    with pytest.raises(ValueError, match=message):
        validate_target(url, allow_local_http=allow_local_http)


def test_validate_target_accepts_explicit_origin_https_and_loopback_flag():
    assert validate_target("https://monitor.example.com/", allow_local_http=False) == (
        "https://monitor.example.com",
        "monitor.example.com",
    )
    assert validate_target("https://localhost:8443", allow_local_http=False) == (
        "https://localhost:8443",
        "localhost",
    )
    assert validate_target("http://127.0.0.1:8000", allow_local_http=True) == (
        "http://127.0.0.1:8000",
        "127.0.0.1",
    )
    assert validate_target("http://[::1]:8000/", allow_local_http=True) == (
        "http://[::1]:8000",
        "::1",
    )


def test_smoke_cli_exit_codes_and_sanitized_json(monkeypatch, capsys):
    real_run_smoke = run_smoke
    monkeypatch.setattr(
        "app.smoke.run_smoke",
        lambda *args, **kwargs: {
            "passed": True,
            "target": "https://monitor.example.com",
            "required_failures": [],
            "optional_failures": [],
            "checks": [],
        },
    )
    assert smoke_main(["--base-url", "https://monitor.example.com", "--json"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["passed"] is True

    monkeypatch.setattr(
        "app.smoke.run_smoke",
        lambda *args, **kwargs: {
            "passed": False,
            "target": "https://monitor.example.com",
            "required_failures": ["readiness"],
            "optional_failures": [],
            "checks": [],
        },
    )
    assert smoke_main(["--base-url", "https://monitor.example.com", "--json"]) == 1

    monkeypatch.setattr("app.smoke.run_smoke", real_run_smoke)
    assert smoke_main(["--base-url", "http://monitor.example.com", "--json"]) == 2
    assert "smoke:" in capsys.readouterr().err
