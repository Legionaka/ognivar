import base64
from dataclasses import replace

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.api import create_app
from app.config import get_settings
from app.database import get_session
from app.models import (
    AuditEvent,
    Incident,
    IncidentEscalation,
    IncidentEvent,
    OrganizationMembership,
    Service,
    ServiceLevelObjective,
    User,
    UserSession,
)


def _enable_browser_features(monkeypatch) -> None:
    monkeypatch.setenv("OGNIVAR_DEMO_ENABLED", "true")
    monkeypatch.setenv("OGNIVAR_BROWSER_SETUP_ENABLED", "true")
    get_settings.cache_clear()


def _use_bearer(client, token: str) -> None:
    client.headers.pop("X-API-Key", None)
    client.headers["Authorization"] = "Bearer " + token


def test_bootstrap_status_is_opt_in_and_forced_off_in_production(client, monkeypatch):
    monkeypatch.delenv("OGNIVAR_DEMO_ENABLED", raising=False)
    monkeypatch.delenv("OGNIVAR_BROWSER_SETUP_ENABLED", raising=False)
    get_settings.cache_clear()
    disabled = client.get("/api/v1/auth/bootstrap-status")
    assert disabled.status_code == 200
    assert disabled.headers["cache-control"] == "no-store"
    assert disabled.json()["demo_available"] is False
    assert disabled.json()["needs_setup"] is False
    assert client.post("/api/v1/auth/demo-session", json={}).status_code == 403

    _enable_browser_features(monkeypatch)
    enabled = client.get("/api/v1/auth/bootstrap-status")
    assert enabled.json()["demo_available"] is True
    assert enabled.json()["needs_setup"] is True

    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    production = client.get("/api/v1/auth/bootstrap-status")
    assert production.json()["demo_available"] is False
    assert production.json()["needs_setup"] is False


def test_demo_session_seeds_live_workspace_and_authenticates(client, monkeypatch, session_factory):
    _enable_browser_features(monkeypatch)
    response = client.post("/api/v1/auth/demo-session", json={"role": "owner"})
    assert response.status_code == 200, response.text
    session = response.json()
    assert session["token_type"] == "Bearer"
    assert session["is_demo"] is True
    assert session["organization"]["slug"] == "ognivar-systems"
    _use_bearer(client, session["token"])

    services = client.get("/api/v1/services")
    overview = client.get("/api/v1/reliability/overview")
    assert services.status_code == 200
    assert len(services.json()) >= 8
    assert overview.status_code == 200
    assert overview.json()["services"]["total"] > 0

    with session_factory() as db:
        assert (
            db.scalar(
                select(func.count(Service.id)).where(
                    Service.organization_id == session["organization"]["id"]
                )
            )
            >= 8
        )
        assert (
            db.scalar(
                select(func.count(ServiceLevelObjective.id)).where(
                    ServiceLevelObjective.organization_id == session["organization"]["id"]
                )
            )
            >= 5
        )
        assert db.scalar(select(func.count(UserSession.id))) >= 1


def test_demo_access_stops_after_non_demo_user_exists(client, monkeypatch, session_factory):
    _enable_browser_features(monkeypatch)
    with session_factory() as db:
        db.add(
            User(
                email="real-user@example.test",
                display_name="Real User",
                password_hash="not-used",
                is_demo=False,
            )
        )
        db.commit()

    assert client.post("/api/v1/auth/demo-session", json={}).status_code == 403
    assert client.get("/api/v1/auth/bootstrap-status").json()["demo_available"] is False


def test_browser_setup_is_opt_in_single_use_and_disables_demo(client, monkeypatch, session_factory):
    disabled = client.post(
        "/api/v1/auth/setup",
        json={
            "organization_name": "Acme Systems",
            "organization_slug": "acme-systems",
            "display_name": "Avery Owner",
            "email": "avery@example.com",
            "password": "a sufficiently long passphrase",
        },
    )
    assert disabled.status_code == 403

    _enable_browser_features(monkeypatch)
    demo = client.post("/api/v1/auth/demo-session", json={})
    assert demo.status_code == 200, demo.text
    response = client.post(
        "/api/v1/auth/setup",
        json={
            "organization_name": "Acme Systems",
            "organization_slug": "acme-systems",
            "display_name": "Avery Owner",
            "email": "avery@example.com",
            "password": "a sufficiently long passphrase",
            "seed_sample_data": False,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["role"] == "owner"
    assert response.json()["user"]["email_verified"] is True
    assert (
        client.post(
            "/api/v1/auth/setup",
            json={
                "organization_name": "Another Org",
                "organization_slug": "another-org",
                "display_name": "Another Owner",
                "email": "other@example.com",
                "password": "another sufficiently long passphrase",
            },
        ).status_code
        == 409
    )
    assert client.get("/api/v1/auth/bootstrap-status").json()["demo_available"] is False
    with session_factory() as db:
        assert db.scalar(select(func.count(User.id)).where(User.is_demo.is_(True))) == 0
        assert db.scalar(select(func.count(OrganizationMembership.id))) == 1
        assert (
            db.scalar(
                select(func.count(UserSession.id))
                .join(User, User.id == UserSession.user_id)
                .where(User.is_demo.is_(True))
            )
            == 0
        )


def test_profile_update_validates_avatar_and_audits_without_image_data(
    client, monkeypatch, session_factory
):
    _enable_browser_features(monkeypatch)
    demo = client.post("/api/v1/auth/demo-session", json={}).json()
    _use_bearer(client, demo["token"])
    avatar = f"data:image/png;base64,{base64.b64encode(b'avatar-bytes').decode()}"
    updated = client.patch(
        "/api/v1/auth/me",
        json={"display_name": " Elena Novak ", "avatar_data_url": avatar},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["display_name"] == "Elena Novak"
    assert updated.json()["avatar_data_url"] == avatar
    assert updated.json()["role"] == "owner"
    assert (
        client.patch(
            "/api/v1/auth/me", json={"avatar_data_url": "https://example.test/a"}
        ).status_code
        == 422
    )
    too_large = b"0" * (2 * 1024 * 1024 + 1)
    data_url = f"data:image/png;base64,{base64.b64encode(too_large).decode()}"
    assert client.patch("/api/v1/auth/me", json={"avatar_data_url": data_url}).status_code == 422
    with session_factory() as db:
        audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "identity.profile_updated"))
        assert avatar not in str(audit.details)


def test_global_slo_routes_and_manual_incident_resolution_are_tenant_scoped(
    client, monkeypatch, session_factory
):
    _enable_browser_features(monkeypatch)
    demo = client.post("/api/v1/auth/demo-session", json={}).json()
    _use_bearer(client, demo["token"])

    slos = client.get("/api/v1/slos")
    assert slos.status_code == 200
    assert len(slos.json()) >= 5
    assert {"service_name", "sli_percentage", "burn_rates"} <= slos.json()[0].keys()
    disabled = next(item for item in slos.json() if not item["is_enabled"])
    assert disabled["status"] == "disabled"
    assert disabled["sli_percentage"] is None
    assert any(item["status"] == "insufficient_data" for item in slos.json())
    slo_id = slos.json()[0]["id"]
    detail = client.get(f"/api/v1/slos/{slo_id}")
    assert detail.status_code == 200
    assert {"slo", "service"} == detail.json().keys()
    policies = client.get(f"/api/v1/slos/{slo_id}/alert-policies")
    assert policies.status_code == 200
    assert {"slo", "policies"} == policies.json().keys()
    if policies.json()["policies"]:
        assert "last_evaluated_at" in policies.json()["policies"][0]

    with session_factory() as db:
        incident = db.scalar(
            select(Incident)
            .join(IncidentEscalation, IncidentEscalation.incident_id == Incident.id)
            .where(
                Incident.organization_id == demo["organization"]["id"],
                Incident.status.in_(("open", "acknowledged")),
                IncidentEscalation.status == "active",
            )
            .order_by(Incident.started_at)
        )
        incident_id = incident.id
    resolved = client.post(f"/api/v1/incidents/{incident_id}/resolve")
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"
    assert client.post(f"/api/v1/incidents/{incident_id}/resolve").status_code == 409

    client.headers.pop("Authorization", None)
    client.headers["X-API-Key"] = "test-secret-key"
    assert client.get(f"/api/v1/slos/{slo_id}").status_code == 404
    assert client.post(f"/api/v1/incidents/{incident_id}/resolve").status_code == 404
    with session_factory() as db:
        escalation = db.scalar(
            select(IncidentEscalation).where(IncidentEscalation.incident_id == incident_id)
        )
        assert escalation.status == "cancelled"
        events = db.scalars(
            select(IncidentEvent).where(
                IncidentEvent.incident_id == incident_id,
                IncidentEvent.event_type == "resolved",
                IncidentEvent.message == "Incident resolved manually.",
            )
        )
        assert len(list(events)) == 1


def test_spa_fallback_and_cors_are_conditional(tmp_path, session_factory):
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text("<html>frontend</html>", encoding="utf-8")
    (dist / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")
    (assets / "app-12345678.js").write_text("console.log('ok')", encoding="utf-8")
    settings = replace(
        get_settings(),
        ognivar_frontend_dist_dir=str(dist),
        ognivar_cors_allow_origins="https://ui.example.test",
    )
    application = create_app(settings, startup_probe=lambda _: None)
    application.state.rate_limit_session_factory = session_factory

    def override_session():
        with session_factory() as db:
            yield db

    application.dependency_overrides[get_session] = override_session
    with TestClient(application) as test_client:
        page = test_client.get("/overview")
        assert page.status_code == 200
        assert page.text == "<html>frontend</html>"
        assert page.headers["cache-control"] == "no-cache"
        favicon = test_client.get("/favicon.svg")
        assert favicon.status_code == 200
        assert favicon.text == "<svg></svg>"
        assert test_client.get("/health").json()["status"] == "ok"
        assert test_client.get("/api/no-such-route").json() == {"detail": "Not Found"}
        asset = test_client.get("/assets/app-12345678.js")
        assert asset.status_code == 200
        preflight = test_client.options(
            "/api/v1/services",
            headers={
                "Origin": "https://ui.example.test",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers["access-control-allow-origin"] == "https://ui.example.test"
        assert "access-control-allow-credentials" not in preflight.headers
