import hashlib

from sqlalchemy import select

from app.models import APIKey, AuditEvent, Service


def test_health_is_public(client):
    client.headers.pop("X-API-Key")
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "ognivar-monitor-api"}


def test_service_routes_require_api_key(client):
    client.headers.pop("X-API-Key")
    response = client.get("/api/v1/services")
    assert response.status_code == 401


def test_bootstrap_routes_fail_closed_when_key_is_not_configured(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.delenv("OGNIVAR_BOOTSTRAP_KEY")
    get_settings.cache_clear()
    response = client.post(
        "/api/v1/bootstrap/default-key",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
    )
    assert response.status_code == 503
    get_settings.cache_clear()


def test_readiness_checks_database(client):
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok"}


def test_create_and_list_service(client):
    response = client.post(
        "/api/v1/services",
        json={
            "name": "Public website",
            "url": "https://example.com/health",
            "monitor_interval_seconds": 60,
        },
    )
    assert response.status_code == 201
    created = response.json()
    assert created["name"] == "Public website"
    assert created["current_status"] == "unknown"
    assert created["monitor_enabled"] is True
    assert created["failure_threshold"] == 2
    assert created["recovery_threshold"] == 2
    assert created["flapping_detection_enabled"] is True
    assert created["flapping_window_seconds"] == 600
    assert created["flapping_transition_threshold"] == 4
    listed = client.get("/api/v1/services")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["id"] == created["id"]


def test_service_incident_detection_settings_are_configurable(client):
    created = client.post(
        "/api/v1/services",
        json={
            "name": "Threshold service",
            "url": "https://example.com/health",
            "failure_threshold": 4,
            "recovery_threshold": 3,
            "flapping_detection_enabled": False,
            "flapping_window_seconds": 900,
            "flapping_transition_threshold": 6,
        },
    )
    assert created.status_code == 201, created.text
    service = created.json()
    assert service["failure_threshold"] == 4
    assert service["recovery_threshold"] == 3
    assert service["flapping_detection_enabled"] is False
    assert service["flapping_window_seconds"] == 900
    assert service["flapping_transition_threshold"] == 6

    updated = client.patch(
        f"/api/v1/services/{service['id']}",
        json={"failure_threshold": 3, "recovery_threshold": 2},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["failure_threshold"] == 3
    assert updated.json()["recovery_threshold"] == 2
    assert updated.json()["flapping_detection_enabled"] is False

    assert client.patch(f"/api/v1/services/{service['id']}", json={}).status_code == 422
    assert (
        client.patch(
            f"/api/v1/services/{service['id']}",
            json={"failure_threshold": None},
        ).status_code
        == 422
    )

    invalid = client.post(
        "/api/v1/services",
        json={
            "name": "Invalid threshold",
            "url": "https://example.com",
            "failure_threshold": 11,
        },
    )
    assert invalid.status_code == 422
    invalid_flapping = client.post(
        "/api/v1/services",
        json={
            "name": "Invalid flapping",
            "url": "https://example.com",
            "flapping_window_seconds": 30,
        },
    )
    assert invalid_flapping.status_code == 422


def test_create_service_rejects_local_network_targets(client):
    urls = [
        "http://localhost:3000",
        "http://127.0.0.1/health",
        "http://192.168.1.10/",
        "http://metadata.google.internal/",
        "https://example.com:8443/health",
        "file:///etc/passwd",
    ]
    for url in urls:
        response = client.post("/api/v1/services", json={"name": "Invalid target", "url": url})
        assert response.status_code == 422


def test_create_service_rejects_credentials_and_bad_intervals(client):
    response = client.post(
        "/api/v1/services", json={"name": "Bad credentials", "url": "https://user:pass@example.com"}
    )
    assert response.status_code == 422
    response = client.post(
        "/api/v1/services",
        json={
            "name": "Too frequent",
            "url": "https://example.com",
            "monitor_interval_seconds": 5,
        },
    )
    assert response.status_code == 422


def test_manual_check_creates_queued_job(client):
    response = client.post("/api/v1/services", json={"name": "API", "url": "https://example.com"})
    service_id = response.json()["id"]
    queued = client.post(f"/api/v1/services/{service_id}/checks")
    assert queued.status_code == 202
    assert queued.json()["status"] == "queued"
    job = client.get(f"/api/v1/jobs/{queued.json()['id']}")
    assert job.status_code == 200
    assert job.json()["service_id"] == service_id


def test_pause_and_resume_monitoring(client, session_factory):
    created = client.post(
        "/api/v1/services", json={"name": "API", "url": "https://example.com"}
    ).json()
    with session_factory() as session:
        service = session.get(Service, created["id"])
        service.consecutive_failure_count = 1
        service.consecutive_success_count = 0
        session.commit()
    paused = client.patch(f"/api/v1/services/{created['id']}", json={"monitor_enabled": False})
    assert paused.status_code == 200
    assert paused.json()["monitor_enabled"] is False
    assert paused.json()["consecutive_failure_count"] == 0
    resumed = client.patch(f"/api/v1/services/{created['id']}", json={"monitor_enabled": True})
    assert resumed.status_code == 200
    assert resumed.json()["monitor_enabled"] is True


def test_unknown_service_returns_404(client):
    assert client.get("/api/v1/services/not-a-service").status_code == 404
    assert client.post("/api/v1/services/not-a-service/checks").status_code == 404


def test_openapi_uses_ognivar_product_name(client):
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert response.json()["info"]["title"] == "OGNIVAR Monitor API"


def test_bootstrap_default_key_is_issued_once(client):
    response = client.post(
        "/api/v1/bootstrap/default-key",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
    )
    assert response.status_code == 409


def test_organization_creation_returns_one_time_owner_key(client, session_factory):
    response = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Example Engineering", "slug": "example-engineering"},
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["organization"]["slug"] == "example-engineering"
    token = payload["api_key"]["key"]
    assert token.startswith("ogn_")
    assert set(payload["api_key"]["scopes"]) == {
        "monitor:read",
        "monitor:write",
        "keys:manage",
        "notifications:read",
        "notifications:manage",
        "deployments:read",
        "deployments:manage",
        "telemetry:read",
        "telemetry:write",
        "slos:read",
        "slos:write",
        "oncall:read",
        "oncall:manage",
    }
    with session_factory() as session:
        events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.organization_id == payload["organization"]["id"]
                )
            )
        )
    assert {event.action for event in events} == {
        "organization.provisioned",
        "credential.initial_api_key_created",
    }


def test_organization_slug_must_be_unique(client):
    response = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "A Second Default", "slug": "default"},
    )
    assert response.status_code == 409


def test_organizations_cannot_access_each_others_services_and_jobs(client):
    default_service = client.post(
        "/api/v1/services",
        json={"name": "Default service", "url": "https://example.com"},
    ).json()
    default_job = client.post(f"/api/v1/services/{default_service['id']}/checks").json()
    default_key_id = client.get("/api/v1/api-keys").json()[0]["id"]

    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Tenant Two", "slug": "tenant-two"},
    ).json()
    tenant_token = provisioned["api_key"]["key"]
    client.headers["X-API-Key"] = tenant_token

    assert client.get("/api/v1/services").json() == []
    assert client.get(f"/api/v1/services/{default_service['id']}").status_code == 404
    assert client.get(f"/api/v1/services/{default_service['id']}/checks").status_code == 404
    assert client.get(f"/api/v1/jobs/{default_job['id']}").status_code == 404
    assert client.delete(f"/api/v1/api-keys/{default_key_id}").status_code == 404

    tenant_service = client.post(
        "/api/v1/services",
        json={"name": "Tenant service", "url": "https://example.org"},
    ).json()
    client.headers["X-API-Key"] = "test-secret-key"
    assert client.get(f"/api/v1/services/{tenant_service['id']}").status_code == 404
    assert client.post(f"/api/v1/services/{tenant_service['id']}/checks").status_code == 404


def test_api_key_hash_is_stored_not_plaintext(client, session_factory):
    response = client.post(
        "/api/v1/api-keys",
        json={"name": "Read only", "scopes": ["monitor:read"]},
    )
    assert response.status_code == 201
    token = response.json()["key"]
    assert token.startswith("ogn_")
    with session_factory() as session:
        stored = session.get(APIKey, response.json()["id"])
        assert stored.key_hash == hashlib.sha256(token.encode("utf-8")).hexdigest()
        assert token not in stored.key_hash


def test_scopes_are_enforced_and_revocation_is_immediate(client):
    response = client.post(
        "/api/v1/api-keys",
        json={"name": "Read-only integration", "scopes": ["monitor:read"]},
    )
    assert response.status_code == 201
    read_only = response.json()
    assert (
        client.get("/api/v1/services", headers={"X-API-Key": read_only["key"]}).status_code == 200
    )
    assert (
        client.post(
            "/api/v1/services",
            headers={"X-API-Key": read_only["key"]},
            json={"name": "No write", "url": "https://example.com"},
        ).status_code
        == 403
    )
    revoked = client.delete(f"/api/v1/api-keys/{read_only['id']}")
    assert revoked.status_code == 204
    revoked_check = client.get("/api/v1/services", headers={"X-API-Key": read_only["key"]})
    assert revoked_check.status_code == 401


def test_api_key_cannot_grant_scopes_it_does_not_have(client):
    limited = client.post(
        "/api/v1/api-keys",
        json={"name": "Key manager", "scopes": ["monitor:read", "keys:manage"]},
    ).json()
    response = client.post(
        "/api/v1/api-keys",
        headers={"X-API-Key": limited["key"]},
        json={"name": "Privilege escalation", "scopes": ["monitor:write"]},
    )
    assert response.status_code == 403


def test_api_key_cannot_revoke_itself(client):
    keys = client.get("/api/v1/api-keys").json()
    own_key = next(item for item in keys if item["name"] == "Test owner key")
    response = client.delete(f"/api/v1/api-keys/{own_key['id']}")
    assert response.status_code == 409



def test_api_key_revocation_preserves_last_management_key(client):
    initial_keys = client.get("/api/v1/api-keys").json()
    owner_key = next(item for item in initial_keys if item["name"] == "Test owner key")

    first = client.post(
        "/api/v1/api-keys",
        json={"name": "Temporary manager one", "scopes": ["keys:manage"]},
    ).json()
    second = client.post(
        "/api/v1/api-keys",
        json={"name": "Temporary manager two", "scopes": ["keys:manage"]},
    ).json()

    assert client.delete(f"/api/v1/api-keys/{first['id']}").status_code == 204
    assert client.delete(f"/api/v1/api-keys/{second['id']}").status_code == 204

    remaining = client.get("/api/v1/api-keys").json()
    active_management_keys = [
        item
        for item in remaining
        if item["revoked_at"] is None and "keys:manage" in item["scopes"]
    ]
    assert [item["id"] for item in active_management_keys] == [owner_key["id"]]
