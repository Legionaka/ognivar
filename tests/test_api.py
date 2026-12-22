def test_health_is_public(client):
    client.headers.pop("X-API-Key")
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "ognivar-monitor-api"}


def test_service_routes_require_api_key(client):
    client.headers.pop("X-API-Key")
    response = client.get("/api/v1/services")
    assert response.status_code == 401


def test_protected_routes_fail_closed_when_key_is_not_configured(client, monkeypatch):
    from app.config import get_settings

    monkeypatch.delenv("OGNIVAR_API_KEY")
    get_settings.cache_clear()
    client.headers.pop("X-API-Key")
    response = client.get("/api/v1/services")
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
    listed = client.get("/api/v1/services")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert listed.json()[0]["id"] == created["id"]


def test_create_service_rejects_local_network_targets(client):
    for url in ["http://localhost:3000", "http://127.0.0.1/health", "file:///etc/passwd"]:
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


def test_manual_check_creates_queued_job(client, session_factory):
    response = client.post("/api/v1/services", json={"name": "API", "url": "https://example.com"})
    service_id = response.json()["id"]
    queued = client.post(f"/api/v1/services/{service_id}/checks")
    assert queued.status_code == 202
    assert queued.json()["status"] == "queued"
    job = client.get(f"/api/v1/jobs/{queued.json()['id']}")
    assert job.status_code == 200
    assert job.json()["service_id"] == service_id


def test_pause_and_resume_monitoring(client):
    created = client.post(
        "/api/v1/services", json={"name": "API", "url": "https://example.com"}
    ).json()
    paused = client.patch(f"/api/v1/services/{created['id']}", json={"monitor_enabled": False})
    assert paused.status_code == 200
    assert paused.json()["monitor_enabled"] is False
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
