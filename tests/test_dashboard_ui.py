from fastapi.testclient import TestClient


def test_dashboard_page_is_served_with_security_headers(client: TestClient):
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "OGNIVAR Monitor" in response.text
    assert "/dashboard/assets/styles.css" in response.text
    assert "/dashboard/assets/app.js" in response.text
    assert response.headers["content-security-policy"].startswith("default-src 'self'")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_dashboard_static_assets_are_served(client: TestClient):
    css = client.get("/dashboard/assets/styles.css")
    script = client.get("/dashboard/assets/app.js")
    assert css.status_code == 200
    assert "color-scheme:dark" in css.text
    assert script.status_code == 200
    assert "/api/v1/reliability/overview" in script.text
    assert "sessionStorage" in script.text


def test_dashboard_page_does_not_require_authentication(client: TestClient):
    client.headers.pop("X-API-Key")
    response = client.get("/dashboard")
    assert response.status_code == 200
