from fastapi.testclient import TestClient


def test_first_party_frontend_routes_are_not_registered(client: TestClient):
    assert client.get("/dashboard").status_code == 404
    assert client.get("/dashboard/assets/app.js").status_code == 404
    assert client.get("/status/example-status").status_code == 404
