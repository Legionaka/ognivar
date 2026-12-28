from datetime import UTC, datetime, timedelta

from app.auth import hash_token
from app.models import (
    Incident,
    OrganizationMembership,
    ServiceCheck,
    User,
    UserSession,
)


def _owner_headers(session_factory):
    now = datetime.now(UTC)
    token = "ogns_public-status-test-session"
    with session_factory() as session:
        user = User(
            id="public-status-owner",
            email="status-owner@example.test",
            display_name="Status Owner",
            password_hash="unused",
            created_at=now,
        )
        session.add(user)
        session.flush()
        session.add(
            OrganizationMembership(
                id="public-status-membership",
                organization_id="test-default-organization",
                user_id=user.id,
                role="owner",
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            UserSession(
                id="public-status-session",
                user_id=user.id,
                organization_id="test-default-organization",
                token_hash=hash_token(token),
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        session.commit()
    return {"Authorization": f"Bearer {token}"}


def test_public_status_page_is_opt_in_tenant_safe_and_privacy_limited(client, session_factory):
    owner = _owner_headers(session_factory)
    service_response = client.post(
        "/api/v1/services",
        json={
            "name": "Public API",
            "url": "https://example.com/private-health",
        },
    )
    assert service_response.status_code == 201, service_response.text
    service = service_response.json()
    now = datetime.now(UTC)
    incident_id = None
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="open",
            failure_count=1,
            started_at=now - timedelta(minutes=2),
            last_failure_at=now - timedelta(minutes=2),
            created_at=now - timedelta(minutes=2),
            updated_at=now,
        )
        session.add_all(
            [
                ServiceCheck(
                    service_id=service["id"],
                    status="up",
                    status_code=200,
                    latency_ms=12.5,
                    error_message=None,
                    created_at=now - timedelta(minutes=5),
                ),
                ServiceCheck(
                    service_id=service["id"],
                    status="down",
                    status_code=503,
                    latency_ms=20.0,
                    error_message="PRIVATE_CHECK_ERROR",
                    created_at=now - timedelta(minutes=2),
                ),
            ]
        )
        session.add(incident)
        session.flush()
        incident_id = incident.id
        session.commit()

    client.headers.pop("X-API-Key")
    created = client.post(
        "/api/v1/status-pages",
        headers=owner,
        json={
            "slug": "example-status",
            "name": "Example Status",
            "description": "Public service health",
            "service_ids": [service["id"]],
        },
    )
    assert created.status_code == 201, created.text
    published = client.post(
        f"/api/v1/incidents/{incident_id}/updates",
        headers=owner,
        json={"status": "investigating", "message": "Our team is investigating the interruption."},
    )
    assert published.status_code == 201, published.text

    response = client.get("/api/v1/public/status-pages/example-status?window=24h")
    assert response.status_code == 200
    body = response.json()
    assert body["services"][0]["total_checks"] == 2
    assert body["services"][0]["good_checks"] == 1
    assert body["services"][0]["uptime_percentage"] == 50.0
    assert body["incidents"][0]["status"] == "open"
    assert body["updates"][0]["status"] == "investigating"
    assert body["updates"][0]["message"] == "Our team is investigating the interruption."
    private_values = (
        "example.com/private-health",
        "PRIVATE_CHECK_ERROR",
        "test-default-organization",
    )
    for private_value in private_values:
        assert private_value not in response.text

    # Public status content is provided as JSON; rendering belongs to an external client.
    assert client.get("/status/example-status").status_code == 404
    invalid_window = client.get("/api/v1/public/status-pages/example-status?window=365d")
    assert invalid_window.status_code == 422


def test_public_status_page_management_requires_owner_and_rejects_cross_tenant_service(
    client, session_factory
):
    denied = client.post(
        "/api/v1/status-pages",
        json={"slug": "denied-page", "name": "Denied Page"},
    )
    assert denied.status_code == 403
    owner = _owner_headers(session_factory)
    other = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Other Tenant", "slug": "other-tenant"},
    ).json()
    client.headers["X-API-Key"] = other["api_key"]["key"]
    service = client.post(
        "/api/v1/services",
        json={"name": "Other service", "url": "https://example.org"},
    ).json()
    client.headers.pop("X-API-Key")
    invalid = client.post(
        "/api/v1/status-pages",
        headers=owner,
        json={
            "slug": "cross-tenant",
            "name": "Cross Tenant",
            "service_ids": [service["id"]],
        },
    )
    assert invalid.status_code == 404


def test_disabled_status_page_is_not_publicly_discoverable(client, session_factory):
    owner = _owner_headers(session_factory)
    client.headers.pop("X-API-Key")
    created = client.post(
        "/api/v1/status-pages",
        headers=owner,
        json={"slug": "maintenance-status", "name": "Maintenance"},
    )
    assert created.status_code == 201
    page_id = created.json()["id"]
    disabled = client.patch(
        f"/api/v1/status-pages/{page_id}",
        headers=owner,
        json={"enabled": False},
    )
    assert disabled.status_code == 200
    assert client.get("/api/v1/public/status-pages/maintenance-status").status_code == 404
