import hashlib
import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.config import get_settings
from app.github import derive_github_webhook_secret
from app.models import (
    AuditEvent,
    GitHubDeployment,
    GitHubDeploymentEvent,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
)


def _configure_github_key(monkeypatch):
    monkeypatch.setenv("OGNIVAR_GITHUB_INTEGRATION_KEY", "g" * 48)
    get_settings.cache_clear()


def _create_integration(client, monkeypatch):
    _configure_github_key(monkeypatch)
    service = client.post(
        "/api/v1/services",
        json={"name": "Production API", "url": "https://example.com"},
    ).json()
    response = client.post(
        "/api/v1/github-integrations",
        json={"service_id": service["id"], "repository": "Legionaka/ognivar"},
    )
    assert response.status_code == 201
    return service, response.json()


def _signed_headers(secret, body, delivery_id, event_type):
    import hmac

    signature = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return {
        "X-GitHub-Delivery": delivery_id,
        "X-GitHub-Event": event_type,
        "X-Hub-Signature-256": f"sha256={signature}",
        "Content-Type": "application/json",
    }


def _deployment_payload(state=None):
    payload = {
        "repository": {"full_name": "Legionaka/ognivar"},
        "deployment": {
            "id": 123456,
            "sha": "a" * 40,
            "ref": "refs/heads/main",
            "environment": "production",
            "task": "deploy",
            "description": "Release deployment",
            "creator": {"login": "release-bot"},
            "created_at": "2026-12-23T10:00:00Z",
            "updated_at": "2026-12-23T10:00:00Z",
        },
    }
    if state is not None:
        payload["deployment_status"] = {
            "state": state,
            "description": f"Deployment {state}",
            "target_url": "https://example.com/releases/123456",
            "environment_url": "https://example.com",
            "updated_at": "2026-12-23T10:01:00Z",
        }
    return payload


def test_github_integration_returns_secret_once_and_stores_no_secret(
    client, session_factory, monkeypatch
):
    service, created = _create_integration(client, monkeypatch)
    assert created["service_id"] == service["id"]
    assert created["repository"] == "legionaka/ognivar"
    assert created["webhook_path"] == f"/api/v1/github-integrations/{created['id']}/webhook"
    assert len(created["webhook_secret"]) >= 40
    listed = client.get("/api/v1/github-integrations")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert "webhook_secret" not in listed.json()[0]
    with session_factory() as session:
        stored = session.get(GitHubIntegration, created["id"])
        assert stored is not None
        assert not hasattr(stored, "webhook_secret")
        audit = session.scalar(
            select(AuditEvent).where(
                AuditEvent.action == "github.integration_created",
                AuditEvent.target_id == created["id"],
            )
        )
        assert audit is not None


def test_github_integration_requires_strong_signing_key(client, monkeypatch):
    monkeypatch.delenv("OGNIVAR_GITHUB_INTEGRATION_KEY", raising=False)
    get_settings.cache_clear()
    service = client.post(
        "/api/v1/services",
        json={"name": "Production API", "url": "https://example.com"},
    ).json()
    response = client.post(
        "/api/v1/github-integrations",
        json={"service_id": service["id"], "repository": "Legionaka/ognivar"},
    )
    assert response.status_code == 503
    get_settings.cache_clear()


def test_github_webhooks_verify_signature_persist_history_and_deduplicate(
    client, session_factory, monkeypatch
):
    _, integration = _create_integration(client, monkeypatch)
    secret = integration["webhook_secret"]
    path = integration["webhook_path"]
    body = json.dumps(_deployment_payload(), separators=(",", ":")).encode()
    headers = _signed_headers(secret, body, "deployment-delivery-1", "deployment")

    accepted = client.post(path, content=body, headers=headers)
    assert accepted.status_code == 202
    assert accepted.json() == {"accepted": True, "duplicate": False, "ignored": False}

    duplicate = client.post(path, content=body, headers=headers)
    assert duplicate.status_code == 202
    assert duplicate.json()["duplicate"] is True

    status_body = json.dumps(_deployment_payload("success"), separators=(",", ":")).encode()
    status_headers = _signed_headers(
        secret, status_body, "deployment-status-delivery-1", "deployment_status"
    )
    updated = client.post(path, content=status_body, headers=status_headers)
    assert updated.status_code == 202
    assert updated.json()["duplicate"] is False

    with session_factory() as session:
        deployments = list(session.scalars(select(GitHubDeployment)))
        assert len(deployments) == 1
        deployment = deployments[0]
        assert deployment.state == "success"
        assert deployment.github_deployment_id == "123456"
        assert deployment.repository == "legionaka/ognivar"
        events = list(
            session.scalars(
                select(GitHubDeploymentEvent).where(
                    GitHubDeploymentEvent.deployment_id == deployment.id
                )
            )
        )
        assert len(events) == 2
        assert {event.state for event in events} == {"pending", "success"}

    late_deployment_body = json.dumps(_deployment_payload(), separators=(",", ":")).encode()
    late_deployment_headers = _signed_headers(
        secret, late_deployment_body, "late-deployment-delivery", "deployment"
    )
    late_deployment = client.post(
        path, content=late_deployment_body, headers=late_deployment_headers
    )
    assert late_deployment.status_code == 202
    with session_factory() as session:
        deployment = session.scalar(select(GitHubDeployment))
        assert deployment.state == "success"
        assert (
            session.scalar(
                select(GitHubDeploymentEvent).where(
                    GitHubDeploymentEvent.github_delivery_id == "late-deployment-delivery"
                )
            )
            is not None
        )


def test_github_webhook_rejects_invalid_signature_and_ignores_other_repositories(
    client, monkeypatch, session_factory
):
    _, integration = _create_integration(client, monkeypatch)
    path = integration["webhook_path"]
    body = json.dumps(_deployment_payload(), separators=(",", ":")).encode()
    invalid_headers = _signed_headers(
        integration["webhook_secret"], body, "bad-signature", "deployment"
    )
    invalid_headers["X-Hub-Signature-256"] = "sha256=" + "0" * 64
    invalid = client.post(path, content=body, headers=invalid_headers)
    assert invalid.status_code == 401

    mismatched_payload = _deployment_payload()
    mismatched_payload["repository"]["full_name"] = "someone/else"
    mismatched_body = json.dumps(mismatched_payload, separators=(",", ":")).encode()
    mismatched_headers = _signed_headers(
        integration["webhook_secret"], mismatched_body, "other-repo", "deployment"
    )
    ignored = client.post(path, content=mismatched_body, headers=mismatched_headers)
    assert ignored.status_code == 202
    assert ignored.json()["ignored"] is True
    with session_factory() as session:
        assert session.scalar(select(GitHubDeployment)) is None


def test_github_integration_and_deployment_data_are_tenant_scoped(client, monkeypatch):
    service, integration = _create_integration(client, monkeypatch)
    deployment_body = json.dumps(_deployment_payload(), separators=(",", ":")).encode()
    client.post(
        integration["webhook_path"],
        content=deployment_body,
        headers=_signed_headers(
            integration["webhook_secret"], deployment_body, "tenant-delivery", "deployment"
        ),
    )
    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Tenant Two", "slug": "tenant-two"},
    ).json()
    client.headers["X-API-Key"] = provisioned["api_key"]["key"]
    assert client.get("/api/v1/github-integrations").json() == []
    assert client.get("/api/v1/deployments").json() == []
    assert client.get(f"/api/v1/deployments/{integration['id']}").status_code == 404
    assert client.get(f"/api/v1/services/{service['id']}").status_code == 404


def test_github_integration_requires_deployment_manage_scope(client):
    key = client.post(
        "/api/v1/api-keys",
        json={"name": "Monitoring read only", "scopes": ["monitor:read"]},
    ).json()
    denied = client.post(
        "/api/v1/github-integrations",
        headers={"X-API-Key": key["key"]},
        json={"service_id": "missing-service", "repository": "Legionaka/ognivar"},
    )
    assert denied.status_code == 403


def test_github_deployment_payload_validation_and_disabled_integration(client, monkeypatch):
    _, integration = _create_integration(client, monkeypatch)
    bad_repo_body = json.dumps(
        {"repository": {"full_name": "invalid"}, "deployment": {"id": 1}}
    ).encode()
    bad_headers = _signed_headers(
        integration["webhook_secret"], bad_repo_body, "bad-payload", "deployment"
    )
    bad = client.post(integration["webhook_path"], content=bad_repo_body, headers=bad_headers)
    assert bad.status_code == 400

    disabled = client.delete(f"/api/v1/github-integrations/{integration['id']}")
    assert disabled.status_code == 204
    secret = derive_github_webhook_secret(integration["id"])
    payload = json.dumps(_deployment_payload(), separators=(",", ":")).encode()
    response = client.post(
        integration["webhook_path"],
        content=payload,
        headers=_signed_headers(secret, payload, "disabled-integration", "deployment"),
    )
    assert response.status_code == 404



def test_deployment_webhook_correlates_to_existing_incident_and_detail_apis(
    client, session_factory, monkeypatch
):
    service, integration = _create_integration(client, monkeypatch)
    now = datetime.now(UTC)
    with session_factory() as session:
        incident = Incident(
            organization_id="test-default-organization",
            service_id=service["id"],
            status="open",
            failure_count=2,
            started_at=now - timedelta(minutes=5),
            last_failure_at=now - timedelta(minutes=1),
            created_at=now - timedelta(minutes=5),
            updated_at=now - timedelta(minutes=1),
        )
        session.add(incident)
        session.commit()
        incident_id = incident.id

    payload = _deployment_payload("failure")
    payload["deployment"]["created_at"] = (now - timedelta(minutes=3)).isoformat()
    payload["deployment"]["updated_at"] = (now - timedelta(minutes=1)).isoformat()
    body = json.dumps(payload, separators=(",", ":")).encode()
    headers = _signed_headers(
        integration["webhook_secret"], body, "incident-correlation-delivery", "deployment_status"
    )
    accepted = client.post(integration["webhook_path"], content=body, headers=headers)
    assert accepted.status_code == 202
    assert accepted.json()["accepted"] is True

    incident_detail = client.get(f"/api/v1/incidents/{incident_id}")
    assert incident_detail.status_code == 200
    assert len(incident_detail.json()["deployments"]) == 1
    linked_deployment = incident_detail.json()["deployments"][0]
    assert linked_deployment["correlation_type"] == "during"
    assert linked_deployment["deployment"]["state"] == "failure"

    deployment_id = linked_deployment["deployment"]["id"]
    deployment_detail = client.get(f"/api/v1/deployments/{deployment_id}")
    assert deployment_detail.status_code == 200
    assert len(deployment_detail.json()["incidents"]) == 1
    assert deployment_detail.json()["incidents"][0]["incident"]["id"] == incident_id

    duplicate = client.post(integration["webhook_path"], content=body, headers=headers)
    assert duplicate.status_code == 202
    assert duplicate.json()["duplicate"] is True
    with session_factory() as session:
        links = list(session.scalars(select(IncidentDeployment)))
        assert len(links) == 1
        stored_incident = session.get(Incident, incident_id)
        assert [event.event_type for event in stored_incident.events].count(
            "deployment_correlated"
        ) == 1
