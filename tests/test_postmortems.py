from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select

from app.models import (
    AuditEvent,
    Incident,
    IncidentPostmortem,
    OrganizationMembership,
    PostmortemAction,
    User,
)

DEFAULT_ORGANIZATION_ID = "test-default-organization"


def _create_incident(client, session_factory, *, incident_status="resolved"):
    service_response = client.post(
        "/api/v1/services",
        json={"name": "Postmortem test service", "url": "https://example.com/health"},
    )
    assert service_response.status_code == 201
    service_id = service_response.json()["id"]
    now = datetime.now(UTC)
    resolved_at = now if incident_status == "resolved" else None
    with session_factory() as session:
        incident = Incident(
            organization_id=DEFAULT_ORGANIZATION_ID,
            service_id=service_id,
            status=incident_status,
            failure_count=1,
            started_at=now - timedelta(minutes=10),
            last_failure_at=now - timedelta(minutes=1),
            resolved_at=resolved_at,
            created_at=now - timedelta(minutes=10),
            updated_at=now,
        )
        session.add(incident)
        session.commit()
        return incident.id, service_id


def _create_member(session_factory, *, organization_id=DEFAULT_ORGANIZATION_ID):
    user_id = str(uuid4())
    with session_factory() as session:
        session.add(
            User(
                id=user_id,
                email=f"{user_id}@example.test",
                display_name="Postmortem Assignee",
                password_hash="not-used-by-these-tests",
                created_at=datetime.now(UTC),
            )
        )
        session.add(
            OrganizationMembership(
                organization_id=organization_id,
                user_id=user_id,
                role="member",
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
        session.commit()
    return user_id


def _complete_postmortem(client, postmortem_id):
    response = client.patch(
        f"/api/v1/postmortems/{postmortem_id}",
        json={
            "summary": "The API returned errors for a short period.",
            "impact": "Some requests could not be completed.",
            "root_cause": "A configuration change was incompatible with the service.",
            "contributing_factors": "The change was not covered by an integration test.",
            "detection": "Automated health checks opened an incident.",
            "resolution": "The configuration was rolled back and health checks recovered.",
            "lessons_learned": "Add configuration validation to the release checks.",
        },
    )
    assert response.status_code == 200
    return response.json()


def test_postmortem_draft_publish_and_narrative_immutability(client, session_factory):
    incident_id, _ = _create_incident(client, session_factory)
    created = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "API availability incident"},
    )
    assert created.status_code == 201
    postmortem = created.json()
    assert postmortem["incident_id"] == incident_id
    assert postmortem["status"] == "draft"

    detail = client.get(f"/api/v1/postmortems/{postmortem['id']}")
    assert detail.status_code == 200
    assert detail.json()["incident"]["status"] == "resolved"
    assert detail.json()["actions"] == []

    incomplete = client.post(f"/api/v1/postmortems/{postmortem['id']}/publish")
    assert incomplete.status_code == 422
    assert set(incomplete.json()["detail"]["missing_fields"]) == {
        "summary",
        "impact",
        "root_cause",
        "detection",
        "resolution",
    }

    completed = _complete_postmortem(client, postmortem["id"])
    assert completed["status"] == "draft"
    published = client.post(f"/api/v1/postmortems/{postmortem['id']}/publish")
    assert published.status_code == 200
    assert published.json()["status"] == "published"
    assert published.json()["published_at"] is not None

    repeated = client.post(f"/api/v1/postmortems/{postmortem['id']}/publish")
    assert repeated.status_code == 200
    assert repeated.json()["published_at"] == published.json()["published_at"]

    immutable = client.patch(
        f"/api/v1/postmortems/{postmortem['id']}",
        json={"summary": "Changed after publication"},
    )
    assert immutable.status_code == 409

    with session_factory() as session:
        events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.target_id == postmortem["id"],
                    AuditEvent.action.in_(
                        {"postmortem.created", "postmortem.updated", "postmortem.published"}
                    ),
                )
            )
        )
        assert {event.action for event in events} == {
            "postmortem.created",
            "postmortem.updated",
            "postmortem.published",
        }
        assert sum(event.action == "postmortem.published" for event in events) == 1
        update_event = next(event for event in events if event.action == "postmortem.updated")
        assert "summary" in update_event.details["changed_fields"]
        assert "root_cause" in update_event.details["changed_fields"]
        assert all("summary" not in event.details for event in events)


def test_postmortem_requires_resolved_incident_and_is_unique(client, session_factory):
    open_incident_id, _ = _create_incident(client, session_factory, incident_status="open")
    rejected = client.post(
        f"/api/v1/incidents/{open_incident_id}/postmortem",
        json={"title": "Premature postmortem"},
    )
    assert rejected.status_code == 409

    incident_id, _ = _create_incident(client, session_factory)
    payload = {"title": "One postmortem"}
    first = client.post(f"/api/v1/incidents/{incident_id}/postmortem", json=payload)
    second = client.post(f"/api/v1/incidents/{incident_id}/postmortem", json=payload)
    assert first.status_code == 201
    assert second.status_code == 409

    with session_factory() as session:
        records = list(
            session.scalars(
                select(IncidentPostmortem).where(IncidentPostmortem.incident_id == incident_id)
            )
        )
        assert len(records) == 1


def test_postmortems_are_tenant_scoped_for_reads_and_writes(client, session_factory):
    incident_id, service_id = _create_incident(client, session_factory)
    created = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Tenant-owned postmortem"},
    )
    postmortem_id = created.json()["id"]

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Postmortem Tenant", "slug": "postmortem-tenant"},
    ).json()
    client.headers["X-API-Key"] = tenant["api_key"]["key"]

    assert client.get("/api/v1/postmortems").json() == []
    assert client.get(f"/api/v1/postmortems?service_id={service_id}").status_code == 404
    assert client.get(f"/api/v1/postmortems/{postmortem_id}").status_code == 404
    assert client.get(f"/api/v1/incidents/{incident_id}/postmortem").status_code == 404
    assert (
        client.patch(
            f"/api/v1/postmortems/{postmortem_id}",
            json={"title": "Cross-tenant edit"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/postmortems/{postmortem_id}/actions",
            json={"title": "Cross-tenant action"},
        ).status_code
        == 404
    )


def test_postmortem_action_assignment_completion_and_post_publish_updates(client, session_factory):
    incident_id, _ = _create_incident(client, session_factory)
    created = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Service outage"},
    )
    postmortem_id = created.json()["id"]
    member_id = _create_member(session_factory)
    due_at = (datetime.now(UTC) + timedelta(days=7)).isoformat()

    action_response = client.post(
        f"/api/v1/postmortems/{postmortem_id}/actions",
        json={
            "title": "Add a regression test",
            "description": "Cover this configuration failure.",
            "assignee_user_id": member_id,
            "due_at": due_at,
        },
    )
    assert action_response.status_code == 201
    action = action_response.json()
    assert action["organization_id"] == DEFAULT_ORGANIZATION_ID
    assert action["assignee_user_id"] == member_id
    assert action["status"] == "open"
    stored_due_at = datetime.fromisoformat(action["due_at"])
    if stored_due_at.tzinfo is None:
        stored_due_at = stored_due_at.replace(tzinfo=UTC)
    assert stored_due_at == datetime.fromisoformat(due_at)

    other_organization = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Different Action Tenant", "slug": "different-action-tenant"},
    ).json()["organization"]
    other_user = User(
        id="foreign-postmortem-user",
        email="foreign-postmortem-user@example.test",
        display_name="Foreign Tenant User",
        password_hash="not-used-by-these-tests",
        created_at=datetime.now(UTC),
    )
    with session_factory() as session:
        session.add(other_user)
        session.add(
            OrganizationMembership(
                organization_id=other_organization["id"],
                user_id=other_user.id,
                role="member",
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
            )
        )
        session.commit()

    invalid_assignee = client.patch(
        f"/api/v1/postmortems/{postmortem_id}/actions/{action['id']}",
        json={"assignee_user_id": other_user.id},
    )
    assert invalid_assignee.status_code == 404

    completed = client.patch(
        f"/api/v1/postmortems/{postmortem_id}/actions/{action['id']}",
        json={"status": "completed"},
    )
    assert completed.status_code == 200
    assert completed.json()["completed_at"] is not None

    reopened = client.patch(
        f"/api/v1/postmortems/{postmortem_id}/actions/{action['id']}",
        json={"status": "in_progress"},
    )
    assert reopened.status_code == 200
    assert reopened.json()["completed_at"] is None
    assert reopened.json()["completed_by_user_id"] is None

    _complete_postmortem(client, postmortem_id)
    published = client.post(f"/api/v1/postmortems/{postmortem_id}/publish")
    assert published.status_code == 200

    after_publish = client.patch(
        f"/api/v1/postmortems/{postmortem_id}/actions/{action['id']}",
        json={"status": "completed", "description": "Verified in the follow-up release."},
    )
    assert after_publish.status_code == 200
    assert after_publish.json()["status"] == "completed"
    assert after_publish.json()["completed_at"] is not None

    with session_factory() as session:
        stored = session.get(PostmortemAction, action["id"])
        assert stored is not None
        assert stored.status == "completed"
        events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.target_id == action["id"],
                    AuditEvent.action.in_(
                        {"postmortem.action_created", "postmortem.action_updated"}
                    ),
                )
            )
        )
        assert len(events) == 4
        assert all("description" not in event.details for event in events)
        transition_events = [event for event in events if "status" in event.details]
        assert [
            (event.details["previous_status"], event.details["status"])
            for event in transition_events
        ] == [
            ("open", "completed"),
            ("completed", "in_progress"),
            ("in_progress", "completed"),
        ]


def test_postmortem_read_permission_does_not_allow_mutation(client, session_factory):
    incident_id, _ = _create_incident(client, session_factory)
    postmortem = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Read-only action test"},
    ).json()
    action = client.post(
        f"/api/v1/postmortems/{postmortem['id']}/actions",
        json={"title": "A protected action"},
    ).json()
    key = client.post(
        "/api/v1/api-keys",
        json={"name": "Postmortem reader", "scopes": ["monitor:read"]},
    ).json()
    client.headers["X-API-Key"] = key["key"]

    assert client.get("/api/v1/postmortems").status_code == 200
    denied = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Should be denied"},
    )
    assert denied.status_code == 403
    denied_action_update = client.patch(
        f"/api/v1/postmortems/{postmortem['id']}/actions/{action['id']}",
        json={"status": "completed"},
    )
    assert denied_action_update.status_code == 403


def test_postmortem_list_filters_by_status_and_service(client, session_factory):
    incident_id, service_id = _create_incident(client, session_factory)
    created = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Filterable postmortem"},
    )
    postmortem_id = created.json()["id"]

    default_list = client.get("/api/v1/postmortems")
    assert default_list.status_code == 200
    assert [item["id"] for item in default_list.json()] == [postmortem_id]
    assert len(client.get("/api/v1/postmortems?status=draft").json()) == 1
    assert client.get("/api/v1/postmortems?status=published").json() == []
    assert [
        item["id"] for item in client.get(f"/api/v1/postmortems?service_id={service_id}").json()
    ] == [postmortem_id]


def test_postmortem_requests_reject_unknown_fields(client, session_factory):
    incident_id, _ = _create_incident(client, session_factory)
    rejected_create = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Unknown field", "status": "published"},
    )
    assert rejected_create.status_code == 422

    created = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem",
        json={"title": "Strict request"},
    )
    postmortem_id = created.json()["id"]
    rejected_update = client.patch(
        f"/api/v1/postmortems/{postmortem_id}",
        json={"summary": "Draft text", "organization_id": "another-tenant"},
    )
    assert rejected_update.status_code == 422

    rejected_action_create = client.post(
        f"/api/v1/postmortems/{postmortem_id}/actions",
        json={"title": "Strict action", "completed_at": datetime.now(UTC).isoformat()},
    )
    assert rejected_action_create.status_code == 422

    action = client.post(
        f"/api/v1/postmortems/{postmortem_id}/actions",
        json={"title": "Accepted action"},
    ).json()
    rejected_action_update = client.patch(
        f"/api/v1/postmortems/{postmortem_id}/actions/{action['id']}",
        json={"completed_by_user_id": "forged-user"},
    )
    assert rejected_action_update.status_code == 422

    with session_factory() as session:
        events = list(
            session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action.in_({"postmortem.created", "postmortem.action_created"})
                )
            )
        )
    assert [event.action for event in events].count("postmortem.created") == 1
    assert [event.action for event in events].count("postmortem.action_created") == 1
