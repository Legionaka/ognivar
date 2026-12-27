from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import select

from app.models import AuditEvent, SLOAlertEvent, SLOAlertPolicy, SLOAlertState


def _create_service(client, name="Alert policy service"):
    response = client.post(
        "/api/v1/services",
        json={"name": name, "url": "https://example.com/health"},
    )
    assert response.status_code == 201
    return response.json()


def _create_slo(client, service_id, *, name="Availability", window_days=7):
    response = client.post(
        f"/api/v1/services/{service_id}/slos",
        json={
            "name": name,
            "indicator_type": "availability",
            "target_percentage": 99.9,
            "window_days": window_days,
        },
    )
    assert response.status_code == 201
    return response.json()


def _policy_payload(**overrides):
    payload = {
        "name": "Fast burn warning",
        "severity": "warning",
        "short_window_seconds": 300,
        "long_window_seconds": 3600,
        "short_burn_rate_threshold": 14.4,
        "long_burn_rate_threshold": 6.0,
    }
    payload.update(overrides)
    return payload


def _policy_path(service_id, slo_id, policy_id=None):
    path = f"/api/v1/services/{service_id}/slos/{slo_id}/alert-policies"
    return f"{path}/{policy_id}" if policy_id else path


def test_slo_alert_policy_crud_is_tenant_scoped_and_audited(client, session_factory):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    collection_path = _policy_path(service_id, objective["id"])

    created = client.post(collection_path, json=_policy_payload())
    assert created.status_code == 201
    policy = created.json()
    assert policy["service_id"] == service_id
    assert policy["slo_id"] == objective["id"]
    assert policy["name"] == "Fast burn warning"
    assert policy["severity"] == "warning"
    assert policy["short_burn_rate_threshold"] == "14.4000"
    assert policy["long_burn_rate_threshold"] == "6.0000"
    assert policy["is_enabled"] is True

    listed = client.get(collection_path)
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [policy["id"]]

    detail_path = _policy_path(service_id, objective["id"], policy["id"])
    fetched = client.get(detail_path)
    assert fetched.status_code == 200
    assert fetched.json() == policy

    updated = client.patch(
        detail_path,
        json={
            "name": "Critical burn",
            "severity": "critical",
            "short_burn_rate_threshold": 20.25,
            "is_enabled": False,
        },
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Critical burn"
    assert updated.json()["severity"] == "critical"
    assert updated.json()["short_burn_rate_threshold"] == "20.2500"
    assert updated.json()["long_burn_rate_threshold"] == "6.0000"
    assert updated.json()["is_enabled"] is False

    with session_factory() as session:
        actions = list(
            session.scalars(
                select(AuditEvent.action).where(
                    AuditEvent.target_id == policy["id"],
                    AuditEvent.target_type == "slo_alert_policy",
                )
            )
        )
    assert set(actions) == {
        "slo_alert_policy.created",
        "slo_alert_policy.updated",
    }

    deleted = client.delete(detail_path)
    assert deleted.status_code == 204
    assert client.get(detail_path).status_code == 404

    with session_factory() as session:
        actions = list(
            session.scalars(
                select(AuditEvent.action).where(
                    AuditEvent.target_id == policy["id"],
                    AuditEvent.target_type == "slo_alert_policy",
                )
            )
        )
    assert set(actions) == {
        "slo_alert_policy.created",
        "slo_alert_policy.updated",
        "slo_alert_policy.deleted",
    }


def test_slo_alert_policy_validation_and_duplicate_names(client):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    path = _policy_path(service_id, objective["id"])

    valid = client.post(path, json=_policy_payload())
    assert valid.status_code == 201
    assert client.post(path, json=_policy_payload()).status_code == 409

    invalid_payloads = [
        _policy_payload(severity="informational"),
        _policy_payload(short_window_seconds=0),
        _policy_payload(short_window_seconds=3600, long_window_seconds=3600),
        _policy_payload(long_window_seconds=604801),
        _policy_payload(short_burn_rate_threshold=0),
        _policy_payload(long_burn_rate_threshold=-1),
        _policy_payload(short_burn_rate_threshold="14.4"),
        _policy_payload(short_burn_rate_threshold=14.12345),
        _policy_payload(unexpected="field"),
    ]
    for payload in invalid_payloads:
        response = client.post(path, json=payload)
        assert response.status_code == 422, payload


def test_slo_alert_policy_patch_validates_effective_windows_and_rejects_empty_or_null(client):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    collection_path = _policy_path(service_id, objective["id"])
    created = client.post(collection_path, json=_policy_payload())
    policy_path = _policy_path(service_id, objective["id"], created.json()["id"])

    assert client.patch(policy_path, json={}).status_code == 422
    assert client.patch(policy_path, json={"severity": None}).status_code == 422
    assert client.patch(policy_path, json={"short_window_seconds": 3600}).status_code == 422
    assert client.patch(policy_path, json={"long_window_seconds": 604801}).status_code == 422

    changed = client.patch(policy_path, json={"long_window_seconds": 7200})
    assert changed.status_code == 200
    assert changed.json()["short_window_seconds"] == 300
    assert changed.json()["long_window_seconds"] == 7200


def test_slo_cannot_shrink_below_attached_alert_policy_window(client):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id, window_days=30)
    collection_path = _policy_path(service_id, objective["id"])
    created = client.post(
        collection_path,
        json=_policy_payload(
            short_window_seconds=86_400,
            long_window_seconds=20 * 86_400,
        ),
    )
    assert created.status_code == 201

    shrink = client.patch(
        f"/api/v1/services/{service_id}/slos/{objective['id']}",
        json={"window_days": 7},
    )
    assert shrink.status_code == 409
    current = client.get(f"/api/v1/services/{service_id}/slos/{objective['id']}")
    assert current.status_code == 200
    assert current.json()["window_days"] == 30


def test_slo_alert_policy_routes_enforce_read_and_write_scopes(client):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    path = _policy_path(service_id, objective["id"])
    policy = client.post(path, json=_policy_payload()).json()
    detail_path = _policy_path(service_id, objective["id"], policy["id"])

    read_key = client.post(
        "/api/v1/api-keys",
        json={"name": "Alert policy reader", "scopes": ["slos:read"]},
    ).json()
    write_key = client.post(
        "/api/v1/api-keys",
        json={"name": "Alert policy writer", "scopes": ["slos:write"]},
    ).json()

    assert client.get(path, headers={"X-API-Key": read_key["key"]}).status_code == 200
    assert (
        client.get(
            detail_path,
            headers={"X-API-Key": read_key["key"]},
        ).status_code
        == 200
    )
    assert client.get(path, headers={"X-API-Key": write_key["key"]}).status_code == 403
    assert (
        client.post(
            path,
            headers={"X-API-Key": read_key["key"]},
            json=_policy_payload(name="Denied policy"),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            detail_path,
            headers={"X-API-Key": read_key["key"]},
            json={"is_enabled": False},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            detail_path,
            headers={"X-API-Key": read_key["key"]},
        ).status_code
        == 403
    )
    writer_created = client.post(
        path,
        headers={"X-API-Key": write_key["key"]},
        json=_policy_payload(name="Writer policy"),
    )
    assert writer_created.status_code == 201
    writer_policy_path = _policy_path(
        service_id,
        objective["id"],
        writer_created.json()["id"],
    )
    assert (
        client.get(
            writer_policy_path,
            headers={"X-API-Key": write_key["key"]},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            writer_policy_path,
            headers={"X-API-Key": write_key["key"]},
            json={"severity": "critical"},
        ).status_code
        == 200
    )
    assert (
        client.delete(
            writer_policy_path,
            headers={"X-API-Key": write_key["key"]},
        ).status_code
        == 204
    )


def test_slo_alert_policy_routes_hide_other_tenants_and_mismatched_parents(client):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    path = _policy_path(service_id, objective["id"])
    created = client.post(path, json=_policy_payload()).json()
    policy_path = _policy_path(service_id, objective["id"], created["id"])

    other_service_id = _create_service(client, name="Different service")["id"]
    assert client.get(_policy_path(other_service_id, objective["id"])).status_code == 404
    assert client.get(_policy_path(service_id, objective["id"], "not-a-policy")).status_code == 404

    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Alert Policy Tenant", "slug": "alert-policy-tenant"},
    )
    assert provisioned.status_code == 201
    client.headers["X-API-Key"] = provisioned.json()["api_key"]["key"]

    assert client.get(path).status_code == 404
    assert client.get(policy_path).status_code == 404
    assert client.patch(policy_path, json={"is_enabled": False}).status_code == 404
    assert client.delete(policy_path).status_code == 404



def _alert_state_path(service_id, slo_id, policy_id):
    return f"{_policy_path(service_id, slo_id, policy_id)}/state"


def _alert_events_path(service_id, slo_id, policy_id):
    return f"{_policy_path(service_id, slo_id, policy_id)}/events"


def _persist_alert_history(session_factory, policy_id, *, event_count=5):
    now = datetime.now(UTC)
    with session_factory() as session:
        policy = session.get(SLOAlertPolicy, policy_id)
        assert policy is not None
        state = SLOAlertState(
            policy_id=policy.id,
            status="firing",
            short_burn_rate=Decimal("12.50000"),
            long_burn_rate=Decimal("7.25000"),
            short_total_checks=12,
            long_total_checks=24,
            last_evaluated_at=now,
            next_evaluation_at=now + timedelta(seconds=60),
            fired_at=now,
            resolved_at=None,
            transition_count=event_count,
            created_at=now,
            updated_at=now,
        )
        session.add(state)
        session.flush()
        session.add_all(
            [
                SLOAlertEvent(
                    alert_state_id=state.id,
                    transition_number=number,
                    event_type="firing" if number % 2 else "resolved",
                    details={"sequence": number, "policy_id": policy_id},
                    created_at=now + timedelta(seconds=number),
                )
                for number in range(1, event_count + 1)
            ]
        )
        session.commit()
        return state.id


def test_slo_alert_state_and_transition_history_are_readable_and_paginated(
    client,
    session_factory,
):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    policy = client.post(
        _policy_path(service_id, objective["id"]),
        json=_policy_payload(),
    ).json()
    state_path = _alert_state_path(service_id, objective["id"], policy["id"])
    events_path = _alert_events_path(service_id, objective["id"], policy["id"])

    # The evaluator creates the state on its first run; before that, the state
    # resource is not yet available and its transition collection is empty.
    assert client.get(state_path).status_code == 404
    empty_history = client.get(events_path)
    assert empty_history.status_code == 200
    assert empty_history.json() == {
        "items": [],
        "total": 0,
        "limit": 50,
        "offset": 0,
    }

    _persist_alert_history(session_factory, policy["id"], event_count=5)

    state_response = client.get(state_path)
    assert state_response.status_code == 200
    state = state_response.json()
    assert state["policy_id"] == policy["id"]
    assert state["status"] == "firing"
    assert state["short_burn_rate"] == "12.50000"
    assert state["long_burn_rate"] == "7.25000"
    assert state["short_total_checks"] == 12
    assert state["long_total_checks"] == 24
    assert state["transition_count"] == 5
    assert state["fired_at"] is not None

    first_page = client.get(events_path, params={"limit": 2, "offset": 1})
    assert first_page.status_code == 200
    page = first_page.json()
    assert page["total"] == 5
    assert page["limit"] == 2
    assert page["offset"] == 1
    assert [item["transition_number"] for item in page["items"]] == [4, 3]
    assert [item["details"]["sequence"] for item in page["items"]] == [4, 3]
    assert [item["event_type"] for item in page["items"]] == ["resolved", "firing"]

    final_page = client.get(events_path, params={"limit": 2, "offset": 4})
    assert [item["transition_number"] for item in final_page.json()["items"]] == [1]


def test_slo_alert_state_and_history_enforce_read_scope(client, session_factory):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    policy = client.post(
        _policy_path(service_id, objective["id"]),
        json=_policy_payload(),
    ).json()
    _persist_alert_history(session_factory, policy["id"])

    read_key = client.post(
        "/api/v1/api-keys",
        json={"name": "SLO alert history reader", "scopes": ["slos:read"]},
    ).json()
    write_key = client.post(
        "/api/v1/api-keys",
        json={"name": "SLO alert history writer", "scopes": ["slos:write"]},
    ).json()
    state_path = _alert_state_path(service_id, objective["id"], policy["id"])
    events_path = _alert_events_path(service_id, objective["id"], policy["id"])

    assert client.get(state_path, headers={"X-API-Key": read_key["key"]}).status_code == 200
    assert client.get(events_path, headers={"X-API-Key": read_key["key"]}).status_code == 200
    assert client.get(state_path, headers={"X-API-Key": write_key["key"]}).status_code == 403
    assert client.get(events_path, headers={"X-API-Key": write_key["key"]}).status_code == 403


def test_slo_alert_state_and_history_hide_other_tenants_and_validate_pagination(
    client,
    session_factory,
):
    service_id = _create_service(client)["id"]
    objective = _create_slo(client, service_id)
    policy = client.post(
        _policy_path(service_id, objective["id"]),
        json=_policy_payload(),
    ).json()
    _persist_alert_history(session_factory, policy["id"])

    state_path = _alert_state_path(service_id, objective["id"], policy["id"])
    events_path = _alert_events_path(service_id, objective["id"], policy["id"])
    assert client.get(events_path, params={"limit": 0}).status_code == 422
    assert client.get(events_path, params={"limit": 201}).status_code == 422
    assert client.get(events_path, params={"offset": -1}).status_code == 422

    other_service_id = _create_service(client, name="Other tenant-local service")["id"]
    assert (
        client.get(_alert_state_path(other_service_id, objective["id"], policy["id"])).status_code
        == 404
    )
    assert (
        client.get(_alert_events_path(other_service_id, objective["id"], policy["id"])).status_code
        == 404
    )

    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "SLO History Tenant", "slug": "slo-history-tenant"},
    )
    assert provisioned.status_code == 201
    tenant_headers = {"X-API-Key": provisioned.json()["api_key"]["key"]}
    assert client.get(state_path, headers=tenant_headers).status_code == 404
    assert client.get(events_path, headers=tenant_headers).status_code == 404
