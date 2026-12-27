from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import AuditEvent, ServiceCheck


def _create_service(client, name="SLO API service"):
    response = client.post(
        "/api/v1/services",
        json={"name": name, "url": "https://example.com/health"},
    )
    assert response.status_code == 201
    return response.json()


def _create_availability_slo(client, service_id, name="Availability"):
    response = client.post(
        f"/api/v1/services/{service_id}/slos",
        json={
            "name": name,
            "indicator_type": "availability",
            "target_percentage": 99.9,
            "window_days": 7,
        },
    )
    return response


def test_slo_crud_and_audit_events_are_scoped_to_service(client, session_factory):
    service = _create_service(client)
    service_id = service["id"]

    created = _create_availability_slo(client, service_id)
    assert created.status_code == 201
    objective = created.json()
    assert objective["service_id"] == service_id
    assert objective["indicator_type"] == "availability"
    assert objective["latency_threshold_ms"] is None

    listed = client.get(f"/api/v1/services/{service_id}/slos")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [objective["id"]]

    fetched = client.get(f"/api/v1/services/{service_id}/slos/{objective['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["name"] == "Availability"

    updated = client.patch(
        f"/api/v1/services/{service_id}/slos/{objective['id']}",
        json={"name": "Availability objective", "target_percentage": 99.95},
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Availability objective"
    assert updated.json()["target_percentage"] == "99.95000"

    with session_factory() as session:
        actions = list(
            session.scalars(
                select(AuditEvent.action).where(
                    AuditEvent.target_id == objective["id"],
                    AuditEvent.target_type == "service_level_objective",
                )
            )
        )
    assert set(actions) == {"slo.created", "slo.updated"}
    assert len(actions) == 2

    deleted = client.delete(f"/api/v1/services/{service_id}/slos/{objective['id']}")
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/services/{service_id}/slos/{objective['id']}").status_code == 404


def test_slo_create_validates_indicator_threshold_and_duplicate_name(client):
    service_id = _create_service(client)["id"]
    base = {
        "name": "Latency",
        "indicator_type": "latency",
        "target_percentage": 99.0,
        "window_days": 30,
    }
    assert _create_availability_slo(client, service_id).status_code == 201
    assert _create_availability_slo(client, service_id).status_code == 409
    assert (
        client.post(
            f"/api/v1/services/{service_id}/slos",
            json=base,
        ).status_code
        == 422
    )
    valid = client.post(
        f"/api/v1/services/{service_id}/slos",
        json={**base, "latency_threshold_ms": 250},
    )
    assert valid.status_code == 201
    assert valid.json()["latency_threshold_ms"] == 250


def test_slo_patch_requires_paired_indicator_and_threshold_fields(client):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    path = f"/api/v1/services/{service_id}/slos/{objective['id']}"

    assert client.patch(path, json={}).status_code == 422
    assert client.patch(path, json={"latency_threshold_ms": 100}).status_code == 422
    assert client.patch(path, json={"indicator_type": "latency"}).status_code == 422

    changed = client.patch(
        path,
        json={"indicator_type": "latency", "latency_threshold_ms": 100},
    )
    assert changed.status_code == 200
    assert changed.json()["indicator_type"] == "latency"
    assert changed.json()["latency_threshold_ms"] == 100

    reverted = client.patch(
        path,
        json={"indicator_type": "availability", "latency_threshold_ms": None},
    )
    assert reverted.status_code == 200
    assert reverted.json()["indicator_type"] == "availability"
    assert reverted.json()["latency_threshold_ms"] is None


def test_sli_endpoint_returns_insufficient_data_then_calculated_result(client, session_factory):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    path = f"/api/v1/services/{service_id}/slos/{objective['id']}/sli"

    empty = client.get(path)
    assert empty.status_code == 200
    assert empty.json()["status"] == "insufficient_data"
    assert empty.json()["sli_percentage"] is None
    assert empty.json()["meets_target"] is None

    now = datetime.now(UTC)
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status="up",
                    latency_ms=20.0,
                    created_at=now - timedelta(minutes=2),
                ),
                ServiceCheck(
                    service_id=service_id,
                    status="down",
                    latency_ms=None,
                    created_at=now - timedelta(minutes=1),
                ),
            ]
        )
        session.commit()

    calculated = client.get(path)
    assert calculated.status_code == 200
    assert calculated.json()["status"] == "calculated"
    assert calculated.json()["total_checks"] == 2
    assert calculated.json()["good_checks"] == 1
    assert calculated.json()["sli_percentage"] == "50.00000"
    assert calculated.json()["meets_target"] is False


def test_sli_endpoint_applies_latency_threshold_and_rejects_disabled_slo(client, session_factory):
    service_id = _create_service(client)["id"]
    created = client.post(
        f"/api/v1/services/{service_id}/slos",
        json={
            "name": "Latency",
            "indicator_type": "latency",
            "target_percentage": 99.0,
            "window_days": 7,
            "latency_threshold_ms": 100,
        },
    )
    assert created.status_code == 201
    objective = created.json()
    now = datetime.now(UTC)
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status="up",
                    latency_ms=100.0,
                    created_at=now - timedelta(minutes=2),
                ),
                ServiceCheck(
                    service_id=service_id,
                    status="up",
                    latency_ms=100.1,
                    created_at=now - timedelta(minutes=1),
                ),
            ]
        )
        session.commit()

    path = f"/api/v1/services/{service_id}/slos/{objective['id']}/sli"
    result = client.get(path)
    assert result.status_code == 200
    assert result.json()["good_checks"] == 1
    assert result.json()["sli_percentage"] == "50.00000"

    disabled = client.patch(
        f"/api/v1/services/{service_id}/slos/{objective['id']}",
        json={"is_enabled": False},
    )
    assert disabled.status_code == 200
    assert client.get(path).status_code == 409


def test_slo_routes_enforce_scopes(client):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    sli_path = f"/api/v1/services/{service_id}/slos/{objective['id']}/sli"
    read_key = client.post(
        "/api/v1/api-keys",
        json={"name": "SLO reader", "scopes": ["slos:read"]},
    ).json()
    write_key = client.post(
        "/api/v1/api-keys",
        json={"name": "SLO writer", "scopes": ["slos:write"]},
    ).json()

    assert (
        client.get(
            f"/api/v1/services/{service_id}/slos",
            headers={"X-API-Key": read_key["key"]},
        ).status_code
        == 200
    )
    assert (
        client.get(
            sli_path,
            headers={"X-API-Key": read_key["key"]},
        ).status_code
        == 200
    )
    assert (
        client.get(
            sli_path,
            headers={"X-API-Key": write_key["key"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/services/{service_id}/slos",
            headers={"X-API-Key": read_key["key"]},
            json={
                "name": "Denied",
                "indicator_type": "availability",
                "target_percentage": 99.0,
                "window_days": 7,
            },
        ).status_code
        == 403
    )
    assert (
        client.get(
            f"/api/v1/services/{service_id}/slos",
            headers={"X-API-Key": write_key["key"]},
        ).status_code
        == 403
    )


def test_slo_routes_do_not_expose_another_tenants_service(client):
    service = _create_service(client)
    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "SLO Tenant", "slug": "slo-tenant"},
    )
    assert provisioned.status_code == 201
    client.headers["X-API-Key"] = provisioned.json()["api_key"]["key"]

    assert client.get(f"/api/v1/services/{service['id']}/slos").status_code == 404
    assert _create_availability_slo(client, service["id"]).status_code == 404


def test_error_budget_endpoint_reports_insufficient_and_exhausted_budget(client, session_factory):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    path = f"/api/v1/services/{service_id}/slos/{objective['id']}/error-budget"

    empty = client.get(path)
    assert empty.status_code == 200
    assert empty.json()["status"] == "insufficient_data"
    assert empty.json()["allowed_bad_checks"] is None
    assert empty.json()["budget_remaining_percentage"] is None

    now = datetime.now(UTC)
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status="up",
                    latency_ms=20.0,
                    created_at=now - timedelta(minutes=2),
                ),
                ServiceCheck(
                    service_id=service_id,
                    status="down",
                    latency_ms=None,
                    created_at=now - timedelta(minutes=1),
                ),
            ]
        )
        session.commit()

    result = client.get(path)
    assert result.status_code == 200
    payload = result.json()
    assert payload["status"] == "calculated"
    assert payload["total_checks"] == 2
    assert payload["bad_checks"] == 1
    assert payload["allowed_bad_checks"] == "0.00200"
    assert payload["remaining_bad_checks"] == "-0.99800"
    assert payload["budget_remaining_percentage"] == "-49900.00000"


def test_burn_rate_endpoint_returns_default_windows_and_probe_rates(client, session_factory):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    path = f"/api/v1/services/{service_id}/slos/{objective['id']}/burn-rate"

    empty = client.get(path)
    assert empty.status_code == 200
    assert len(empty.json()["windows"]) == 4
    assert all(window["status"] == "insufficient_data" for window in empty.json()["windows"])

    now = datetime.now(UTC)
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status="up",
                    latency_ms=20.0,
                    created_at=now - timedelta(minutes=2),
                ),
                ServiceCheck(
                    service_id=service_id,
                    status="down",
                    latency_ms=None,
                    created_at=now - timedelta(minutes=1),
                ),
            ]
        )
        session.commit()

    result = client.get(path)
    assert result.status_code == 200
    payload = result.json()
    assert payload["objective_id"] == objective["id"]
    assert [window["window_seconds"] for window in payload["windows"]] == [
        3600,
        21600,
        86400,
        259200,
    ]
    assert payload["windows"][0]["total_checks"] == 2
    assert payload["windows"][0]["error_rate_percentage"] == "50.00000"
    assert payload["windows"][0]["burn_rate"] == "500.00000"


def test_slo_reporting_routes_require_read_scope(client):
    service_id = _create_service(client)["id"]
    objective = _create_availability_slo(client, service_id).json()
    paths = [
        f"/api/v1/services/{service_id}/slos/{objective['id']}/error-budget",
        f"/api/v1/services/{service_id}/slos/{objective['id']}/burn-rate",
    ]
    write_key = client.post(
        "/api/v1/api-keys",
        json={"name": "SLO reporting writer", "scopes": ["slos:write"]},
    ).json()

    for path in paths:
        assert client.get(path).status_code == 200
        assert client.get(path, headers={"X-API-Key": write_key["key"]}).status_code == 403


def test_slo_reporting_routes_hide_cross_tenant_objectives(client):
    service = _create_service(client)
    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Reporting Tenant", "slug": "reporting-tenant"},
    )
    assert provisioned.status_code == 201
    client.headers["X-API-Key"] = provisioned.json()["api_key"]["key"]

    for suffix in ("error-budget", "burn-rate"):
        path = f"/api/v1/services/{service['id']}/slos/not-owned/{suffix}"
        assert client.get(path).status_code == 404
