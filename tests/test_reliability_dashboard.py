from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import select

from app.models import (
    Incident,
    ServiceCheck,
    ServiceLevelObjective,
    SLOAlertPolicy,
    SLOAlertState,
)


def _create_service(client, name, *, enabled=True):
    response = client.post(
        "/api/v1/services",
        json={"name": name, "url": "https://example.com/health"},
    )
    assert response.status_code == 201
    service = response.json()
    if not enabled:
        paused = client.patch(
            f"/api/v1/services/{service['id']}", json={"monitor_enabled": False}
        )
        assert paused.status_code == 200
        service = paused.json()
    return service


def _create_slo(client, service_id, name, *, target=90.0, enabled=True, indicator="availability"):
    payload = {
        "name": name,
        "indicator_type": indicator,
        "target_percentage": target,
        "window_days": 7,
        "is_enabled": enabled,
    }
    if indicator == "latency":
        payload["latency_threshold_ms"] = 100
    response = client.post(f"/api/v1/services/{service_id}/slos", json=payload)
    assert response.status_code == 201
    return response.json()


def test_reliability_overview_returns_tenant_health_aggregates(client, session_factory):
    service_up = _create_service(client, "Overview up")
    service_down = _create_service(client, "Overview paused", enabled=False)
    service_unknown = _create_service(client, "Overview unknown")
    now = datetime.now(UTC)

    with session_factory() as session:
        up = session.get(type(session.get_bind().mapper_registry if False else None), None) if False else None
        from app.models import Service

        up_row = session.get(Service, service_up["id"])
        down_row = session.get(Service, service_down["id"])
        unknown_row = session.get(Service, service_unknown["id"])
        up_row.current_status = "up"
        down_row.current_status = "down"
        unknown_row.current_status = "unknown"

        session.add_all(
            [
                ServiceCheck(
                    service_id=service_up["id"],
                    status="up",
                    latency_ms=50,
                    created_at=now - timedelta(minutes=2),
                ),
                ServiceCheck(
                    service_id=service_up["id"],
                    status="down",
                    latency_ms=None,
                    created_at=now - timedelta(minutes=1),
                ),
            ]
        )
        session.commit()

    compliant = _create_slo(client, service_up["id"], "Compliant", target=50.0)
    breached = _create_slo(client, service_up["id"], "Breached", target=75.0)
    insufficient = _create_slo(client, service_unknown["id"], "Insufficient")
    disabled = _create_slo(client, service_up["id"], "Disabled", enabled=False)
    latency = _create_slo(
        client, service_up["id"], "Latency target", target=50.0, indicator="latency"
    )

    with session_factory() as session:
        session.add_all(
            [
                Incident(
                    id="overview-open-incident",
                    organization_id=service_up["organization_id"],
                    service_id=service_up["id"],
                    status="open",
                    failure_count=2,
                    started_at=now - timedelta(hours=3),
                    last_failure_at=now - timedelta(minutes=2),
                    created_at=now - timedelta(hours=3),
                    updated_at=now,
                ),
                Incident(
                    id="overview-ack-incident",
                    organization_id=service_down["organization_id"],
                    service_id=service_down["id"],
                    status="acknowledged",
                    failure_count=1,
                    started_at=now - timedelta(hours=2),
                    last_failure_at=now - timedelta(hours=2),
                    acknowledged_at=now - timedelta(hours=1),
                    created_at=now - timedelta(hours=2),
                    updated_at=now,
                ),
                Incident(
                    id="overview-resolved-incident",
                    organization_id=service_up["organization_id"],
                    service_id=service_unknown["id"],
                    status="resolved",
                    failure_count=1,
                    started_at=now - timedelta(days=1),
                    last_failure_at=now - timedelta(days=1),
                    resolved_at=now - timedelta(hours=1),
                    created_at=now - timedelta(days=1),
                    updated_at=now,
                ),
            ]
        )
        policy = SLOAlertPolicy(
            id="overview-alert-policy",
            organization_id=service_up["organization_id"],
            service_id=service_up["id"],
            slo_id=breached["id"],
            name="Overview alert",
            severity="warning",
            short_window_seconds=300,
            long_window_seconds=3600,
            short_burn_rate_threshold=Decimal("2.0000"),
            long_burn_rate_threshold=Decimal("2.0000"),
            is_enabled=True,
            created_at=now,
            updated_at=now,
        )
        session.add(policy)
        session.flush()
        session.add(
            SLOAlertState(
                id="overview-alert-state",
                policy_id=policy.id,
                status="firing",
                short_burn_rate=Decimal("3.00000"),
                long_burn_rate=Decimal("2.50000"),
                short_total_checks=2,
                long_total_checks=10,
                last_evaluated_at=now,
                next_evaluation_at=now + timedelta(minutes=1),
                fired_at=now,
                resolved_at=None,
                transition_count=1,
                created_at=now,
                updated_at=now,
            )
        )
        session.commit()

    response = client.get("/api/v1/reliability/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["services"] == {
        "total": 3,
        "enabled": 2,
        "disabled": 1,
        "up": 1,
        "down": 1,
        "unknown": 1,
    }
    assert payload["incidents"] == {
        "open": 1,
        "acknowledged": 1,
        "active_total": 2,
        "resolved_last_7_days": 1,
    }
    assert payload["slos"] == {
        "total": 5,
        "enabled": 4,
        "disabled": 1,
        "meeting_target": 2,
        "breaching_target": 1,
        "insufficient_data": 1,
    }
    assert payload["slo_alerts"] == {"firing": 1, "warning": 1, "critical": 0}
    assert [item["id"] for item in payload["active_incidents"]] == [
        "overview-open-incident",
        "overview-ack-incident",
    ]
    assert payload["active_incidents"][0]["service_name"] == "Overview up"
    assert payload["generated_at"]
    assert compliant["id"] != breached["id"] != insufficient["id"] != disabled["id"] != latency["id"]


def test_reliability_overview_empty_tenant_has_zero_counts(client):
    response = client.get("/api/v1/reliability/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["services"]["total"] == 0
    assert payload["incidents"]["active_total"] == 0
    assert payload["slos"]["total"] == 0
    assert payload["slo_alerts"] == {"firing": 0, "warning": 0, "critical": 0}
    assert payload["active_incidents"] == []


def test_reliability_overview_requires_both_monitor_and_slo_read_scopes(client):
    service_key = client.post(
        "/api/v1/api-keys", json={"name": "Overview service-only", "scopes": ["monitor:read"]}
    ).json()
    slo_key = client.post(
        "/api/v1/api-keys", json={"name": "Overview SLO-only", "scopes": ["slos:read"]}
    ).json()
    path = "/api/v1/reliability/overview"
    assert client.get(path, headers={"X-API-Key": service_key["key"]}).status_code == 403
    assert client.get(path, headers={"X-API-Key": slo_key["key"]}).status_code == 403
    assert client.get(path, headers={"X-API-Key": service_key["key"]}).json()["services"]["total"] == 0


def test_reliability_overview_is_tenant_scoped(client):
    service = _create_service(client, "Tenant A service")
    provisioned = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Dashboard Tenant", "slug": "dashboard-tenant"},
    )
    assert provisioned.status_code == 201
    response = client.get(
        "/api/v1/reliability/overview",
        headers={"X-API-Key": provisioned.json()["api_key"]["key"]},
    )
    assert response.status_code == 200
    assert response.json()["services"]["total"] == 0
    assert response.json()["incidents"]["active_total"] == 0
    assert service["id"]
