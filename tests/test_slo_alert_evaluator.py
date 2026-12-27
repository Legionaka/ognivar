from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import select

from app.models import (
    NotificationDelivery,
    Service,
    ServiceCheck,
    ServiceLevelObjective,
    SLOAlertEvent,
    SLOAlertPolicy,
    SLOAlertState,
    WebhookEndpoint,
)
from app.slo_alerts import evaluate_due_slo_alerts

ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _create_policy(session_factory):
    with session_factory() as session:
        service = Service(
            id="slo-alert-evaluator-service",
            organization_id=ORGANIZATION_ID,
            name="SLO alert evaluator",
            url="https://example.com/health",
            next_check_at=NOW,
            created_at=NOW,
            updated_at=NOW,
        )
        objective = ServiceLevelObjective(
            id="slo-alert-evaluator-objective",
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            name="Availability objective",
            indicator_type="availability",
            target_percentage=Decimal("90.00000"),
            window_days=7,
            latency_threshold_ms=None,
            is_enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        policy = SLOAlertPolicy(
            id="slo-alert-evaluator-policy",
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            slo_id=objective.id,
            name="Fast burn",
            severity="warning",
            short_window_seconds=300,
            long_window_seconds=3600,
            short_burn_rate_threshold=Decimal("5.0000"),
            long_burn_rate_threshold=Decimal("5.0000"),
            is_enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add_all([service, objective, policy])
        session.commit()
        return policy.id, objective.id, service.id


def _add_checks(session_factory, service_id, rows):
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status=status,
                    latency_ms=None,
                    created_at=created_at,
                )
                for status, created_at in rows
            ]
        )
        session.commit()


def _read_state(session_factory, policy_id):
    with session_factory() as session:
        return session.scalar(select(SLOAlertState).where(SLOAlertState.policy_id == policy_id))


def _read_events(session_factory, policy_id):
    with session_factory() as session:
        state = session.scalar(select(SLOAlertState).where(SLOAlertState.policy_id == policy_id))
        if state is None:
            return []
        return list(
            session.scalars(
                select(SLOAlertEvent)
                .where(SLOAlertEvent.alert_state_id == state.id)
                .order_by(SLOAlertEvent.transition_number)
            )
        )


def _failing_checks():
    return [("down", NOW - timedelta(seconds=20 + index)) for index in range(4)]


def test_due_policy_fires_once_when_both_burn_rate_thresholds_are_met(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())

    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1
    state = _read_state(session_factory, policy_id)
    events = _read_events(session_factory, policy_id)

    assert state.status == "firing"
    assert state.short_burn_rate == Decimal("10.00000")
    assert state.long_burn_rate == Decimal("10.00000")
    assert state.transition_count == 1
    assert [event.event_type for event in events] == ["firing"]
    assert events[0].details["reason"] == "burn_rate_thresholds_exceeded"

    # Re-evaluation with the same sustained breach updates metrics, not transitions.
    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=61),
        )
        == 1
    )
    assert [event.event_type for event in _read_events(session_factory, policy_id)] == ["firing"]


def test_alert_resolves_after_both_windows_fall_below_threshold(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    _add_checks(
        session_factory,
        service_id,
        [("up", NOW + timedelta(seconds=index)) for index in range(60)],
    )
    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=61),
        )
        == 1
    )

    state = _read_state(session_factory, policy_id)
    events = _read_events(session_factory, policy_id)
    assert state.status == "normal"
    assert state.resolved_at.replace(tzinfo=UTC) == NOW + timedelta(seconds=61)
    assert [event.event_type for event in events] == ["firing", "resolved"]
    assert events[-1].details["reason"] == "burn_rate_thresholds_cleared"


def test_insufficient_short_window_data_does_not_resolve_a_firing_alert(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(minutes=10),
        )
        == 1
    )
    state = _read_state(session_factory, policy_id)
    assert state.status == "firing"
    assert state.short_burn_rate is None
    assert [event.event_type for event in _read_events(session_factory, policy_id)] == ["firing"]


def test_disabling_policy_resolves_an_active_alert_with_a_reason(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    with session_factory() as session:
        policy = session.get(SLOAlertPolicy, policy_id)
        policy.is_enabled = False
        session.commit()

    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=61),
        )
        == 1
    )
    state = _read_state(session_factory, policy_id)
    events = _read_events(session_factory, policy_id)
    assert state.status == "normal"
    assert events[-1].event_type == "resolved"
    assert events[-1].details["reason"] == "policy_disabled"


def test_disabling_slo_resolves_an_active_alert(session_factory):
    policy_id, objective_id, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    with session_factory() as session:
        objective = session.get(ServiceLevelObjective, objective_id)
        objective.is_enabled = False
        session.commit()

    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=61),
        )
        == 1
    )
    state = _read_state(session_factory, policy_id)
    events = _read_events(session_factory, policy_id)
    assert state.status == "normal"
    assert events[-1].event_type == "resolved"
    assert events[-1].details["reason"] == "slo_disabled"


def test_non_due_and_zero_sized_batches_do_not_evaluate(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=30),
        )
        == 0
    )
    assert evaluate_due_slo_alerts(session_factory, batch_size=0, now=NOW) == 0
    assert len(_read_events(session_factory, policy_id)) == 1


def test_firing_and_resolution_transitions_enqueue_slo_webhooks(session_factory):
    policy_id, _, service_id = _create_policy(session_factory)
    with session_factory() as session:
        endpoint = WebhookEndpoint(
            organization_id=ORGANIZATION_ID,
            name="SLO lifecycle receiver",
            url="https://hooks.example.com/slo",
            event_types=["slo.alert.firing", "slo.alert.resolved"],
            enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add(endpoint)
        session.commit()
        endpoint_id = endpoint.id

    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1

    with session_factory() as session:
        deliveries = list(
            session.scalars(
                select(NotificationDelivery).where(NotificationDelivery.endpoint_id == endpoint_id)
            )
        )
        assert len(deliveries) == 1
        assert deliveries[0].incident_id is None
        assert deliveries[0].slo_alert_event_id is not None
        assert deliveries[0].event_type == "slo.alert.firing"
        assert deliveries[0].idempotency_key.startswith("slo-alert:")
        assert deliveries[0].payload["slo_alert"]["policy_id"] == policy_id
        assert deliveries[0].payload["slo_alert"]["service_name"] == "SLO alert evaluator"

    _add_checks(
        session_factory,
        service_id,
        [("up", NOW + timedelta(seconds=index)) for index in range(60)],
    )
    assert (
        evaluate_due_slo_alerts(
            session_factory,
            now=NOW + timedelta(seconds=61),
        )
        == 1
    )

    with session_factory() as session:
        deliveries = list(
            session.scalars(
                select(NotificationDelivery)
                .where(NotificationDelivery.endpoint_id == endpoint_id)
                .order_by(NotificationDelivery.created_at, NotificationDelivery.id)
            )
        )
        assert [delivery.event_type for delivery in deliveries] == [
            "slo.alert.firing",
            "slo.alert.resolved",
        ]
        assert len({delivery.idempotency_key for delivery in deliveries}) == 2


def test_slo_delivery_history_is_paginated_filtered_and_tenant_scoped(client, session_factory):
    path = "/api/v1/slo-notification-deliveries"
    policy_id, _, service_id = _create_policy(session_factory)
    with session_factory() as session:
        endpoint = WebhookEndpoint(
            organization_id=ORGANIZATION_ID,
            name="History receiver",
            url="https://hooks.example.com/history",
            event_types=["slo.alert.firing", "slo.alert.resolved"],
            enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add(endpoint)
        session.commit()
        endpoint_id = endpoint.id
    _add_checks(session_factory, service_id, _failing_checks())
    assert evaluate_due_slo_alerts(session_factory, now=NOW) == 1
    _add_checks(
        session_factory, service_id, [("up", NOW + timedelta(seconds=i)) for i in range(60)]
    )
    assert evaluate_due_slo_alerts(session_factory, now=NOW + timedelta(seconds=61)) == 1

    page = client.get(path, params={"limit": 1, "offset": 0})
    assert page.status_code == 200
    body = page.json()
    assert body["total"] == 2
    assert body["items"][0]["event_type"] == "slo.alert.resolved"
    assert "payload" not in body["items"][0]
    assert "signing_secret" not in body["items"][0]
    second = client.get(path, params={"limit": 1, "offset": 1}).json()
    assert second["items"][0]["event_type"] == "slo.alert.firing"
    assert second["items"][0]["id"] != body["items"][0]["id"]
    assert client.get(path, params={"event_type": "slo.alert.firing"}).json()["total"] == 1
    assert client.get(path, params={"status": "dead"}).json()["total"] == 0
    assert client.get(path, params={"endpoint_id": endpoint_id}).json()["total"] == 2
    assert client.get(path, params={"endpoint_id": "missing"}).json()["total"] == 0
    assert client.get(path, params={"limit": 0}).status_code == 422
    assert client.get(path, params={"offset": -1}).status_code == 422
    assert client.get(path, params={"event_type": "incident.opened"}).status_code == 422

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "History Tenant", "slug": "history-tenant"},
    ).json()
    headers = {"X-API-Key": tenant["api_key"]["key"]}
    assert client.get(path, headers=headers).json()["total"] == 0
    assert client.get(path, headers=headers, params={"endpoint_id": endpoint_id}).json()["total"] == 0
    assert policy_id
