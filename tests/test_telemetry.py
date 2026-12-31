import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import func, select

from app.auth import ROLE_SCOPES
from app.models import (
    Service,
    TelemetryMetric,
    TelemetryPoint,
    TelemetrySeries,
)
from app.schemas import TelemetryPointCreate
from app.telemetry import _cursor_decode, _cursor_encode, prune_expired_telemetry

DEFAULT_ORGANIZATION_ID = "test-default-organization"


def _create_service(client, name="Telemetry service"):
    response = client.post(
        "/api/v1/services",
        json={"name": name, "url": "https://example.com/health"},
    )
    assert response.status_code == 201
    return response.json()["id"]


def _point(name, metric_type, value, observed_at, attributes=None, unit=None):
    point = {
        "name": name,
        "type": metric_type,
        "value": value,
        "observed_at": observed_at.isoformat(),
        "attributes": attributes or {},
    }
    if unit is not None:
        point["unit"] = unit
    return point


def test_telemetry_batch_ingestion_is_idempotent_and_queryable(client):
    service_id = _create_service(client)
    first_at = datetime.now(UTC) - timedelta(seconds=20)
    second_at = first_at + timedelta(seconds=10)
    attributes = {"method": "GET", "route": "/health"}
    points = [
        _point("http.server.request.count", "counter", 10, first_at, attributes, "{request}"),
        _point(
            "http.server.request.count",
            "counter",
            25,
            second_at,
            {"route": "/health", "method": "GET"},
            "{request}",
        ),
        _point("worker.queue.depth", "gauge", 4, first_at, {"queue": "default"}, "{job}"),
    ]
    points.append(
        _point(
            "http.server.request.count",
            "counter",
            25,
            second_at,
            {"method": "GET", "route": "/health"},
            "{request}",
        )
    )

    created = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": points},
    )
    assert created.status_code == 200
    assert created.json()["accepted"] == 3
    assert created.json()["duplicates"] == 1
    assert created.json()["metrics_created"] == 2
    assert created.json()["series_created"] == 2

    repeated = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": points},
    )
    assert repeated.status_code == 200
    assert repeated.json()["accepted"] == 0
    assert repeated.json()["duplicates"] == 4
    assert repeated.json()["metrics_created"] == 0
    assert repeated.json()["series_created"] == 0

    metrics = client.get(f"/api/v1/services/{service_id}/telemetry/metrics")
    assert metrics.status_code == 200
    by_name = {item["name"]: item for item in metrics.json()}
    assert set(by_name) == {"http.server.request.count", "worker.queue.depth"}
    assert by_name["http.server.request.count"]["series_count"] == 1
    assert by_name["http.server.request.count"]["first_sample_at"] is not None
    assert by_name["http.server.request.count"]["last_sample_at"] is not None

    start = (first_at - timedelta(seconds=1)).isoformat()
    end = (second_at + timedelta(seconds=1)).isoformat()
    first_page = client.get(
        f"/api/v1/services/{service_id}/telemetry/points",
        params={
            "metric_name": "http.server.request.count",
            "start": start,
            "end": end,
            "limit": 1,
        },
    )
    assert first_page.status_code == 200
    assert len(first_page.json()["points"]) == 1
    assert first_page.json()["points"][0]["value"] == 10
    cursor = first_page.json()["next_cursor"]
    assert cursor

    second_page = client.get(
        f"/api/v1/services/{service_id}/telemetry/points",
        params={
            "metric_name": "http.server.request.count",
            "start": start,
            "end": end,
            "limit": 1,
            "cursor": cursor,
        },
    )
    assert second_page.status_code == 200
    assert len(second_page.json()["points"]) == 1
    assert second_page.json()["points"][0]["value"] == 25
    assert second_page.json()["next_cursor"] is None


def test_telemetry_conflicting_samples_and_metric_definitions_are_atomic(client):
    service_id = _create_service(client)
    observed_at = datetime.now(UTC) - timedelta(seconds=5)
    original = _point("api.requests", "counter", 12, observed_at)

    assert (
        client.post(
            f"/api/v1/services/{service_id}/telemetry",
            json={"points": [original]},
        ).status_code
        == 200
    )

    conflicting_sample = _point("api.requests", "counter", 13, observed_at)
    response = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": [conflicting_sample]},
    )
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "sample_conflict"

    conflicting_definition_batch = [
        _point("api.requests", "gauge", 1, observed_at),
        _point("metric.must.rollback", "gauge", 2, observed_at),
    ]
    conflict = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": conflicting_definition_batch},
    )
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["code"] == "metric_definition_conflict"

    metrics = client.get(f"/api/v1/services/{service_id}/telemetry/metrics")
    assert [item["name"] for item in metrics.json()] == ["api.requests"]
    points = client.get(
        f"/api/v1/services/{service_id}/telemetry/points",
        params={
            "metric_name": "api.requests",
            "start": (observed_at - timedelta(seconds=1)).isoformat(),
            "end": (observed_at + timedelta(seconds=1)).isoformat(),
        },
    )
    assert points.status_code == 200
    assert [item["value"] for item in points.json()["points"]] == [12]


def test_telemetry_validation_rejects_bad_values_and_server_managed_fields(client):
    service_id = _create_service(client)
    observed_at = datetime.now(UTC) - timedelta(seconds=1)

    negative_counter = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": [_point("requests.total", "counter", -1, observed_at)]},
    )
    assert negative_counter.status_code == 422

    forged_body = _point("requests.total", "counter", 1, observed_at)
    forged_body["organization_id"] = DEFAULT_ORGANIZATION_ID
    forged = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": [forged_body]},
    )
    assert forged.status_code == 422

    naive_time = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={
            "points": [
                {
                    "name": "requests.total",
                    "type": "counter",
                    "value": 1,
                    "observed_at": "2026-12-25T00:00:00",
                }
            ]
        },
    )
    assert naive_time.status_code == 422

    future_time = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={
            "points": [
                _point(
                    "requests.total",
                    "counter",
                    1,
                    datetime.now(UTC) + timedelta(minutes=10),
                )
            ]
        },
    )
    assert future_time.status_code == 422

    for invalid_value in (float("inf"), float("nan"), True, "3"):
        with pytest.raises(ValidationError):
            TelemetryPointCreate(
                name="requests.total",
                type="gauge",
                value=invalid_value,
                observed_at=observed_at,
            )


def test_telemetry_requires_dedicated_scopes_and_respects_tenant_boundaries(client):
    service_id = _create_service(client)

    reader = client.post(
        "/api/v1/api-keys",
        json={"name": "Telemetry reader", "scopes": ["telemetry:read"]},
    )
    assert reader.status_code == 201
    reader_key = reader.json()["key"]

    assert (
        client.get(
            f"/api/v1/services/{service_id}/telemetry/metrics",
            headers={"X-API-Key": reader_key},
        ).status_code
        == 200
    )
    denied_write = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        headers={"X-API-Key": reader_key},
        json={
            "points": [
                _point("worker.queue.depth", "gauge", 3, datetime.now(UTC) - timedelta(seconds=1))
            ]
        },
    )
    assert denied_write.status_code == 403

    narrow_monitor_key = client.post(
        "/api/v1/api-keys",
        json={"name": "Monitor only", "scopes": ["monitor:read"]},
    )
    assert narrow_monitor_key.status_code == 201
    denied_read = client.get(
        f"/api/v1/services/{service_id}/telemetry/metrics",
        headers={"X-API-Key": narrow_monitor_key.json()["key"]},
    )
    assert denied_read.status_code == 403

    tenant = client.post(
        "/api/v1/organizations",
        headers={"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"},
        json={"name": "Telemetry tenant", "slug": "telemetry-tenant"},
    )
    assert tenant.status_code == 201
    client.headers["X-API-Key"] = tenant.json()["api_key"]["key"]

    assert client.get(f"/api/v1/services/{service_id}/telemetry/metrics").status_code == 404
    foreign_write = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={
            "points": [
                _point("worker.queue.depth", "gauge", 3, datetime.now(UTC) - timedelta(seconds=1))
            ]
        },
    )
    assert foreign_write.status_code == 404


def test_telemetry_cardinality_limits_are_enforced_atomically(client, session_factory):
    service_id = _create_service(client)
    observed_at = datetime.now(UTC) - timedelta(seconds=1)
    series_batch = [
        _point(
            "worker.queue.depth",
            "gauge",
            index,
            observed_at,
            {"queue": f"queue-{index}"},
        )
        for index in range(100)
    ]
    accepted = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": series_batch},
    )
    assert accepted.status_code == 200
    assert accepted.json()["series_created"] == 100

    limit_hit = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={
            "points": [
                _point(
                    "worker.queue.depth",
                    "gauge",
                    101,
                    observed_at,
                    {"queue": "overflow"},
                ),
                _point("metric.must.rollback", "gauge", 1, observed_at),
            ]
        },
    )
    assert limit_hit.status_code == 409
    assert limit_hit.json()["detail"]["code"] == "series_limit_reached"
    with session_factory() as session:
        assert session.scalar(select(func.count(TelemetryMetric.id))) == 1
        assert session.scalar(select(func.count(TelemetrySeries.id))) == 100


def test_telemetry_retention_prunes_only_expired_telemetry(session_factory, client):
    service_id = _create_service(client, "Retention service")
    now = datetime.now(UTC)
    expired_at = now - timedelta(days=100)
    with session_factory() as session:
        old_metric = TelemetryMetric(
            organization_id=DEFAULT_ORGANIZATION_ID,
            service_id=service_id,
            name="old.metric",
            metric_type="gauge",
            created_at=now,
            updated_at=now,
        )
        new_metric = TelemetryMetric(
            organization_id=DEFAULT_ORGANIZATION_ID,
            service_id=service_id,
            name="new.metric",
            metric_type="gauge",
            created_at=now,
            updated_at=now,
        )
        session.add_all([old_metric, new_metric])
        session.flush()
        old_series = TelemetrySeries(
            metric_id=old_metric.id,
            attributes={},
            attributes_hash="a" * 64,
            created_at=now,
            last_seen_at=expired_at,
        )
        new_series = TelemetrySeries(
            metric_id=new_metric.id,
            attributes={},
            attributes_hash="b" * 64,
            created_at=now,
            last_seen_at=now,
        )
        session.add_all([old_series, new_series])
        session.flush()
        session.add_all(
            [
                TelemetryPoint(
                    series_id=old_series.id,
                    observed_at=expired_at,
                    value=1,
                    received_at=expired_at,
                ),
                TelemetryPoint(
                    series_id=old_series.id,
                    observed_at=expired_at - timedelta(days=1),
                    value=0.5,
                    received_at=expired_at - timedelta(days=1),
                ),
                TelemetryPoint(
                    series_id=new_series.id,
                    observed_at=now,
                    value=2,
                    received_at=now,
                ),
            ]
        )
        session.commit()
        old_metric_id = old_metric.id
        new_metric_id = new_metric.id

    first_batch = prune_expired_telemetry(
        session_factory,
        retention_days=90,
        batch_size=1,
        now=now,
    )
    assert first_batch == 1
    with session_factory() as session:
        assert session.get(TelemetryMetric, old_metric_id) is not None
        assert session.scalar(select(func.count(TelemetryPoint.id))) == 2

    second_batch = prune_expired_telemetry(
        session_factory,
        retention_days=90,
        batch_size=1,
        now=now,
    )
    assert second_batch == 1
    third_batch = prune_expired_telemetry(
        session_factory,
        retention_days=90,
        batch_size=1,
        now=now,
    )
    assert third_batch == 0
    with session_factory() as session:
        assert session.get(TelemetryMetric, old_metric_id) is None
        assert session.get(TelemetryMetric, new_metric_id) is not None
        assert session.scalar(select(func.count(TelemetryPoint.id))) == 1
        assert session.get(Service, service_id) is not None


def test_telemetry_role_mapping_is_explicit():
    assert {"telemetry:read", "telemetry:write"} <= ROLE_SCOPES["member"]
    assert {"telemetry:read", "telemetry:write"} <= ROLE_SCOPES["owner"]
    assert "telemetry:read" in ROLE_SCOPES["viewer"]
    assert "telemetry:write" not in ROLE_SCOPES["viewer"]


def test_telemetry_metric_limit_is_enforced(client, session_factory):
    service_id = _create_service(client, "Metric cardinality service")
    observed_at = datetime.now(UTC) - timedelta(seconds=1)
    points = [_point(f"metric.value_{index}", "gauge", index, observed_at) for index in range(100)]
    accepted = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={"points": points},
    )
    assert accepted.status_code == 200
    assert accepted.json()["metrics_created"] == 100

    rejected = client.post(
        f"/api/v1/services/{service_id}/telemetry",
        json={
            "points": [
                _point("metric.overflow", "gauge", 1, observed_at),
            ]
        },
    )
    assert rejected.status_code == 409
    assert rejected.json()["detail"]["code"] == "metric_limit_reached"
    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count(TelemetryMetric.id)).where(
                    TelemetryMetric.service_id == service_id
                )
            )
            == 100
        )


def test_telemetry_retention_configuration_is_bounded(monkeypatch):
    from app.config import get_settings

    try:
        monkeypatch.setenv("TELEMETRY_RETENTION_DAYS", "7")
        get_settings.cache_clear()
        assert get_settings().telemetry_retention_days == 7

        monkeypatch.setenv("TELEMETRY_RETENTION_DAYS", "365")
        get_settings.cache_clear()
        assert get_settings().telemetry_retention_days == 365

        monkeypatch.setenv("TELEMETRY_RETENTION_DAYS", "6")
        get_settings.cache_clear()
        with pytest.raises(ValueError, match="between 7 and 365"):
            get_settings()
    finally:
        get_settings.cache_clear()



def test_telemetry_cursor_is_unsigned_client_controlled_and_metric_bound():
    observed_at = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
    cursor = _cursor_encode("metric-one", observed_at, "point-one")
    payload = json.loads(
        base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    )
    changed_at = observed_at + timedelta(minutes=5)
    payload["observed_at"] = changed_at.isoformat()
    payload["id"] = "client-selected-boundary"
    tampered_cursor = (
        base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )

    # Cursors are unsigned pagination positions, not authorization credentials.
    assert _cursor_decode(tampered_cursor, "metric-one") == (
        changed_at,
        "client-selected-boundary",
    )
    with pytest.raises(HTTPException) as error:
        _cursor_decode(tampered_cursor, "another-metric")
    assert error.value.status_code == 422
