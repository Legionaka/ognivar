from datetime import UTC, datetime
from decimal import Decimal

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import API_KEY_SCOPES, ROLE_SCOPES
from app.database import Base
from app.models import Organization, Service, ServiceLevelObjective
from app.schemas import (
    APIKeyCreate,
    ServiceLevelObjectiveCreate,
    ServiceLevelObjectiveOut,
    ServiceLevelObjectiveUpdate,
)


def objective_payload(**overrides):
    payload = {
        "name": "Core API availability",
        "description": "Public request success objective",
        "indicator_type": "availability",
        "target_percentage": 99.95,
        "window_days": 30,
    }
    payload.update(overrides)
    return payload


def test_slo_create_schema_accepts_availability_without_threshold():
    objective = ServiceLevelObjectiveCreate.model_validate(objective_payload())

    assert objective.indicator_type == "availability"
    assert objective.latency_threshold_ms is None
    assert objective.target_percentage == Decimal("99.95")


@pytest.mark.parametrize("target", [0.00001, 99.99999])
def test_slo_schema_accepts_target_at_supported_precision_boundaries(target):
    objective = ServiceLevelObjectiveCreate.model_validate(
        objective_payload(target_percentage=target)
    )

    assert objective.target_percentage == Decimal(str(target))


def test_slo_create_schema_accepts_latency_with_positive_threshold():
    objective = ServiceLevelObjectiveCreate.model_validate(
        objective_payload(indicator_type="latency", latency_threshold_ms=300)
    )

    assert objective.indicator_type == "latency"
    assert objective.latency_threshold_ms == 300


@pytest.mark.parametrize(
    "target",
    [0, -1, 100, 100.01, "99.9", True, 99.123456, 0.000001],
)
def test_slo_schema_rejects_invalid_target_percentages(target):
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(objective_payload(target_percentage=target))


@pytest.mark.parametrize("window_days", [0, 1, 14, 365, "30"])
def test_slo_schema_rejects_unsupported_windows(window_days):
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(objective_payload(window_days=window_days))


@pytest.mark.parametrize("threshold", [0, -1, 300.5, "300", True])
def test_slo_schema_rejects_invalid_latency_thresholds(threshold):
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(
            objective_payload(indicator_type="latency", latency_threshold_ms=threshold)
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"indicator_type": "availability", "latency_threshold_ms": 300},
        {"indicator_type": "latency"},
    ],
)
def test_slo_schema_rejects_indicator_threshold_mismatch(overrides):
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(objective_payload(**overrides))


def test_slo_schemas_reject_unknown_and_tenant_ownership_fields():
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(
            objective_payload(organization_id="some-org", service_id="some-service")
        )
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveCreate.model_validate(objective_payload(unexpected="value"))
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({"organization_id": "some-org"})
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveOut.model_validate(
            {
                "id": "objective",
                "organization_id": "some-org",
                "service_id": "service",
                "name": "Availability",
                "description": None,
                "indicator_type": "availability",
                "target_percentage": Decimal("99.9"),
                "window_days": 30,
                "latency_threshold_ms": None,
                "is_enabled": True,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
            }
        )


@pytest.mark.parametrize(
    "patch",
    [
        {"target_percentage": 99.99},
        {"description": None},
        {"is_enabled": False},
        {"indicator_type": "availability", "latency_threshold_ms": None},
        {"indicator_type": "latency", "latency_threshold_ms": 1},
    ],
)
def test_slo_partial_updates_have_valid_patch_contract(patch):
    assert ServiceLevelObjectiveUpdate.model_validate(patch)


def test_slo_update_rejects_incomplete_indicator_change():
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({})
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({"indicator_type": "latency"})
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate(
            {"indicator_type": "availability", "latency_threshold_ms": 250}
        )
    assert ServiceLevelObjectiveUpdate.model_validate(
        {"indicator_type": "availability", "latency_threshold_ms": None}
    )
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({"indicator_type": None})
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({"latency_threshold_ms": None})
    with pytest.raises(ValidationError):
        ServiceLevelObjectiveUpdate.model_validate({"latency_threshold_ms": 300})


def test_slo_permissions_and_role_mapping():
    assert {"slos:read", "slos:write"} <= API_KEY_SCOPES
    assert {"slos:read", "slos:write"} <= ROLE_SCOPES["owner"]
    assert {"slos:read", "slos:write"} <= ROLE_SCOPES["admin"]
    assert {"slos:read", "slos:write"} <= ROLE_SCOPES["member"]
    assert "slos:read" in ROLE_SCOPES["viewer"]
    assert "slos:write" not in ROLE_SCOPES["viewer"]


def test_api_key_scope_schema_accepts_only_registered_slo_scopes():
    assert APIKeyCreate(name="SLO reader", scopes=["slos:read"]).scopes == ["slos:read"]
    with pytest.raises(ValidationError):
        APIKeyCreate(name="Unknown scope", scopes=["slos:admin"])


def test_slo_database_enforces_tenant_service_ownership_and_name_uniqueness():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    timestamp = datetime.now(UTC)
    try:
        with Session(engine) as session:
            session.add_all(
                [
                    Organization(id="org-one", name="Org One", slug="org-one"),
                    Organization(id="org-two", name="Org Two", slug="org-two"),
                ]
            )
            session.flush()
            service = Service(
                id="service-one",
                organization_id="org-one",
                name="Service One",
                url="https://example.com",
                next_check_at=timestamp,
                created_at=timestamp,
                updated_at=timestamp,
            )
            session.add(service)
            session.flush()
            valid = ServiceLevelObjective(
                organization_id="org-one",
                service_id=service.id,
                name="Availability",
                indicator_type="availability",
                target_percentage=Decimal("99.95000"),
                window_days=30,
                is_enabled=True,
                created_at=timestamp,
                updated_at=timestamp,
            )
            session.add(valid)
            session.commit()

            session.add(
                ServiceLevelObjective(
                    organization_id="org-two",
                    service_id=service.id,
                    name="Cross-tenant reference",
                    indicator_type="availability",
                    target_percentage=Decimal("99.9"),
                    window_days=7,
                    is_enabled=True,
                    created_at=timestamp,
                    updated_at=timestamp,
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
            session.rollback()

            session.add(
                ServiceLevelObjective(
                    organization_id="org-one",
                    service_id=service.id,
                    name="Availability",
                    indicator_type="availability",
                    target_percentage=Decimal("99.9"),
                    window_days=7,
                    is_enabled=True,
                    created_at=timestamp,
                    updated_at=timestamp,
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()
