from datetime import UTC, datetime
from decimal import Decimal

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import Base
from app.models import Organization, Service, ServiceLevelObjective, SLOAlertPolicy

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


@pytest.fixture
def db_session():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            yield session
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def _add_objective(
    session,
    *,
    organization_id="org-one",
    service_id="service-one",
    slo_id="slo-one",
):
    if session.get(Organization, organization_id) is None:
        session.add(
            Organization(
                id=organization_id,
                name=organization_id,
                slug=organization_id,
                created_at=NOW,
            )
        )
    service = Service(
        id=service_id,
        organization_id=organization_id,
        name=f"Service {service_id}",
        url="https://example.com",
        next_check_at=NOW,
        created_at=NOW,
        updated_at=NOW,
    )
    objective = ServiceLevelObjective(
        id=slo_id,
        organization_id=organization_id,
        service_id=service_id,
        name=f"Objective {slo_id}",
        indicator_type="availability",
        target_percentage=Decimal("99.90000"),
        window_days=30,
        is_enabled=True,
        created_at=NOW,
        updated_at=NOW,
    )
    session.add_all([service, objective])
    session.flush()
    return objective


def _policy(objective, **overrides):
    values = {
        "organization_id": objective.organization_id,
        "service_id": objective.service_id,
        "slo_id": objective.id,
        "name": "Fast burn warning",
        "severity": "warning",
        "short_window_seconds": 300,
        "long_window_seconds": 3600,
        "short_burn_rate_threshold": Decimal("14.4000"),
        "long_burn_rate_threshold": Decimal("6.0000"),
        "is_enabled": True,
        "created_at": NOW,
        "updated_at": NOW,
    }
    values.update(overrides)
    return SLOAlertPolicy(**values)


def test_alert_policy_persists_multi_window_thresholds_and_slo_relationship(db_session):
    objective = _add_objective(db_session)
    policy = _policy(objective)

    db_session.add(policy)
    db_session.commit()
    db_session.refresh(policy)

    assert policy.slo.id == objective.id
    assert policy.severity == "warning"
    assert policy.short_window_seconds == 300
    assert policy.long_window_seconds == 3600
    assert policy.short_burn_rate_threshold == Decimal("14.4000")
    assert policy.long_burn_rate_threshold == Decimal("6.0000")
    assert policy.is_enabled is True
    assert policy in objective.alert_policies


def test_alert_policy_names_are_unique_per_slo_but_not_globally(db_session):
    objective = _add_objective(db_session)
    other_objective = _add_objective(
        db_session,
        service_id="service-two",
        slo_id="slo-two",
    )
    db_session.add_all([_policy(objective), _policy(other_objective)])
    db_session.commit()

    db_session.add(_policy(objective))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_alert_policy_composite_foreign_key_rejects_wrong_tenant_or_service(db_session):
    objective = _add_objective(db_session)
    _add_objective(db_session, service_id="service-two", slo_id="slo-two")
    _add_objective(
        db_session,
        organization_id="org-two",
        service_id="service-three",
        slo_id="slo-three",
    )
    db_session.commit()

    db_session.add(_policy(objective, service_id="service-two"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    db_session.add(
        _policy(
            objective,
            organization_id="org-two",
            service_id="service-three",
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


@pytest.mark.parametrize(
    "overrides",
    [
        {"severity": "info"},
        {"short_window_seconds": 0},
        {"long_window_seconds": 300},
        {"long_window_seconds": 7_776_001},
        {"short_burn_rate_threshold": Decimal("0")},
        {"long_burn_rate_threshold": Decimal("-1")},
    ],
)
def test_alert_policy_database_rejects_invalid_configuration(db_session, overrides):
    objective = _add_objective(db_session)
    db_session.add(_policy(objective, **overrides))

    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_deleting_slo_cascades_to_alert_policies(db_session):
    objective = _add_objective(db_session)
    policy = _policy(objective)
    db_session.add(policy)
    db_session.commit()
    policy_id = policy.id

    db_session.delete(objective)
    db_session.commit()

    assert db_session.scalar(
        select(SLOAlertPolicy).where(SLOAlertPolicy.id == policy_id)
    ) is None
