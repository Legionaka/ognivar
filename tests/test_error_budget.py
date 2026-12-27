from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from app.error_budget import calculate_error_budget
from app.models import Service, ServiceCheck, ServiceLevelObjective

ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _objective(session_factory, *, target=Decimal("90.00000")):
    with session_factory() as session:
        service = Service(
            id="error-budget-test-service",
            organization_id=ORGANIZATION_ID,
            name="Error budget test service",
            url="https://example.com",
            next_check_at=NOW,
            created_at=NOW,
            updated_at=NOW,
        )
        objective = ServiceLevelObjective(
            id="error-budget-test-slo",
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            name="Error budget objective",
            indicator_type="availability",
            target_percentage=target,
            window_days=7,
            latency_threshold_ms=None,
            is_enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add_all([service, objective])
        session.commit()
    with session_factory() as session:
        return session.get(ServiceLevelObjective, "error-budget-test-slo")


def _add_checks(session_factory, service_id, statuses):
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status=status,
                    latency_ms=None,
                    created_at=NOW - timedelta(minutes=index),
                )
                for index, status in enumerate(statuses)
            ]
        )
        session.commit()


def _calculate(session_factory, objective):
    with session_factory() as session:
        persisted = session.get(ServiceLevelObjective, objective.id)
        return calculate_error_budget(session, persisted, now=NOW)


def test_error_budget_reports_full_budget_when_all_observations_are_good(session_factory):
    objective = _objective(session_factory, target=Decimal("90.00000"))
    _add_checks(session_factory, objective.service_id, ["up"] * 10)

    result = _calculate(session_factory, objective)

    assert result.status == "calculated"
    assert result.total_checks == 10
    assert result.good_checks == 10
    assert result.bad_checks == 0
    assert result.allowed_bad_checks == Decimal("1")
    assert result.remaining_bad_checks == Decimal("1")
    assert result.budget_remaining_percentage == Decimal("100.00000")


def test_error_budget_reaches_zero_when_allowance_is_fully_consumed(session_factory):
    objective = _objective(session_factory, target=Decimal("90.00000"))
    _add_checks(session_factory, objective.service_id, ["up"] * 9 + ["down"])

    result = _calculate(session_factory, objective)

    assert result.bad_checks == 1
    assert result.allowed_bad_checks == Decimal("1")
    assert result.remaining_bad_checks == Decimal("0")
    assert result.budget_remaining_percentage == Decimal("0.00000")


def test_error_budget_can_be_negative_after_allowance_is_exceeded(session_factory):
    objective = _objective(session_factory, target=Decimal("90.00000"))
    _add_checks(session_factory, objective.service_id, ["up"] * 8 + ["down"] * 2)

    result = _calculate(session_factory, objective)

    assert result.bad_checks == 2
    assert result.allowed_bad_checks == Decimal("1")
    assert result.remaining_bad_checks == Decimal("-1")
    assert result.budget_remaining_percentage == Decimal("-100.00000")


def test_fractional_error_allowance_uses_exact_decimal_arithmetic(session_factory):
    objective = _objective(session_factory, target=Decimal("99.95000"))
    _add_checks(session_factory, objective.service_id, ["up"] * 19 + ["down"])

    result = _calculate(session_factory, objective)

    assert result.allowed_bad_checks == Decimal("0.01000")
    assert result.remaining_bad_checks == Decimal("-0.99000")
    assert result.budget_remaining_percentage == Decimal("-9900.00000")


def test_empty_window_returns_insufficient_data_without_inventing_budget(session_factory):
    objective = _objective(session_factory)

    result = _calculate(session_factory, objective)

    assert result.status == "insufficient_data"
    assert result.total_checks == 0
    assert result.good_checks == 0
    assert result.bad_checks == 0
    assert result.allowed_bad_checks is None
    assert result.remaining_bad_checks is None
    assert result.budget_remaining_percentage is None
