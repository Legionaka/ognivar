from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace

import pytest

from app.burn_rate import calculate_burn_rate
from app.models import Service, ServiceCheck, ServiceLevelObjective

ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _objective(session_factory, *, target=Decimal("90.00000"), window_days=7):
    with session_factory() as session:
        service = Service(
            id="burn-rate-test-service",
            organization_id=ORGANIZATION_ID,
            name="Burn rate test service",
            url="https://example.com",
            next_check_at=NOW,
            created_at=NOW,
            updated_at=NOW,
        )
        objective = ServiceLevelObjective(
            id="burn-rate-test-slo",
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            name="Burn rate objective",
            indicator_type="availability",
            target_percentage=target,
            window_days=window_days,
            latency_threshold_ms=None,
            is_enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add_all([service, objective])
        session.commit()
    with session_factory() as session:
        return session.get(ServiceLevelObjective, "burn-rate-test-slo")


def _add_checks(session_factory, service_id, rows):
    with session_factory() as session:
        session.add_all(
            [
                ServiceCheck(
                    service_id=service_id,
                    status=status,
                    latency_ms=latency,
                    created_at=created_at,
                )
                for status, latency, created_at in rows
            ]
        )
        session.commit()


def _calculate(session_factory, objective, *, windows, now=NOW):
    with session_factory() as session:
        persisted = session.get(ServiceLevelObjective, objective.id)
        return calculate_burn_rate(session, persisted, windows=windows, now=now)


def test_multiple_windows_compare_short_and_long_term_burn_rates(session_factory):
    objective = _objective(session_factory)
    rows = [("up", 10.0, NOW - timedelta(minutes=index)) for index in range(9)]
    rows.append(("down", None, NOW - timedelta(minutes=10)))
    rows.extend(
        ("up", 10.0, NOW - timedelta(hours=2, minutes=index))
        for index in range(10)
    )
    _add_checks(session_factory, objective.service_id, rows)

    result = _calculate(
        session_factory,
        objective,
        windows=(timedelta(hours=1), timedelta(hours=6)),
    )

    short_window, long_window = result.windows
    assert short_window.total_checks == 10
    assert short_window.bad_checks == 1
    assert short_window.error_rate_percentage == Decimal("10.00000")
    assert short_window.burn_rate == Decimal("1.00000")
    assert long_window.total_checks == 20
    assert long_window.bad_checks == 1
    assert long_window.error_rate_percentage == Decimal("5.00000")
    assert long_window.burn_rate == Decimal("0.50000")


def test_sustained_high_error_rate_produces_high_burn_rate(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [
            ("down", None, NOW - timedelta(minutes=index))
            for index in range(4)
        ],
    )

    result = _calculate(
        session_factory,
        objective,
        windows=(timedelta(hours=1),),
    )

    assert result.windows[0].burn_rate == Decimal("10.00000")


def test_no_errors_produces_zero_burn_rate(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [
            ("up", 10.0, NOW - timedelta(minutes=index))
            for index in range(4)
        ],
    )

    result = _calculate(
        session_factory,
        objective,
        windows=(timedelta(hours=1),),
    )

    assert result.windows[0].error_rate_percentage == Decimal("0.00000")
    assert result.windows[0].burn_rate == Decimal("0.00000")


def test_each_window_reports_insufficient_data_independently(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [("up", 10.0, NOW - timedelta(hours=2))],
    )

    result = _calculate(
        session_factory,
        objective,
        windows=(timedelta(hours=1), timedelta(hours=6)),
    )

    assert result.windows[0].status == "insufficient_data"
    assert result.windows[0].burn_rate is None
    assert result.windows[1].status == "calculated"
    assert result.windows[1].burn_rate == Decimal("0.00000")


def test_zero_allowed_error_rate_is_explicit_and_never_divides_by_zero(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [("down", None, NOW - timedelta(minutes=1))],
    )
    zero_budget_objective = SimpleNamespace(
        id=objective.id,
        service_id=objective.service_id,
        indicator_type="availability",
        target_percentage=Decimal("100"),
        window_days=7,
        latency_threshold_ms=None,
    )

    with session_factory() as session:
        result = calculate_burn_rate(
            session,
            zero_budget_objective,
            windows=(timedelta(hours=1),),
            now=NOW,
        )

    assert result.windows[0].status == "zero_budget"
    assert result.windows[0].error_rate_percentage == Decimal("100.00000")
    assert result.windows[0].burn_rate is None


def test_burn_rate_rejects_naive_calculation_time(session_factory):
    objective = _objective(session_factory)

    with session_factory() as session:
        with pytest.raises(ValueError, match="timezone-aware"):
            calculate_burn_rate(
                session,
                objective,
                windows=(timedelta(hours=1),),
                now=datetime(2026, 12, 27, 12, 0),
            )


@pytest.mark.parametrize(
    ("windows", "message"),
    [
        ((), "At least one"),
        ((timedelta(0),), "positive timedeltas"),
        ((timedelta(hours=1), timedelta(hours=1)), "unique"),
        ((timedelta(days=8),), "cannot exceed"),
    ],
)
def test_burn_rate_validates_evaluation_windows(session_factory, windows, message):
    objective = _objective(session_factory)

    with session_factory() as session:
        with pytest.raises(ValueError, match=message):
            calculate_burn_rate(session, objective, windows=windows, now=NOW)
