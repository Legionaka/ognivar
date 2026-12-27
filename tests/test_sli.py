from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest

from app.models import Service, ServiceCheck, ServiceLevelObjective
from app.sli import calculate_sli

ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


def _objective(
    session_factory,
    *,
    indicator_type="availability",
    threshold=None,
    target=Decimal("99.00000"),
    window_days=7,
):
    with session_factory() as session:
        service = Service(
            id="sli-test-service",
            organization_id=ORGANIZATION_ID,
            name="SLI test service",
            url="https://example.com",
            next_check_at=NOW,
            created_at=NOW,
            updated_at=NOW,
        )
        objective = ServiceLevelObjective(
            id=f"sli-{indicator_type}",
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            name=f"{indicator_type} objective",
            indicator_type=indicator_type,
            target_percentage=target,
            window_days=window_days,
            latency_threshold_ms=threshold,
            is_enabled=True,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add_all([service, objective])
        session.commit()
    with session_factory() as session:
        return session.get(ServiceLevelObjective, f"sli-{indicator_type}")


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


def _calculate(session_factory, objective):
    with session_factory() as session:
        persisted = session.get(ServiceLevelObjective, objective.id)
        return calculate_sli(session, persisted, now=NOW)


def test_availability_sli_counts_up_checks_over_all_recorded_checks(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [
            ("up", 12.0, NOW - timedelta(hours=3)),
            ("up", 18.0, NOW - timedelta(hours=2)),
            ("down", None, NOW - timedelta(hours=1)),
            ("up", None, NOW),
        ],
    )

    result = _calculate(session_factory, objective)

    assert result.status == "calculated"
    assert result.total_checks == 4
    assert result.good_checks == 3
    assert result.sli_percentage == Decimal("75.00000")
    assert result.meets_target is False


def test_latency_sli_counts_failed_and_unusable_latency_as_bad(session_factory):
    objective = _objective(session_factory, indicator_type="latency", threshold=100)
    _add_checks(
        session_factory,
        objective.service_id,
        [
            ("up", 100.0, NOW - timedelta(minutes=5)),
            ("up", 100.1, NOW - timedelta(minutes=4)),
            ("down", 20.0, NOW - timedelta(minutes=3)),
            ("up", None, NOW - timedelta(minutes=2)),
            ("up", float("inf"), NOW - timedelta(minutes=1)),
            ("up", -1.0, NOW),
        ],
    )

    result = _calculate(session_factory, objective)

    assert result.total_checks == 6
    assert result.good_checks == 1
    assert result.sli_percentage == Decimal("16.66667")


def test_empty_window_returns_insufficient_data_not_perfect_score(session_factory):
    objective = _objective(session_factory)

    result = _calculate(session_factory, objective)

    assert result.status == "insufficient_data"
    assert result.total_checks == 0
    assert result.good_checks == 0
    assert result.sli_percentage is None
    assert result.meets_target is None


def test_window_includes_start_and_end_boundaries_but_excludes_outside_checks(session_factory):
    objective = _objective(session_factory, window_days=7)
    start = NOW - timedelta(days=7)
    _add_checks(
        session_factory,
        objective.service_id,
        [
            ("up", 10.0, start - timedelta(microseconds=1)),
            ("up", 10.0, start),
            ("down", None, NOW),
            ("up", 10.0, NOW + timedelta(microseconds=1)),
        ],
    )

    result = _calculate(session_factory, objective)

    assert result.total_checks == 2
    assert result.good_checks == 1
    assert result.window_start == start
    assert result.window_end == NOW


def test_availability_does_not_require_a_latency_value(session_factory):
    objective = _objective(session_factory)
    _add_checks(
        session_factory,
        objective.service_id,
        [("up", None, NOW - timedelta(seconds=1))],
    )

    result = _calculate(session_factory, objective)

    assert result.good_checks == 1
    assert result.sli_percentage == Decimal("100.00000")


def test_calculation_rejects_naive_now(session_factory):
    objective = _objective(session_factory)
    with pytest.raises(ValueError, match="timezone-aware"):
        with session_factory() as session:
            calculate_sli(session, objective, now=datetime(2026, 12, 27, 12, 0))
