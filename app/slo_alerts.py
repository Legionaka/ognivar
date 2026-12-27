"""Scheduled evaluation and durable lifecycle state for SLO burn-rate alert policies."""

from datetime import UTC, datetime, timedelta
from decimal import Decimal

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.burn_rate import calculate_burn_rate
from app.models import (
    ServiceLevelObjective,
    SLOAlertEvent,
    SLOAlertPolicy,
    SLOAlertState,
)
from app.notifications import enqueue_slo_alert_event

DEFAULT_EVALUATION_INTERVAL_SECONDS = 60


def _record_transition(
    session: Session,
    state: SLOAlertState,
    *,
    event_type: str,
    details: dict,
    occurred_at: datetime,
    policy: SLOAlertPolicy,
    objective: ServiceLevelObjective,
) -> None:
    """Persist a transition and enqueue its webhook deliveries atomically."""
    state.transition_count += 1
    alert_event = SLOAlertEvent(
        alert_state_id=state.id,
        transition_number=state.transition_count,
        event_type=event_type,
        details=details,
        created_at=occurred_at,
    )
    session.add(alert_event)
    session.flush()
    enqueue_slo_alert_event(
        session,
        policy=policy,
        objective=objective,
        alert_event=alert_event,
        occurred_at=occurred_at,
    )


def evaluate_due_slo_alerts(
    session_factory: sessionmaker,
    *,
    batch_size: int = 50,
    evaluation_interval_seconds: int = DEFAULT_EVALUATION_INTERVAL_SECONDS,
    now: datetime | None = None,
) -> int:
    """Evaluate a bounded batch of due policies and persist firing/resolution transitions.

    A policy fires only when both its short and long burn-rate windows meet or
    exceed their respective thresholds. A firing alert is resolved only when
    both windows have valid observations and the paired condition is no longer
    true. Insufficient data never creates a firing event or falsely resolves an
    active alert. Disabled policies/objectives resolve an active alert explicitly.

    The policy row is claimed with SKIP LOCKED for the complete state update,
    preventing multiple worker processes from evaluating the same policy at once.
    """
    if batch_size < 0:
        raise ValueError("SLO alert evaluation batch size must be zero or greater")
    if evaluation_interval_seconds <= 0:
        raise ValueError("SLO alert evaluation interval must be greater than zero")
    if batch_size == 0:
        return 0

    evaluated_at = now or datetime.now(UTC)
    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() is None:
        raise ValueError("SLO alert evaluation time must be timezone-aware")
    evaluated_at = evaluated_at.astimezone(UTC)
    next_evaluation_at = evaluated_at + timedelta(seconds=evaluation_interval_seconds)

    with session_factory() as session:
        due_policies = list(
            session.scalars(
                select(SLOAlertPolicy)
                .join(
                    ServiceLevelObjective,
                    ServiceLevelObjective.id == SLOAlertPolicy.slo_id,
                )
                .outerjoin(
                    SLOAlertState,
                    SLOAlertState.policy_id == SLOAlertPolicy.id,
                )
                .where(
                    or_(
                        and_(
                            SLOAlertPolicy.is_enabled.is_(True),
                            ServiceLevelObjective.is_enabled.is_(True),
                            or_(
                                SLOAlertState.id.is_(None),
                                SLOAlertState.next_evaluation_at <= evaluated_at,
                            ),
                        ),
                        and_(
                            SLOAlertState.status == "firing",
                            or_(
                                SLOAlertPolicy.is_enabled.is_(False),
                                ServiceLevelObjective.is_enabled.is_(False),
                            ),
                        ),
                    )
                )
                .order_by(SLOAlertPolicy.created_at, SLOAlertPolicy.id)
                .limit(batch_size)
                .with_for_update(skip_locked=True, of=SLOAlertPolicy)
            )
        )

        for policy in due_policies:
            objective = session.get(ServiceLevelObjective, policy.slo_id)
            if objective is None:
                continue

            state = session.scalar(
                select(SLOAlertState).where(SLOAlertState.policy_id == policy.id)
            )

            if state is None:
                state = SLOAlertState(
                    policy_id=policy.id,
                    status="normal",
                    short_total_checks=0,
                    long_total_checks=0,
                    transition_count=0,
                    last_evaluated_at=evaluated_at,
                    next_evaluation_at=next_evaluation_at,
                    created_at=evaluated_at,
                    updated_at=evaluated_at,
                )
                session.add(state)
                session.flush()

            if not policy.is_enabled or not objective.is_enabled:
                if state.status == "firing":
                    reason = "policy_disabled" if not policy.is_enabled else "slo_disabled"
                    state.status = "normal"
                    state.resolved_at = evaluated_at
                    state.last_evaluated_at = evaluated_at
                    state.next_evaluation_at = next_evaluation_at
                    state.updated_at = evaluated_at
                    _record_transition(
                        session,
                        state,
                        event_type="resolved",
                        details={
                            "reason": reason,
                            "policy_id": policy.id,
                            "policy_name": policy.name,
                            "severity": policy.severity,
                        },
                        occurred_at=evaluated_at,
                        policy=policy,
                        objective=objective,
                    )
                continue

            result = calculate_burn_rate(
                session,
                objective,
                windows=(
                    timedelta(seconds=policy.short_window_seconds),
                    timedelta(seconds=policy.long_window_seconds),
                ),
                now=evaluated_at,
            )
            short_window, long_window = result.windows
            state.short_burn_rate = short_window.burn_rate
            state.long_burn_rate = long_window.burn_rate
            state.short_total_checks = short_window.total_checks
            state.long_total_checks = long_window.total_checks
            state.last_evaluated_at = evaluated_at
            state.next_evaluation_at = next_evaluation_at
            state.updated_at = evaluated_at

            # Never infer a zero burn rate from a window without usable data.
            if (
                short_window.status != "calculated"
                or long_window.status != "calculated"
                or short_window.burn_rate is None
                or long_window.burn_rate is None
            ):
                continue

            thresholds_met = short_window.burn_rate >= Decimal(
                policy.short_burn_rate_threshold
            ) and long_window.burn_rate >= Decimal(policy.long_burn_rate_threshold)
            details = {
                "policy_id": policy.id,
                "policy_name": policy.name,
                "severity": policy.severity,
                "short_window_seconds": policy.short_window_seconds,
                "long_window_seconds": policy.long_window_seconds,
                "short_burn_rate": str(short_window.burn_rate),
                "long_burn_rate": str(long_window.burn_rate),
                "short_threshold": str(policy.short_burn_rate_threshold),
                "long_threshold": str(policy.long_burn_rate_threshold),
                "short_total_checks": short_window.total_checks,
                "long_total_checks": long_window.total_checks,
            }

            if thresholds_met and state.status != "firing":
                state.status = "firing"
                state.fired_at = evaluated_at
                state.resolved_at = None
                _record_transition(
                    session,
                    state,
                    event_type="firing",
                    details=details | {"reason": "burn_rate_thresholds_exceeded"},
                    occurred_at=evaluated_at,
                    policy=policy,
                    objective=objective,
                )
            elif not thresholds_met and state.status == "firing":
                state.status = "normal"
                state.resolved_at = evaluated_at
                _record_transition(
                    session,
                    state,
                    event_type="resolved",
                    details=details | {"reason": "burn_rate_thresholds_cleared"},
                    occurred_at=evaluated_at,
                    policy=policy,
                    objective=objective,
                )

        session.commit()
        return len(due_policies)
