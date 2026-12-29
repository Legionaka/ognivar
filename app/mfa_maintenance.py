"""Bounded maintenance cleanup for unusable MFA challenges and abandoned enrollments."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, delete, exists, or_, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.models import MFACredential, MFALoginChallenge, MFARecoveryCode

MAX_RETENTION_HOURS = 720
MAX_BATCH_SIZE = 5000


@dataclass(frozen=True)
class MFAMaintenanceSummary:
    pruned_challenges: int = 0
    pruned_pending_enrollments: int = 0


def _normalize_time(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _validate_retention(retention_hours: int) -> None:
    if not 1 <= retention_hours <= MAX_RETENTION_HOURS:
        raise ValueError(
            f"MFA maintenance retention must be between 1 and {MAX_RETENTION_HOURS} hours"
        )


def _select_batch_for_delete(session: Session, statement) -> list[str]:
    if session.get_bind().dialect.name == "postgresql":
        statement = statement.with_for_update(skip_locked=True)
    return list(session.scalars(statement))


def prune_expired_mfa_challenges(
    session_factory: sessionmaker,
    *,
    retention_hours: int = 24,
    batch_size: int = 500,
    now: datetime | None = None,
) -> int:
    """Delete one bounded batch of unusable login challenges past retention."""
    _validate_retention(retention_hours)
    if batch_size < 1:
        raise ValueError("MFA cleanup batch size must be positive")
    if batch_size > MAX_BATCH_SIZE:
        raise ValueError(f"MFA cleanup batch size must be at most {MAX_BATCH_SIZE}")
    cutoff = _normalize_time(now) - timedelta(hours=retention_hours)
    eligible = or_(
        MFALoginChallenge.expires_at < cutoff,
        and_(
            MFALoginChallenge.consumed_at.is_not(None),
            MFALoginChallenge.consumed_at < cutoff,
        ),
        and_(
            MFALoginChallenge.revoked_at.is_not(None),
            MFALoginChallenge.revoked_at < cutoff,
        ),
    )
    with session_factory() as session:
        candidate_ids = _select_batch_for_delete(
            session,
            select(MFALoginChallenge.id)
            .where(eligible)
            .order_by(MFALoginChallenge.expires_at, MFALoginChallenge.id)
            .limit(batch_size),
        )
        if not candidate_ids:
            return 0
        result = session.execute(
            delete(MFALoginChallenge)
            .where(MFALoginChallenge.id.in_(candidate_ids), eligible)
            .execution_options(synchronize_session=False)
        )
        session.commit()
        return int(result.rowcount or 0)


def prune_pending_mfa_enrollments(
    session_factory: sessionmaker,
    *,
    retention_hours: int = 24,
    batch_size: int = 500,
    now: datetime | None = None,
) -> int:
    """Delete one bounded batch of abandoned unconfirmed MFA credentials past retention."""
    _validate_retention(retention_hours)
    if batch_size < 1:
        raise ValueError("MFA cleanup batch size must be positive")
    if batch_size > MAX_BATCH_SIZE:
        raise ValueError(f"MFA cleanup batch size must be at most {MAX_BATCH_SIZE}")
    cutoff = _normalize_time(now) - timedelta(hours=retention_hours)
    eligible = and_(
        MFACredential.confirmed_at.is_(None),
        MFACredential.updated_at < cutoff,
    )
    with session_factory() as session:
        candidate_ids = _select_batch_for_delete(
            session,
            select(MFACredential.id)
            .where(eligible)
            .order_by(MFACredential.updated_at, MFACredential.id)
            .limit(batch_size),
        )
        if not candidate_ids:
            return 0
        result = session.execute(
            delete(MFACredential)
            .where(MFACredential.id.in_(candidate_ids), eligible)
            .execution_options(synchronize_session=False)
        )
        deleted_count = int(result.rowcount or 0)
        if deleted_count:
            session.execute(
                delete(MFARecoveryCode)
                .where(
                    MFARecoveryCode.credential_id.in_(candidate_ids),
                    ~exists().where(MFACredential.id == MFARecoveryCode.credential_id),
                )
                .execution_options(synchronize_session=False)
            )
        session.commit()
        return deleted_count


def run_mfa_maintenance(
    session_factory: sessionmaker,
    *,
    challenge_retention_hours: int | None = None,
    pending_retention_hours: int | None = None,
    batch_size: int | None = None,
    now: datetime | None = None,
) -> MFAMaintenanceSummary:
    """Run one bounded cleanup pass for each MFA retention category."""
    settings = get_settings()
    challenge_retention = (
        settings.mfa_challenge_retention_hours
        if challenge_retention_hours is None
        else challenge_retention_hours
    )
    pending_retention = (
        settings.mfa_pending_enrollment_retention_hours
        if pending_retention_hours is None
        else pending_retention_hours
    )
    effective_batch_size = settings.mfa_maintenance_batch_size if batch_size is None else batch_size
    pruned_challenges = prune_expired_mfa_challenges(
        session_factory,
        retention_hours=challenge_retention,
        batch_size=effective_batch_size,
        now=now,
    )
    pruned_pending = prune_pending_mfa_enrollments(
        session_factory,
        retention_hours=pending_retention,
        batch_size=effective_batch_size,
        now=now,
    )
    return MFAMaintenanceSummary(
        pruned_challenges=pruned_challenges,
        pruned_pending_enrollments=pruned_pending,
    )
