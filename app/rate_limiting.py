"""Shared PostgreSQL-backed request throttling for sensitive API routes."""

import hashlib
import hmac
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, delete, select
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import sessionmaker

from app.models import RateLimitBucket

RATE_LIMIT_RETENTION = timedelta(hours=24)


@dataclass(frozen=True)
class RateLimitPolicy:
    bucket_name: str
    limit: int
    window_seconds: int


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_at: datetime
    retry_after_seconds: int


POLICIES = {
    ("POST", "/api/v1/auth/login"): RateLimitPolicy("auth-login", 5, 60),
    ("POST", "/api/v1/auth/bootstrap-owner"): RateLimitPolicy("bootstrap", 3, 300),
    ("POST", "/api/v1/bootstrap/default-key"): RateLimitPolicy("bootstrap", 3, 300),
    ("POST", "/api/v1/organizations"): RateLimitPolicy("bootstrap", 3, 300),
    ("POST", "/api/v1/invitations/accept"): RateLimitPolicy("invitation-accept", 5, 300),
    ("POST", "/api/v1/auth/email-verification/request"): RateLimitPolicy(
        "identity-email-verification-request", 5, 300
    ),
    ("POST", "/api/v1/auth/email-verification/confirm"): RateLimitPolicy(
        "identity-email-verification-confirm", 10, 300
    ),
    ("POST", "/api/v1/auth/password-reset/request"): RateLimitPolicy(
        "identity-password-reset-request", 10, 900
    ),
    ("POST", "/api/v1/auth/password-reset/confirm"): RateLimitPolicy(
        "identity-password-reset-confirm", 10, 900
    ),
    ("POST", "/api/v1/auth/mfa/verify"): RateLimitPolicy("auth-mfa-verify", 10, 300),
    ("POST", "/api/v1/auth/mfa/enrollment"): RateLimitPolicy("auth-mfa-enrollment", 10, 300),
    ("POST", "/api/v1/auth/mfa/enrollment/confirm"): RateLimitPolicy(
        "auth-mfa-enrollment-confirm", 10, 300
    ),
    ("GET", "/api/v1/auth/mfa/status"): RateLimitPolicy("auth-mfa-status", 60, 60),
    ("POST", "/api/v1/auth/mfa/recovery-codes/regenerate"): RateLimitPolicy(
        "auth-mfa-recovery-regenerate", 5, 900
    ),
    ("POST", "/api/v1/auth/mfa/disable"): RateLimitPolicy("auth-mfa-disable", 5, 900),
}


def get_rate_limit_policy(method: str, path: str) -> RateLimitPolicy | None:
    """Return a policy only for explicitly protected method/path pairs."""
    return POLICIES.get((method.upper(), path))


def _bucket_digest(bucket_name: str, client_address: str, hash_key: str) -> str:
    message = f"{bucket_name}:{client_address}".encode()
    return hmac.new(hash_key.encode(), message, hashlib.sha256).hexdigest()


def consume_rate_limit(
    session_factory: sessionmaker,
    *,
    bucket_name: str,
    client_address: str,
    limit: int,
    window_seconds: int,
    hash_key: str,
    now: datetime | None = None,
) -> RateLimitDecision:
    """Atomically consume one fixed-window request slot across API instances."""
    if limit < 1 or window_seconds < 1:
        raise ValueError("Rate-limit values must be positive")
    if not hash_key:
        raise RuntimeError("OGNIVAR_RATE_LIMIT_HASH_KEY or OGNIVAR_BOOTSTRAP_KEY is required")

    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    else:
        current = current.astimezone(UTC)
    window_epoch = math.floor(current.timestamp() / window_seconds) * window_seconds
    window_start = datetime.fromtimestamp(window_epoch, UTC)
    reset_at = window_start + timedelta(seconds=window_seconds)
    digest = _bucket_digest(bucket_name, client_address, hash_key)

    with session_factory() as session:
        dialect = session.get_bind().dialect.name
        if dialect == "postgresql":
            insert_statement = postgresql_insert(RateLimitBucket)
        elif dialect == "sqlite":
            insert_statement = sqlite_insert(RateLimitBucket)
        else:
            raise RuntimeError(f"Unsupported database dialect for rate limiting: {dialect}")

        statement = insert_statement.values(
            bucket_key=digest,
            window_started_at=window_start,
            request_count=1,
        )
        statement = statement.on_conflict_do_update(
            index_elements=[RateLimitBucket.bucket_key],
            set_={
                "window_started_at": case(
                    (
                        RateLimitBucket.window_started_at == window_start,
                        RateLimitBucket.window_started_at,
                    ),
                    else_=window_start,
                ),
                "request_count": case(
                    (
                        RateLimitBucket.window_started_at == window_start,
                        RateLimitBucket.request_count + 1,
                    ),
                    else_=1,
                ),
            },
        ).returning(RateLimitBucket.request_count)
        count = session.scalar(statement)
        session.commit()

    retry_after = max(1, math.ceil((reset_at - current).total_seconds()))
    return RateLimitDecision(
        allowed=count <= limit,
        limit=limit,
        remaining=max(0, limit - count),
        reset_at=reset_at,
        retry_after_seconds=retry_after,
    )


def prune_expired_rate_limits(
    session_factory: sessionmaker,
    *,
    retention: timedelta = RATE_LIMIT_RETENTION,
    batch_size: int = 1000,
    now: datetime | None = None,
) -> int:
    """Delete expired buckets in bounded batches without racing a refreshed bucket."""
    if batch_size < 1:
        raise ValueError("Rate-limit cleanup batch size must be positive")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    cutoff = current - retention
    with session_factory() as session:
        expired_keys = list(
            session.scalars(
                select(RateLimitBucket.bucket_key)
                .where(RateLimitBucket.window_started_at < cutoff)
                .order_by(RateLimitBucket.window_started_at)
                .limit(batch_size)
            )
        )
        if not expired_keys:
            return 0
        result = session.execute(
            delete(RateLimitBucket).where(
                RateLimitBucket.bucket_key.in_(expired_keys),
                RateLimitBucket.window_started_at < cutoff,
            )
        )
        session.commit()
        return result.rowcount or 0
