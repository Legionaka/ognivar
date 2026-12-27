from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import RateLimitBucket
from app.rate_limiting import consume_rate_limit, prune_expired_rate_limits


def test_login_route_is_throttled_and_forwarded_for_is_not_trusted(client):
    responses = [
        client.post(
            "/api/v1/auth/login",
            json={},
            headers={"X-Forwarded-For": f"198.51.100.{index}"},
        )
        for index in range(5)
    ]
    assert all(response.status_code == 422 for response in responses)

    limited = client.post(
        "/api/v1/auth/login",
        json={},
        headers={"X-Forwarded-For": "203.0.113.250"},
    )
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Too many requests. Try again later."
    assert limited.headers["retry-after"]
    assert limited.headers["x-ratelimit-limit"] == "5"
    assert limited.headers["x-ratelimit-remaining"] == "0"


def test_rate_limit_bucket_resets_at_the_next_fixed_window(session_factory):
    now = datetime(2026, 12, 27, 12, 0, 10, tzinfo=UTC)
    first = consume_rate_limit(
        session_factory,
        bucket_name="test",
        client_address="192.0.2.10",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now,
    )
    second = consume_rate_limit(
        session_factory,
        bucket_name="test",
        client_address="192.0.2.10",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now + timedelta(seconds=20),
    )
    blocked = consume_rate_limit(
        session_factory,
        bucket_name="test",
        client_address="192.0.2.10",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now + timedelta(seconds=30),
    )
    reset = consume_rate_limit(
        session_factory,
        bucket_name="test",
        client_address="192.0.2.10",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now + timedelta(seconds=60),
    )

    assert first.allowed and second.allowed
    assert not blocked.allowed
    assert reset.allowed
    assert reset.remaining == 1


def test_rate_limit_cleanup_removes_only_expired_buckets(session_factory):
    now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
    consume_rate_limit(
        session_factory,
        bucket_name="old",
        client_address="192.0.2.11",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now - timedelta(days=2),
    )
    consume_rate_limit(
        session_factory,
        bucket_name="fresh",
        client_address="192.0.2.12",
        limit=2,
        window_seconds=60,
        hash_key="test-hmac-key",
        now=now,
    )

    deleted = prune_expired_rate_limits(session_factory, now=now, batch_size=10)
    with session_factory() as session:
        buckets = list(session.scalars(select(RateLimitBucket)))

    assert deleted == 1
    assert len(buckets) == 1


def test_rate_limit_fails_closed_when_database_is_unavailable(client):
    def unavailable_session_factory():
        raise RuntimeError("database unavailable")

    client.app.state.rate_limit_session_factory = unavailable_session_factory
    response = client.post("/api/v1/auth/login", json={})
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
