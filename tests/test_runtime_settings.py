import pytest
from sqlalchemy.pool import NullPool

from app.config import get_settings
from app.database import build_engine


@pytest.fixture(autouse=True)
def clear_settings_cache():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_runtime_settings_parse_database_pool_limits_and_timeouts(monkeypatch):
    monkeypatch.setenv("DATABASE_POOL_SIZE", "8")
    monkeypatch.setenv("DATABASE_MAX_OVERFLOW", "2")
    monkeypatch.setenv("DATABASE_POOL_TIMEOUT_SECONDS", "12.5")
    monkeypatch.setenv("DATABASE_POOL_RECYCLE_SECONDS", "900")
    monkeypatch.setenv("DATABASE_CONNECT_TIMEOUT_SECONDS", "7")

    settings = get_settings()

    assert settings.database_pool_size == 8
    assert settings.database_max_overflow == 2
    assert settings.database_pool_timeout_seconds == 12.5
    assert settings.database_pool_recycle_seconds == 900
    assert settings.database_connect_timeout_seconds == 7


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("DATABASE_POOL_SIZE", "0", "DATABASE_POOL_SIZE"),
        ("DATABASE_POOL_SIZE", "51", "DATABASE_POOL_SIZE"),
        ("DATABASE_MAX_OVERFLOW", "-1", "DATABASE_MAX_OVERFLOW"),
        ("DATABASE_POOL_TIMEOUT_SECONDS", "nan", "DATABASE_POOL_TIMEOUT_SECONDS"),
        ("DATABASE_POOL_TIMEOUT_SECONDS", "0", "DATABASE_POOL_TIMEOUT_SECONDS"),
        ("DATABASE_POOL_RECYCLE_SECONDS", "0", "DATABASE_POOL_RECYCLE_SECONDS"),
        ("DATABASE_CONNECT_TIMEOUT_SECONDS", "61", "DATABASE_CONNECT_TIMEOUT_SECONDS"),
        ("WORKER_POLL_SECONDS", "inf", "WORKER_POLL_SECONDS"),
        ("CHECK_TIMEOUT_SECONDS", "-1", "CHECK_TIMEOUT_SECONDS"),
        ("MAX_CHECK_BATCH", "0", "MAX_CHECK_BATCH"),
    ],
)
def test_runtime_settings_reject_invalid_limits(monkeypatch, name, value, message):
    monkeypatch.setenv(name, value)

    with pytest.raises(ValueError, match=message):
        get_settings()


def test_runtime_settings_accept_trusted_proxy_ips_and_cidrs(monkeypatch):
    monkeypatch.setenv("OGNIVAR_TRUSTED_PROXY_HOSTS", "10.0.0.4, 2001:db8::/64,10.0.0.4")

    assert get_settings().trusted_proxy_hosts == "10.0.0.4,2001:db8::/64"


@pytest.mark.parametrize("value", ["*", "0.0.0.0/0", "not-an-ip", ""])
def test_runtime_settings_reject_unsafe_or_invalid_proxy_allowlists(monkeypatch, value):
    monkeypatch.setenv("OGNIVAR_TRUSTED_PROXY_HOSTS", value)

    with pytest.raises(ValueError, match="OGNIVAR_TRUSTED_PROXY_HOSTS"):
        get_settings()


def test_local_postgres_engine_uses_configured_pool_and_connect_timeout(monkeypatch):
    monkeypatch.setenv("DATABASE_POOL_SIZE", "3")
    monkeypatch.setenv("DATABASE_MAX_OVERFLOW", "1")
    monkeypatch.setenv("DATABASE_POOL_TIMEOUT_SECONDS", "9")
    monkeypatch.setenv("DATABASE_POOL_RECYCLE_SECONDS", "600")
    monkeypatch.setenv("DATABASE_CONNECT_TIMEOUT_SECONDS", "6")

    engine = build_engine("postgresql+psycopg://user:password@localhost/ognivar")
    try:
        assert engine.pool.size() == 3
        assert engine.pool._max_overflow == 1
        assert engine.pool._timeout == 9
        assert engine.pool._recycle == 600
        assert engine.url.query["connect_timeout"] == "6"
        _, connect_args = engine.dialect.create_connect_args(engine.url)
        assert connect_args["connect_timeout"] == "6"
    finally:
        engine.dispose()


def test_neon_pooler_keeps_null_pool_and_uses_connect_timeout(monkeypatch):
    monkeypatch.setenv("DATABASE_CONNECT_TIMEOUT_SECONDS", "4")
    engine = build_engine(
        "postgresql+psycopg://user:password@ep-test-pooler.us-east-2.aws.neon.tech/ognivar"
    )
    try:
        assert isinstance(engine.pool, NullPool)
        assert engine.url.query["connect_timeout"] == "4"
        _, connect_args = engine.dialect.create_connect_args(engine.url)
        assert connect_args["connect_timeout"] == "4"
        assert engine.url.query["sslmode"] == "verify-full"
        assert engine.url.query["channel_binding"] == "require"
    finally:
        engine.dispose()


def test_custom_engine_url_does_not_leak_database_password_in_repr():
    engine = build_engine("postgresql+psycopg://user:secret-password@localhost/ognivar")
    try:
        assert "secret-password" not in str(engine.url)
        assert engine.url.password == "secret-password"
    finally:
        engine.dispose()
