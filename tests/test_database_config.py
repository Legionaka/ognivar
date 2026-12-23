from types import SimpleNamespace

import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from app import config
from app.config import (
    get_settings,
    is_neon_pooled_url,
    normalize_database_url,
    require_direct_migration_url,
)
from app.database import build_engine


@pytest.mark.parametrize(
    "hostname",
    [
        "ep-test-pooler.us-east-2.aws.neon.tech",
        "ep-test.us-east-2.aws.neon.tech",
    ],
)
def test_normalize_neon_url_uses_discovered_ca_file_for_verified_tls(
    monkeypatch, tmp_path, hostname
):
    ca_bundle_path = tmp_path / "ca-bundle.pem"
    ca_bundle_path.write_text("test CA bundle", encoding="utf-8")
    monkeypatch.setattr(
        config.ssl,
        "get_default_verify_paths",
        lambda: SimpleNamespace(cafile=str(ca_bundle_path)),
    )
    normalized = normalize_database_url(
        f"postgres://ognivar:example-password@{hostname}/"
        "ognivar?sslmode=require&channel_binding=require"
    )
    url = make_url(normalized)

    assert url.drivername == "postgresql+psycopg"
    assert url.username == "ognivar"
    assert url.password == "example-password"
    assert url.query["sslmode"] == "verify-full"
    assert url.query["sslrootcert"] == str(ca_bundle_path)
    assert url.query["channel_binding"] == "require"


@pytest.mark.parametrize(
    "hostname",
    [
        "ep-test-pooler.us-east-2.aws.neon.tech",
        "ep-test.us-east-2.aws.neon.tech",
    ],
)
@pytest.mark.parametrize("ca_path_kind", ["missing", "directory", "none"])
def test_normalize_neon_url_falls_back_for_unusable_ca_file(
    monkeypatch, tmp_path, hostname, ca_path_kind
):
    if ca_path_kind == "missing":
        ca_path = str(tmp_path / "missing-ca.pem")
    elif ca_path_kind == "directory":
        ca_path = str(tmp_path)
    else:
        ca_path = None
    monkeypatch.setattr(
        config.ssl,
        "get_default_verify_paths",
        lambda: SimpleNamespace(cafile=ca_path),
    )

    url = make_url(normalize_database_url(f"postgresql://{hostname}/ognivar"))

    assert url.query["sslrootcert"] == "system"
    assert url.query["sslmode"] == "verify-full"
    assert url.query["channel_binding"] == "require"
    assert url.drivername == "postgresql+psycopg"


def test_normalize_legacy_postgres_scheme_for_psycopg3():
    normalized = normalize_database_url("postgres://user:password@localhost:5432/ognivar")
    url = make_url(normalized)

    assert url.drivername == "postgresql+psycopg"
    assert url.host == "localhost"
    assert url.query == {}


def test_non_neon_postgres_url_keeps_existing_query_options():
    normalized = normalize_database_url(
        "postgresql://user:password@localhost:5432/ognivar?sslmode=disable"
    )
    url = make_url(normalized)

    assert url.drivername == "postgresql+psycopg"
    assert url.query["sslmode"] == "disable"
    assert "sslrootcert" not in url.query


def test_is_neon_pooled_url_identifies_pooler_hostname():
    assert is_neon_pooled_url(
        "postgresql://user:password@ep-test-pooler.us-east-2.aws.neon.tech/ognivar"
    )
    assert not is_neon_pooled_url(
        "postgresql://user:password@ep-test.us-east-2.aws.neon.tech/ognivar"
    )
    assert not is_neon_pooled_url("postgresql://user:password@localhost/ognivar")


def test_migrations_reject_neon_pooled_connection_url():
    pooled_url = "postgresql+psycopg://user:password@ep-test-pooler.us-east-2.aws.neon.tech/ognivar"
    with pytest.raises(ValueError, match="direct hostname"):
        require_direct_migration_url(pooled_url)


def test_get_settings_uses_separate_neon_migration_url(monkeypatch, tmp_path):
    ca_bundle_path = tmp_path / "ca-bundle.pem"
    ca_bundle_path.write_text("test CA bundle", encoding="utf-8")
    monkeypatch.setattr(
        config.ssl,
        "get_default_verify_paths",
        lambda: SimpleNamespace(cafile=str(ca_bundle_path)),
    )
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://app:password@ep-test-pooler.us-east-2.aws.neon.tech/ognivar",
    )
    monkeypatch.setenv(
        "DATABASE_URL_UNPOOLED",
        "postgresql://migrator:password@ep-test.us-east-2.aws.neon.tech/ognivar",
    )
    get_settings.cache_clear()
    try:
        settings = get_settings()
        app_url = make_url(settings.database_url)
        migration_url = make_url(settings.database_url_unpooled)

        assert app_url.host == "ep-test-pooler.us-east-2.aws.neon.tech"
        assert migration_url.host == "ep-test.us-east-2.aws.neon.tech"
        assert app_url.drivername == migration_url.drivername == "postgresql+psycopg"
        assert app_url.query["sslmode"] == migration_url.query["sslmode"] == "verify-full"
        assert (
            app_url.query["sslrootcert"]
            == migration_url.query["sslrootcert"]
            == str(ca_bundle_path)
        )
        assert (
            app_url.query["channel_binding"] == migration_url.query["channel_binding"] == "require"
        )
    finally:
        get_settings.cache_clear()


def test_get_settings_falls_back_to_database_url_for_local_compose(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:password@db:5432/ognivar")
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", "")
    get_settings.cache_clear()
    try:
        settings = get_settings()
        assert settings.database_url_unpooled == settings.database_url
    finally:
        get_settings.cache_clear()


def test_build_engine_uses_bounded_pre_ping_pool_for_local_postgres():
    engine = build_engine("postgresql+psycopg://user:password@localhost/ognivar")
    try:
        assert engine.pool.size() == 5
        assert engine.pool._max_overflow == 0
        assert engine.pool._pre_ping is True
    finally:
        engine.dispose()


def test_build_engine_disables_client_pooling_for_neon_pooler():
    engine = build_engine(
        "postgresql+psycopg://user:password@ep-test-pooler.us-east-2.aws.neon.tech/ognivar"
    )
    try:
        assert isinstance(engine.pool, NullPool)
        assert engine.url.query["sslmode"] == "verify-full"
        assert engine.url.query["channel_binding"] == "require"
    finally:
        engine.dispose()
