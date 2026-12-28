import hashlib
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import create_app
from app.database import Base, get_session
from app.models import APIKey, Organization

DEFAULT_TEST_KEY = "test-secret-key"
DEFAULT_TEST_ORGANIZATION_ID = "test-default-organization"


@pytest.fixture
def session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with factory() as session:
        organization = Organization(
            id=DEFAULT_TEST_ORGANIZATION_ID,
            name="Default Organization",
            slug="default",
            created_at=datetime.now(UTC),
        )
        session.add(organization)
        session.add(
            APIKey(
                id="test-default-api-key",
                organization_id=DEFAULT_TEST_ORGANIZATION_ID,
                name="Test owner key",
                key_prefix=DEFAULT_TEST_KEY[:12],
                key_hash=hashlib.sha256(DEFAULT_TEST_KEY.encode("utf-8")).hexdigest(),
                scopes=[
                    "monitor:read",
                    "monitor:write",
                    "keys:manage",
                    "notifications:read",
                    "notifications:manage",
                    "deployments:read",
                    "deployments:manage",
                    "telemetry:read",
                    "telemetry:write",
                    "slos:read",
                    "slos:write",
                    "oncall:read",
                    "oncall:manage",
                ],
                created_at=datetime.now(UTC),
            )
        )
        session.commit()
    yield factory
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def client(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_BOOTSTRAP_KEY", "test-bootstrap-secret")
    from app.config import get_settings

    get_settings.cache_clear()
    application = create_app()
    application.state.rate_limit_session_factory = session_factory

    def override_session():
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_session] = override_session
    with TestClient(application) as test_client:
        test_client.headers.update({"X-API-Key": DEFAULT_TEST_KEY})
        yield test_client
    get_settings.cache_clear()
