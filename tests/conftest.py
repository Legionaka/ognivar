import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import create_app
from app.database import Base, get_session


@pytest.fixture

def session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    yield factory
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture

def client(session_factory, monkeypatch):
    monkeypatch.setenv("OGNIVAR_API_KEY", "test-secret-key")
    from app.config import get_settings
    get_settings.cache_clear()

    application = create_app()

    def override_session():
        with session_factory() as session:
            yield session

    application.dependency_overrides[get_session] = override_session
    with TestClient(application) as test_client:
        test_client.headers.update({"X-API-Key": "test-secret-key"})
        yield test_client
    get_settings.cache_clear()
