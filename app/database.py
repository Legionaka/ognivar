from collections.abc import Generator
from threading import RLock

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.config import get_settings, is_neon_pooled_url, normalize_database_url


class Base(DeclarativeBase):
    pass


def build_engine(database_url: str | None = None):
    settings = get_settings()
    url = normalize_database_url(database_url or settings.database_url)
    parsed_url = make_url(url)
    backend = parsed_url.get_backend_name()
    connect_args = {"check_same_thread": False} if backend == "sqlite" else {}
    engine_options = {"pool_pre_ping": True, "connect_args": connect_args}

    if backend == "postgresql":
        # Bound connection establishment even when a database endpoint is degraded.
        url = parsed_url.set(
            query={
                **parsed_url.query,
                "connect_timeout": str(settings.database_connect_timeout_seconds),
            }
        )
        if is_neon_pooled_url(url.render_as_string(hide_password=False)):
            # Neon already pools server connections through PgBouncer. Avoid
            # adding a second client-side pool in front of its transaction pooler.
            engine_options["poolclass"] = NullPool
        else:
            # Keep direct/local PostgreSQL connections bounded and recycle
            # long-lived connections before infrastructure idle timeouts.
            engine_options.update(
                pool_size=settings.database_pool_size,
                max_overflow=settings.database_max_overflow,
                pool_timeout=settings.database_pool_timeout_seconds,
                pool_recycle=settings.database_pool_recycle_seconds,
            )

    return create_engine(url, **engine_options)


_engine_lock = RLock()
_engine = None
_session_factory: sessionmaker | None = None


def get_engine():
    global _engine
    with _engine_lock:
        if _engine is None:
            _engine = build_engine()
        return _engine


def get_session_factory() -> sessionmaker:
    global _session_factory
    with _engine_lock:
        if _session_factory is None:
            _session_factory = sessionmaker(
                bind=get_engine(), autoflush=False, expire_on_commit=False
            )
        return _session_factory


class _LazySessionFactory:
    """Create sessions from the lazily initialized engine without connecting at import time."""

    def __call__(self, *args, **kwargs) -> Session:
        return get_session_factory()(*args, **kwargs)


SessionLocal = _LazySessionFactory()


def dispose_engine() -> None:
    """Release pooled connections and allow a subsequent runtime to initialize a fresh engine."""
    global _engine, _session_factory
    with _engine_lock:
        engine = _engine
        _engine = None
        _session_factory = None
    if engine is not None:
        engine.dispose()


def get_session() -> Generator[Session, None, None]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
