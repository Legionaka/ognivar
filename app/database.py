from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.config import get_settings, is_neon_pooled_url, normalize_database_url


class Base(DeclarativeBase):
    pass


def build_engine(database_url: str | None = None):
    url = normalize_database_url(database_url or get_settings().database_url)
    parsed_url = make_url(url)
    connect_args = {"check_same_thread": False} if parsed_url.get_backend_name() == "sqlite" else {}
    engine_options = {"pool_pre_ping": True, "connect_args": connect_args}

    if parsed_url.get_backend_name() == "postgresql":
        if is_neon_pooled_url(url):
            # Neon already pools server connections through PgBouncer. Avoid
            # adding a second client-side pool in front of its transaction pooler.
            engine_options["poolclass"] = NullPool
        else:
            # Keep direct/local PostgreSQL connections bounded and validate
            # returned connections before reuse.
            engine_options.update(pool_size=5, max_overflow=0)

    return create_engine(url, **engine_options)


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_session() -> Generator[Session, None, None]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
