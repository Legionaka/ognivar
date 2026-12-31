import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic.config import Config
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from alembic import command
from app.config import get_settings
from app.identity import (
    _ensure_another_owner,
    _lock_organization_membership_changes,
    password_hasher,
    redeem_email_verification_token,
    redeem_password_reset_token,
)
from app.identity_tokens import generate_identity_token
from app.models import (
    AuditEvent,
    EmailVerificationToken,
    Organization,
    OrganizationMembership,
    PasswordResetToken,
    User,
    UserSession,
)

INITIAL_PASSWORD = "initial-postgres-passphrase"


@pytest.fixture(scope="module")
def postgres_factory():
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    base_url = make_url(database_url)
    if base_url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL concurrency tests require a local disposable test database.")
    if not base_url.database or not base_url.database.endswith("_test"):
        pytest.fail("PostgreSQL concurrency tests require a database name ending in _test.")

    schema_name = f"ognivar_identity_concurrency_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url, pool_pre_ping=True)
    test_engine = None
    schema_created = False
    previous_url = os.environ.get("DATABASE_URL")
    previous_unpooled_url = os.environ.get("DATABASE_URL_UNPOOLED")
    previous_identity_key = os.environ.get("OGNIVAR_IDENTITY_TOKEN_KEY")
    try:
        with admin_engine.connect() as connection:
            database_name, server_version = connection.execute(
                text("SELECT current_database(), current_setting('server_version_num')::int")
            ).one()
        if database_name != base_url.database or server_version // 10000 != 17:
            pytest.fail(
                "PostgreSQL concurrency tests require the configured PostgreSQL 17 test DB."
            )

        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
        schema_created = True

        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema_name}"})
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        os.environ["DATABASE_URL"] = isolated_database_url
        os.environ["DATABASE_URL_UNPOOLED"] = isolated_database_url
        os.environ["OGNIVAR_IDENTITY_TOKEN_KEY"] = "postgres-identity-concurrency-key"
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        alembic_config = Config(str(repository_root / "alembic.ini"))
        alembic_config.set_main_option("script_location", str(repository_root / "alembic"))
        command.upgrade(alembic_config, "head")

        test_engine = create_engine(isolated_database_url, pool_size=5, max_overflow=5)
        yield sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False), test_engine
    finally:
        get_settings.cache_clear()
        if previous_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous_url
        if previous_unpooled_url is None:
            os.environ.pop("DATABASE_URL_UNPOOLED", None)
        else:
            os.environ["DATABASE_URL_UNPOOLED"] = previous_unpooled_url
        if previous_identity_key is None:
            os.environ.pop("OGNIVAR_IDENTITY_TOKEN_KEY", None)
        else:
            os.environ["OGNIVAR_IDENTITY_TOKEN_KEY"] = previous_identity_key
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
        admin_engine.dispose()


def _key() -> str:
    return get_settings().ognivar_identity_token_key


def _create_user(
    session_factory,
    *,
    email: str,
    verified: bool,
    organization_ids: tuple[str, ...] = (),
) -> str:
    now = datetime.now(UTC)
    user_id = str(uuid.uuid4())
    with session_factory() as session:
        for organization_id in organization_ids:
            if session.get(Organization, organization_id) is None:
                session.add(
                    Organization(
                        id=organization_id,
                        name=f"Organisation {organization_id[:8]}",
                        slug=f"org-{uuid.uuid4().hex[:12]}",
                        created_at=now,
                    )
                )
        session.add(
            User(
                id=user_id,
                email=email,
                display_name="Postgres Lifecycle User",
                password_hash=password_hasher.hash(INITIAL_PASSWORD),
                created_at=now,
                email_verified_at=now if verified else None,
            )
        )
        session.flush()
        for organization_id in organization_ids:
            session.add(
                OrganizationMembership(
                    id=str(uuid.uuid4()),
                    organization_id=organization_id,
                    user_id=user_id,
                    role="owner",
                    created_at=now,
                    updated_at=now,
                )
            )
        session.commit()
    return user_id


def _password_matches(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def test_concurrent_email_verification_redemption_is_single_use(postgres_factory):
    session_factory, _engine = postgres_factory
    organization_id = str(uuid.uuid4())
    user_id = _create_user(
        session_factory,
        email=f"verify-{uuid.uuid4().hex[:8]}@example.test",
        verified=False,
        organization_ids=(organization_id,),
    )
    token_id, raw_token, token_hash = generate_identity_token("email_verification", _key())
    now = datetime.now(UTC)
    with session_factory() as session:
        session.add(
            EmailVerificationToken(
                id=token_id,
                user_id=user_id,
                email=session.get(User, user_id).email,
                token_hash=token_hash,
                created_at=now,
                expires_at=now + timedelta(minutes=30),
            )
        )
        session.commit()

    start = threading.Barrier(4)

    def redeem():
        start.wait(timeout=10)
        with session_factory() as session:
            try:
                return ("accepted", redeem_email_verification_token(session, raw_token).id)
            except HTTPException as exc:
                return ("rejected", exc.status_code)

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _index: redeem(), range(4)))

    assert [status for status, _value in results].count("accepted") == 1
    assert [value for status, value in results if status == "rejected"] == [400, 400, 400]
    with session_factory() as session:
        token = session.get(EmailVerificationToken, token_id)
        user = session.get(User, user_id)
        assert token.consumed_at is not None
        assert user.email_verified_at is not None
        assert (
            session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.organization_id == organization_id,
                    AuditEvent.action == "identity.email_verified",
                )
            )
            == 1
        )


def test_concurrent_password_reset_redemption_is_single_use_and_revokes_all_sessions(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    first_organization_id = str(uuid.uuid4())
    second_organization_id = str(uuid.uuid4())
    user_id = _create_user(
        session_factory,
        email=f"reset-{uuid.uuid4().hex[:8]}@example.test",
        verified=True,
        organization_ids=(first_organization_id, second_organization_id),
    )
    unrelated_user_id = _create_user(
        session_factory,
        email=f"unrelated-{uuid.uuid4().hex[:8]}@example.test",
        verified=True,
        organization_ids=(first_organization_id,),
    )
    now = datetime.now(UTC)
    with session_factory() as session:
        for index, organization_id in enumerate(
            (first_organization_id, second_organization_id, first_organization_id)
        ):
            session.add(
                UserSession(
                    user_id=user_id,
                    organization_id=organization_id,
                    token_hash=f"{index:064x}",
                    created_at=now,
                    expires_at=now + timedelta(hours=2),
                )
            )
        session.add(
            UserSession(
                user_id=unrelated_user_id,
                organization_id=first_organization_id,
                token_hash=f"unrelated-{uuid.uuid4().hex}",
                created_at=now,
                expires_at=now + timedelta(hours=2),
            )
        )
        token_id, raw_token, token_hash = generate_identity_token("password_reset", _key())
        session.add(
            PasswordResetToken(
                id=token_id,
                user_id=user_id,
                email=session.get(User, user_id).email,
                token_hash=token_hash,
                created_at=now,
                expires_at=now + timedelta(minutes=30),
            )
        )
        session.commit()

    passwords = [f"replacement-postgres-passphrase-{index}" for index in range(4)]
    start = threading.Barrier(len(passwords))

    def redeem(index: int):
        start.wait(timeout=10)
        with session_factory() as session:
            try:
                return (
                    index,
                    "accepted",
                    redeem_password_reset_token(session, raw_token, passwords[index]).id,
                )
            except HTTPException as exc:
                return (index, "rejected", exc.status_code)

    with ThreadPoolExecutor(max_workers=len(passwords)) as executor:
        results = list(executor.map(redeem, range(len(passwords))))

    accepted = [result for result in results if result[1] == "accepted"]
    rejected = [result for result in results if result[1] == "rejected"]
    assert len(accepted) == 1
    assert [result[2] for result in rejected] == [400, 400, 400]
    winner_index = accepted[0][0]
    with session_factory() as session:
        user = session.get(User, user_id)
        assert _password_matches(user.password_hash, passwords[winner_index])
        for index, password in enumerate(passwords):
            if index != winner_index:
                assert not _password_matches(user.password_hash, password)
        token = session.get(PasswordResetToken, token_id)
        assert token.consumed_at is not None
        user_sessions = list(
            session.scalars(select(UserSession).where(UserSession.user_id == user_id))
        )
        assert len(user_sessions) == 3
        assert all(user_session.revoked_at is not None for user_session in user_sessions)
        unrelated_session = session.scalar(
            select(UserSession).where(UserSession.user_id == unrelated_user_id)
        )
        assert unrelated_session.revoked_at is None
        completed_events = list(
            session.scalars(
                select(AuditEvent).where(AuditEvent.action == "identity.password_reset_completed")
            )
        )
        assert {event.organization_id for event in completed_events} == {
            first_organization_id,
            second_organization_id,
        }
        assert len(completed_events) == 2


def test_outstanding_identity_token_partial_unique_indexes(postgres_factory):
    session_factory, _engine = postgres_factory
    now = datetime.now(UTC)
    user_id = _create_user(
        session_factory,
        email=f"unique-{uuid.uuid4().hex[:8]}@example.test",
        verified=True,
    )
    for token_model, purpose in (
        (EmailVerificationToken, "email_verification"),
        (PasswordResetToken, "password_reset"),
    ):
        first_id, _first_raw, first_hash = generate_identity_token(purpose, _key())
        second_id, _second_raw, second_hash = generate_identity_token(purpose, _key())
        with session_factory() as session:
            session.add(
                token_model(
                    id=first_id,
                    user_id=user_id,
                    email=session.get(User, user_id).email,
                    token_hash=first_hash,
                    created_at=now,
                    expires_at=now + timedelta(minutes=30),
                )
            )
            session.commit()
        with pytest.raises(IntegrityError):
            with session_factory() as session:
                session.add(
                    token_model(
                        id=second_id,
                        user_id=user_id,
                        email=session.get(User, user_id).email,
                        token_hash=second_hash,
                        created_at=now,
                        expires_at=now + timedelta(minutes=30),
                    )
                )
                session.commit()
        with session_factory() as session:
            stored = session.get(token_model, first_id)
            stored.revoked_at = now
            session.commit()
        with session_factory() as session:
            session.add(
                token_model(
                    id=second_id,
                    user_id=user_id,
                    email=session.get(User, user_id).email,
                    token_hash=second_hash,
                    created_at=now,
                    expires_at=now + timedelta(minutes=30),
                )
            )
            session.commit()
        with session_factory() as session:
            assert session.get(token_model, second_id) is not None


def test_concurrent_owner_changes_cannot_remove_the_last_owner(postgres_factory):
    session_factory, _engine = postgres_factory
    organization_id = str(uuid.uuid4())
    first_user_id = _create_user(
        session_factory,
        email=f"owner-a-{uuid.uuid4().hex[:8]}@example.test",
        verified=True,
        organization_ids=(organization_id,),
    )
    second_user_id = _create_user(
        session_factory,
        email=f"owner-b-{uuid.uuid4().hex[:8]}@example.test",
        verified=True,
        organization_ids=(organization_id,),
    )
    start = threading.Barrier(2)

    def demote_owner(user_id: str):
        start.wait(timeout=10)
        with session_factory() as session:
            _lock_organization_membership_changes(session, organization_id)
            target = session.scalar(
                select(OrganizationMembership).where(
                    OrganizationMembership.organization_id == organization_id,
                    OrganizationMembership.user_id == user_id,
                )
            )
            assert target is not None
            try:
                _ensure_another_owner(session, organization_id, target)
            except HTTPException as exc:
                session.rollback()
                return ("rejected", exc.status_code)
            target.role = "admin"
            session.commit()
            return ("demoted", 200)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(demote_owner, (first_user_id, second_user_id)))

    assert sorted(result[0] for result in results) == ["demoted", "rejected"]
    assert sum(result[1] == 409 for result in results) == 1
    with session_factory() as session:
        remaining_owners = session.scalar(
            select(func.count(OrganizationMembership.id)).where(
                OrganizationMembership.organization_id == organization_id,
                OrganizationMembership.role == "owner",
            )
        )
    assert remaining_owners == 1
