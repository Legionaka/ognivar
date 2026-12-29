import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic.config import Config
from fastapi import HTTPException, Response
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from alembic import command
from app.auth import Principal
from app.config import get_settings
from app.identity import password_hasher, verify_mfa_login
from app.mfa import create_login_challenge
from app.mfa_api import disable_mfa_for_current_user
from app.mfa_crypto import (
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    hash_mfa_challenge_token,
)
from app.models import (
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    Organization,
    OrganizationMembership,
    User,
    UserSession,
)
from app.schemas import MFADisableRequest, MFAVerifyRequest

PASSWORD = "postgres-mfa-test-passphrase"
TEST_ENCRYPTION_KEY = "M" * 40
RATE_LIMIT_HASH_KEY = "postgres-mfa-rate-limit-hash-key"
_PASSWORD_HASH: str | None = None


def _postgres_test_url() -> str:
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")
    base_url = make_url(database_url)
    if base_url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL MFA tests require a local disposable test database.")
    if not base_url.database or not base_url.database.endswith("_test"):
        pytest.fail("PostgreSQL MFA tests require a database name ending in _test.")
    return database_url


def _assert_postgres_17(connection) -> None:
    database_name, server_version = connection.execute(
        text("SELECT current_database(), current_setting('server_version_num')::int")
    ).one()
    base_url = make_url(_postgres_test_url())
    if database_name != base_url.database:
        pytest.fail("PostgreSQL MFA tests connected to an unexpected database.")
    if server_version // 10000 != 17:
        pytest.skip("PostgreSQL MFA tests require PostgreSQL 17.")


@pytest.fixture(scope="module")
def postgres_factory():
    database_url = _postgres_test_url()
    base_url = make_url(database_url)
    schema_name = f"ognivar_mfa_concurrency_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url, pool_pre_ping=True)
    test_engine = None
    schema_created = False
    previous_values = {
        name: os.environ.get(name)
        for name in (
            "DATABASE_URL",
            "DATABASE_URL_UNPOOLED",
            "OGNIVAR_MFA_ENCRYPTION_KEY",
            "OGNIVAR_RATE_LIMIT_HASH_KEY",
        )
    }
    try:
        with admin_engine.connect() as connection:
            _assert_postgres_17(connection)

        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
        schema_created = True

        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema_name}"})
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        os.environ["DATABASE_URL"] = isolated_database_url
        os.environ["DATABASE_URL_UNPOOLED"] = isolated_database_url
        os.environ["OGNIVAR_MFA_ENCRYPTION_KEY"] = TEST_ENCRYPTION_KEY
        os.environ["OGNIVAR_RATE_LIMIT_HASH_KEY"] = RATE_LIMIT_HASH_KEY
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        alembic_config = Config(str(repository_root / "alembic.ini"))
        alembic_config.set_main_option("script_location", str(repository_root / "alembic"))
        command.upgrade(alembic_config, "head")

        test_engine = create_engine(isolated_database_url, pool_size=10, max_overflow=10)
        yield sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False), test_engine
    finally:
        get_settings.cache_clear()
        for name, previous_value in previous_values.items():
            if previous_value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = previous_value
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
        admin_engine.dispose()


def _password_hash() -> str:
    global _PASSWORD_HASH
    if _PASSWORD_HASH is None:
        _PASSWORD_HASH = password_hasher.hash(PASSWORD)
    return _PASSWORD_HASH


def _totp_code(secret: str, at_time: datetime | None = None) -> str:
    return generate_totp_code(secret, at_time=at_time or datetime.now(UTC))


def _request(session_factory) -> Request:
    app = SimpleNamespace(
        state=SimpleNamespace(rate_limit_session_factory=session_factory),
    )
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/mfa/verify",
            "headers": [],
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("127.0.0.1", 12345),
            "app": app,
        }
    )


def _create_mfa_user(
    session_factory,
    *,
    recovery_count: int = 10,
    confirmed: bool = True,
):
    now = datetime.now(UTC)
    organization_id = str(uuid.uuid4())
    user_id = str(uuid.uuid4())
    membership_id = str(uuid.uuid4())
    credential_id = str(uuid.uuid4())
    session_id = str(uuid.uuid4())
    email = f"mfa-{uuid.uuid4().hex[:10]}@example.com"
    secret = generate_totp_secret()
    ciphertext = encrypt_totp_secret(secret, user_id=user_id)
    display_codes, code_hashes = generate_recovery_codes(count=recovery_count)
    with session_factory() as session:
        session.add(
            Organization(
                id=organization_id,
                name="MFA PostgreSQL Organisation",
                slug=f"mfa-pg-{uuid.uuid4().hex[:12]}",
                created_at=now,
            )
        )
        session.flush()
        session.add(
            User(
                id=user_id,
                email=email,
                display_name="MFA PostgreSQL User",
                password_hash=_password_hash(),
                created_at=now,
                email_verified_at=now,
            )
        )
        session.flush()
        session.add(
            OrganizationMembership(
                id=membership_id,
                organization_id=organization_id,
                user_id=user_id,
                role="owner",
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            UserSession(
                id=session_id,
                user_id=user_id,
                organization_id=organization_id,
                token_hash=f"{uuid.uuid4().hex}{uuid.uuid4().hex}",
                created_at=now,
                expires_at=now + timedelta(hours=2),
            )
        )
        session.flush()
        session.add(
            MFACredential(
                id=credential_id,
                user_id=user_id,
                secret_ciphertext=ciphertext,
                created_at=now,
                updated_at=now,
                confirmed_at=now if confirmed else None,
            )
        )
        session.flush()
        for code_hash in code_hashes:
            session.add(
                MFARecoveryCode(
                    credential_id=credential_id,
                    code_hash=code_hash,
                    created_at=now,
                )
            )
        session.commit()
    return {
        "id": user_id,
        "email": email,
        "organization_id": organization_id,
        "membership_id": membership_id,
        "credential_id": credential_id,
        "session_id": session_id,
        "secret": secret,
        "recovery_codes": display_codes,
    }


def _create_challenge(session_factory, user: dict, *, now: datetime | None = None):
    timestamp = now or datetime.now(UTC)
    with session_factory() as session:
        challenge, raw_token = create_login_challenge(
            session,
            user_id=user["id"],
            organization_id=user["organization_id"],
            now=timestamp,
        )
        challenge_id = challenge.id
        session.commit()
    return raw_token, challenge_id


def _invoke_verify(session_factory, challenge_token: str, code: str):
    with session_factory() as session:
        try:
            result = verify_mfa_login(
                MFAVerifyRequest(challenge_token=challenge_token, code=code),
                _request(session_factory),
                Response(),
                session,
            )
            return ("accepted", result.token)
        except HTTPException as exc:
            return ("rejected", exc.status_code)
        except Exception as exc:  # pragma: no cover - asserted against in concurrency test
            return ("error", exc)


def _invoke_disable(session_factory, user: dict, password: str, code: str):
    with session_factory() as session:
        db_user = session.get(User, user["id"])
        membership = session.get(OrganizationMembership, user["membership_id"])
        session_row = session.get(UserSession, user["session_id"])
        principal = Principal(
            organization_id=user["organization_id"],
            scopes=frozenset(),
            user=db_user,
            membership=membership,
            session=session_row,
        )
        try:
            result = disable_mfa_for_current_user(
                MFADisableRequest(password=password, code=code),
                _request(session_factory),
                Response(),
                principal,
                session,
            )
            return ("accepted", result.detail)
        except HTTPException as exc:
            return ("rejected", exc.status_code)
        except Exception as exc:  # pragma: no cover - asserted against in concurrency test
            return ("error", exc)


def _run_concurrently(targets: dict[str, callable]):
    barrier = threading.Barrier(len(targets))
    results: dict[str, object] = {}

    def runner(name: str, target):
        barrier.wait(timeout=15)
        results[name] = target()

    threads = [
        threading.Thread(target=runner, args=(name, target), name=f"mfa-{name}-thread")
        for name, target in targets.items()
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads), "Concurrent MFA operation hung"
    return results


def _session_count(session_factory, user_id: str) -> int:
    with session_factory() as session:
        return int(
            session.scalar(select(func.count(UserSession.id)).where(UserSession.user_id == user_id))
            or 0
        )


def test_concurrent_verify_of_one_challenge_with_same_totp_accepts_exactly_one(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory)
    raw_token, challenge_id = _create_challenge(session_factory, user)
    code = _totp_code(user["secret"])

    def attempt():
        return _invoke_verify(session_factory, raw_token, code)

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _index: attempt(), range(4)))

    assert [result[0] for result in results].count("accepted") == 1
    assert sorted(result[1] for result in results if result[0] == "rejected") == [
        401,
        401,
        401,
    ]
    assert _session_count(session_factory, user["id"]) == 2
    with session_factory() as session:
        challenge = session.get(MFALoginChallenge, challenge_id)
        assert challenge.consumed_at is not None
        assert challenge.attempt_count == 0
        credential = session.get(MFACredential, user["credential_id"])
        assert credential.last_used_totp_counter is not None


def test_concurrent_consumption_of_one_challenge_with_distinct_recovery_codes_accepts_one(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory, recovery_count=4)
    raw_token, challenge_id = _create_challenge(session_factory, user)
    codes = user["recovery_codes"][:4]
    assert len(set(codes)) == 4

    def attempt(code: str):
        return _invoke_verify(session_factory, raw_token, code)

    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(attempt, codes))

    assert [result[0] for result in results].count("accepted") == 1
    assert sorted(result[1] for result in results if result[0] == "rejected") == [
        401,
        401,
        401,
    ]
    assert _session_count(session_factory, user["id"]) == 2
    with session_factory() as session:
        challenge = session.get(MFALoginChallenge, challenge_id)
        assert challenge.consumed_at is not None
        consumed = session.scalar(
            select(func.count())
            .select_from(MFARecoveryCode)
            .where(
                MFARecoveryCode.credential_id == user["credential_id"],
                MFARecoveryCode.consumed_at.is_not(None),
            )
        )
        assert consumed == 1


def test_concurrent_same_recovery_code_across_two_challenges_accepts_exactly_one(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory, recovery_count=2)
    first_token, first_challenge_id = _create_challenge(session_factory, user)
    second_token, second_challenge_id = _create_challenge(session_factory, user)
    code = user["recovery_codes"][0]

    start = threading.Barrier(2)

    def attempt(raw_token: str):
        start.wait(timeout=15)
        return _invoke_verify(session_factory, raw_token, code)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(attempt, (first_token, second_token)))

    assert [result[0] for result in results].count("accepted") == 1
    assert [result[1] for result in results if result[0] == "rejected"] == [401]
    assert _session_count(session_factory, user["id"]) == 2
    with session_factory() as session:
        consumed = session.scalar(
            select(func.count())
            .select_from(MFARecoveryCode)
            .where(
                MFARecoveryCode.credential_id == user["credential_id"],
                MFARecoveryCode.consumed_at.is_not(None),
            )
        )
        assert consumed == 1
        challenges = [
            session.get(MFALoginChallenge, first_challenge_id),
            session.get(MFALoginChallenge, second_challenge_id),
        ]
        assert sum(challenge.consumed_at is not None for challenge in challenges) == 1


def test_concurrent_same_totp_across_two_challenges_accepts_exactly_one(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory)
    first_token, first_challenge_id = _create_challenge(session_factory, user)
    second_token, second_challenge_id = _create_challenge(session_factory, user)
    code = _totp_code(user["secret"])

    start = threading.Barrier(2)

    def attempt(raw_token: str):
        start.wait(timeout=15)
        return _invoke_verify(session_factory, raw_token, code)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(attempt, (first_token, second_token)))

    assert [result[0] for result in results].count("accepted") == 1
    assert [result[1] for result in results if result[0] == "rejected"] == [401]
    assert _session_count(session_factory, user["id"]) == 2
    with session_factory() as session:
        credential = session.get(MFACredential, user["credential_id"])
        assert credential.last_used_totp_counter is not None
        challenges = [
            session.get(MFALoginChallenge, first_challenge_id),
            session.get(MFALoginChallenge, second_challenge_id),
        ]
        assert sum(challenge.consumed_at is not None for challenge in challenges) == 1


def test_concurrent_verify_and_disable_do_not_deadlock_or_return_server_error(
    postgres_factory,
    monkeypatch,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory, recovery_count=2)
    raw_token, challenge_id = _create_challenge(session_factory, user)
    verify_code = _totp_code(user["secret"])
    disable_code = user["recovery_codes"][0]

    from app import identity as identity_module
    from app import mfa_api as mfa_api_module
    from app.mfa import verify_second_factor as real_verify_second_factor

    credential_locked = threading.Event()
    verify_entered_second_factor = threading.Event()

    def coordinated_verify_second_factor(db, *, user_id, code, now=None, allow_recovery=True):
        current_name = threading.current_thread().name
        if current_name == "mfa-verify-thread":
            # Verify has not locked the credential yet; disable is allowed to take
            # its credential-first lock order and revoke the challenge first.
            verify_entered_second_factor.set()
            if not credential_locked.wait(timeout=15):
                raise RuntimeError("Disable thread did not lock the credential")
            return real_verify_second_factor(
                db,
                user_id=user_id,
                code=code,
                now=now,
                allow_recovery=allow_recovery,
            )
        result = real_verify_second_factor(
            db,
            user_id=user_id,
            code=code,
            now=now,
            allow_recovery=allow_recovery,
        )
        if current_name == "mfa-disable-thread":
            # The disable transaction holds the credential row lock until commit.
            credential_locked.set()
        return result

    monkeypatch.setattr(
        identity_module,
        "verify_second_factor",
        coordinated_verify_second_factor,
    )
    monkeypatch.setattr(
        mfa_api_module,
        "verify_second_factor",
        coordinated_verify_second_factor,
    )

    def verify_attempt():
        return _invoke_verify(session_factory, raw_token, verify_code)

    def disable_attempt():
        assert verify_entered_second_factor.wait(timeout=15)
        return _invoke_disable(session_factory, user, PASSWORD, disable_code)

    results = _run_concurrently(
        {
            "verify": verify_attempt,
            "disable": disable_attempt,
        }
    )

    for name, result in results.items():
        kind, value = result
        if kind == "error":
            raise AssertionError(
                f"Concurrent MFA {name} failed with a non-HTTP error (possible deadlock): "
                f"{type(value).__name__}: {value}"
            )
        if kind == "rejected":
            assert value < 500, f"Concurrent MFA {name} returned {value}"

    with session_factory() as session:
        challenge = session.get(MFALoginChallenge, challenge_id)
        assert challenge is not None


def test_postgresql_17_mfa_migration_upgrade_downgrade_and_reupgrade(monkeypatch):
    database_url = _postgres_test_url()
    base_url = make_url(database_url)

    from app.config import get_settings

    schema_name = f"ognivar_mfa_migration_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url, pool_pre_ping=True)
    migration_engine = None
    schema_created = False
    get_settings.cache_clear()
    try:
        with admin_engine.connect() as connection:
            _assert_postgres_17(connection)
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))
        schema_created = True

        isolated_url = base_url.update_query_dict({"options": f"-csearch_path={schema_name}"})
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", isolated_database_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_database_url)
        monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", TEST_ENCRYPTION_KEY)
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        config = Config(str(repository_root / "alembic.ini"))
        config.set_main_option("script_location", str(repository_root / "alembic"))
        migration_engine = create_engine(isolated_database_url)

        command.upgrade(config, "0020_identity_lifecycle_security")
        assert not inspect(migration_engine).has_table("mfa_credentials")
        assert not inspect(migration_engine).has_table("mfa_recovery_codes")
        assert not inspect(migration_engine).has_table("mfa_login_challenges")

        organization_id = str(uuid.uuid4())
        now = datetime.now(UTC)
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO organizations (id, name, slug, created_at)
                    VALUES (:organization_id, 'MFA Migration Org', :slug, :now)
                    """
                ),
                {
                    "organization_id": organization_id,
                    "slug": f"mfa-migration-{uuid.uuid4().hex[:10]}",
                    "now": now,
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'pg-mfa-existing-user', 'pg-mfa-existing@example.test',
                        'Existing PG User', '$argon2id$existing', :now, NULL
                    )
                    """
                ),
                {"now": now},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO organization_memberships (
                        id, organization_id, user_id, role, created_at, updated_at
                    ) VALUES (
                        'pg-mfa-existing-membership', :organization_id,
                        'pg-mfa-existing-user', 'owner', :now, :now
                    )
                    """
                ),
                {"organization_id": organization_id, "now": now},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO user_sessions (
                        id, user_id, organization_id, token_hash, created_at, expires_at
                    ) VALUES (
                        'pg-mfa-existing-session', 'pg-mfa-existing-user',
                        :organization_id, :token_hash, :now, :expires_at
                    )
                    """
                ),
                {
                    "organization_id": organization_id,
                    "token_hash": "e" * 64,
                    "now": now,
                    "expires_at": now + timedelta(hours=2),
                },
            )

        command.upgrade(config, "0021_multi_factor_authentication")
        inspector = inspect(migration_engine)
        expected_columns = {
            "mfa_credentials": {
                "id",
                "user_id",
                "secret_ciphertext",
                "created_at",
                "updated_at",
                "confirmed_at",
                "last_used_at",
                "last_used_totp_counter",
            },
            "mfa_recovery_codes": {
                "id",
                "credential_id",
                "code_hash",
                "created_at",
                "consumed_at",
            },
            "mfa_login_challenges": {
                "id",
                "user_id",
                "organization_id",
                "token_hash",
                "created_at",
                "expires_at",
                "consumed_at",
                "revoked_at",
                "attempt_count",
            },
        }
        for table_name, columns in expected_columns.items():
            assert inspector.has_table(table_name)
            assert {column["name"] for column in inspector.get_columns(table_name)} == columns

        challenge_columns = {
            column["name"]: column for column in inspector.get_columns("mfa_login_challenges")
        }
        assert challenge_columns["attempt_count"]["nullable"] is False
        assert "0" in str(challenge_columns["attempt_count"]["default"])

        expected_indexes = {
            "mfa_credentials": {
                "ux_mfa_credentials_user": (("user_id",), True),
            },
            "mfa_recovery_codes": {
                "ux_mfa_recovery_codes_code_hash": (("code_hash",), True),
                "ix_mfa_recovery_codes_credential_consumed": (
                    ("credential_id", "consumed_at"),
                    False,
                ),
            },
            "mfa_login_challenges": {
                "ux_mfa_login_challenges_token_hash": (("token_hash",), True),
                "ix_mfa_login_challenges_user_expires": (
                    ("user_id", "expires_at"),
                    False,
                ),
                "ix_mfa_login_challenges_expires": (("expires_at",), False),
            },
        }
        for table_name, expected in expected_indexes.items():
            indexes = {index["name"]: index for index in inspector.get_indexes(table_name)}
            for index_name, (columns, unique) in expected.items():
                assert index_name in indexes
                assert tuple(indexes[index_name]["column_names"]) == columns
                assert bool(indexes[index_name]["unique"]) is unique

        expected_foreign_keys = {
            "mfa_credentials": {
                (
                    "fk_mfa_credentials_user",
                    ("user_id",),
                    "users",
                    ("id",),
                    "CASCADE",
                ),
            },
            "mfa_recovery_codes": {
                (
                    "fk_mfa_recovery_codes_credential",
                    ("credential_id",),
                    "mfa_credentials",
                    ("id",),
                    "CASCADE",
                ),
            },
            "mfa_login_challenges": {
                (
                    "fk_mfa_login_challenges_user",
                    ("user_id",),
                    "users",
                    ("id",),
                    "CASCADE",
                ),
                (
                    "fk_mfa_login_challenges_organization",
                    ("organization_id",),
                    "organizations",
                    ("id",),
                    "CASCADE",
                ),
            },
        }
        for table_name, expected in expected_foreign_keys.items():
            foreign_keys = {
                (
                    foreign_key["name"],
                    tuple(foreign_key["constrained_columns"]),
                    foreign_key["referred_table"],
                    tuple(foreign_key["referred_columns"]),
                    foreign_key["options"].get("ondelete"),
                )
                for foreign_key in inspector.get_foreign_keys(table_name)
            }
            assert foreign_keys == expected

        assert {
            constraint["name"] for constraint in inspector.get_check_constraints("mfa_credentials")
        } == {"ck_mfa_credentials_totp_counter_nonnegative"}
        assert {
            constraint["name"]
            for constraint in inspector.get_check_constraints("mfa_login_challenges")
        } == {"ck_mfa_login_challenges_attempt_count_nonnegative"}

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO mfa_login_challenges (
                            id, user_id, organization_id, token_hash, created_at,
                            expires_at, attempt_count
                        ) VALUES (
                            'bad-attempt-challenge', 'pg-mfa-existing-user',
                            :organization_id, :token_hash, :now, :expires_at, -1
                        )
                        """
                    ),
                    {
                        "organization_id": organization_id,
                        "token_hash": hash_mfa_challenge_token("bad-attempt-challenge"),
                        "now": now,
                        "expires_at": now + timedelta(minutes=5),
                    },
                )

        with migration_engine.connect() as connection:
            assert tuple(
                connection.execute(
                    text(
                        "SELECT email, display_name, password_hash, email_verified_at "
                        "FROM users WHERE id = 'pg-mfa-existing-user'"
                    )
                ).one()
            ) == (
                "pg-mfa-existing@example.test",
                "Existing PG User",
                "$argon2id$existing",
                None,
            )
            assert tuple(
                connection.execute(
                    text(
                        "SELECT user_id, organization_id, token_hash, revoked_at "
                        "FROM user_sessions WHERE id = 'pg-mfa-existing-session'"
                    )
                ).one()
            ) == ("pg-mfa-existing-user", organization_id, "e" * 64, None)
            assert tuple(
                connection.execute(
                    text(
                        "SELECT organization_id, user_id, role "
                        "FROM organization_memberships "
                        "WHERE id = 'pg-mfa-existing-membership'"
                    )
                ).one()
            ) == (organization_id, "pg-mfa-existing-user", "owner")

        command.downgrade(config, "0020_identity_lifecycle_security")
        downgraded_inspector = inspect(migration_engine)
        for table_name in expected_columns:
            assert not downgraded_inspector.has_table(table_name)
        with migration_engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'pg-mfa-existing-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'pg-mfa-existing-session'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'pg-mfa-existing-membership'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0020_identity_lifecycle_security"
            )

        command.upgrade(config, "head")
        reupgraded_inspector = inspect(migration_engine)
        for table_name in expected_columns:
            assert reupgraded_inspector.has_table(table_name)
        lifecycle_indexes = {
            index["name"]: index for index in reupgraded_inspector.get_indexes("mfa_credentials")
        }
        assert set(lifecycle_indexes) == {
            "ux_mfa_credentials_user",
            "ix_mfa_credentials_pending_updated",
        }
        assert lifecycle_indexes["ix_mfa_credentials_pending_updated"]["column_names"] == [
            "updated_at",
            "id",
        ]
        with migration_engine.connect() as connection:
            index_definition = connection.execute(
                text(
                    "SELECT indexdef FROM pg_indexes "
                    "WHERE schemaname = :schema_name "
                    "AND indexname = 'ix_mfa_credentials_pending_updated'"
                ),
                {"schema_name": schema_name},
            ).scalar_one()
            assert "confirmed_at IS NULL" in index_definition
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'pg-mfa-existing-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'pg-mfa-existing-session'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'pg-mfa-existing-membership'"
                    )
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0022_mfa_lifecycle_maintenance"
            )

        command.downgrade(config, "0021_multi_factor_authentication")
        downgraded_lifecycle_inspector = inspect(migration_engine)
        for table_name in expected_columns:
            assert downgraded_lifecycle_inspector.has_table(table_name)
        assert {
            index["name"] for index in downgraded_lifecycle_inspector.get_indexes("mfa_credentials")
        } == {"ux_mfa_credentials_user"}
        with migration_engine.connect() as connection:
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0021_multi_factor_authentication"
            )

        command.upgrade(config, "head")
        final_inspector = inspect(migration_engine)
        assert "ix_mfa_credentials_pending_updated" in {
            index["name"] for index in final_inspector.get_indexes("mfa_credentials")
        }
        with migration_engine.connect() as connection:
            assert (
                connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
                == "0022_mfa_lifecycle_maintenance"
            )
    finally:
        get_settings.cache_clear()
        if migration_engine is not None:
            migration_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema_name}" CASCADE'))
        admin_engine.dispose()
