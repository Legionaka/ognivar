import os
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic.config import Config
from fastapi import HTTPException, Response
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

from alembic import command
from app.config import get_settings
from app.identity import password_hasher, verify_mfa_login
from app.mfa import (
    MFAEnrollmentRequiredError,
    MFAInvalidCodeError,
    consume_login_challenge,
    create_login_challenge,
)
from app.mfa_crypto import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    totp_envelope_key_id,
)
from app.mfa_key_rotation import (
    rotate_mfa_secrets,
    verify_mfa_key_retirement,
)
from app.mfa_maintenance import (
    prune_expired_mfa_challenges,
    prune_pending_mfa_enrollments,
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
from app.schemas import MFAVerifyRequest

PASSWORD = "postgres-mfa-lifecycle-test-passphrase"
CURRENT_KEY = "C" * 40
PREVIOUS_KEY = "P" * 40
RATE_LIMIT_HASH_KEY = "postgres-mfa-lifecycle-rate-limit-hash-key"
_PASSWORD_HASH: str | None = None


def _postgres_test_url() -> str:
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")
    base_url = make_url(database_url)
    if base_url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL MFA lifecycle tests require a local disposable test database.")
    if not base_url.database or not base_url.database.endswith("_test"):
        pytest.fail("PostgreSQL MFA lifecycle tests require a database name ending in _test.")
    return database_url


def _assert_postgres_17(connection) -> None:
    database_name, server_version = connection.execute(
        text("SELECT current_database(), current_setting('server_version_num')::int")
    ).one()
    base_url = make_url(_postgres_test_url())
    if database_name != base_url.database:
        pytest.fail("PostgreSQL MFA lifecycle tests connected to an unexpected database.")
    if server_version // 10000 != 17:
        pytest.skip("PostgreSQL MFA lifecycle tests require PostgreSQL 17.")


@pytest.fixture(scope="function")
def postgres_factory():
    database_url = _postgres_test_url()
    base_url = make_url(database_url)
    schema_name = f"ognivar_mfa_lifecycle_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url, pool_pre_ping=True)
    test_engine = None
    schema_created = False
    previous_values = {
        name: os.environ.get(name)
        for name in (
            "DATABASE_URL",
            "DATABASE_URL_UNPOOLED",
            "OGNIVAR_MFA_ENCRYPTION_KEY",
            "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS",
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
        os.environ["OGNIVAR_MFA_ENCRYPTION_KEY"] = CURRENT_KEY
        os.environ["OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS"] = PREVIOUS_KEY
        os.environ["OGNIVAR_RATE_LIMIT_HASH_KEY"] = RATE_LIMIT_HASH_KEY
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        alembic_config = Config(str(repository_root / "alembic.ini"))
        alembic_config.set_main_option("script_location", str(repository_root / "alembic"))
        command.upgrade(alembic_config, "head")

        test_engine = create_engine(isolated_database_url, pool_size=12, max_overflow=12)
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


def _encrypt_with_key(secret: str, user_id: str, *, key: str) -> str:
    current = os.environ["OGNIVAR_MFA_ENCRYPTION_KEY"]
    previous = os.environ.get("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS")
    os.environ["OGNIVAR_MFA_ENCRYPTION_KEY"] = key
    os.environ.pop("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", None)
    get_settings.cache_clear()
    try:
        return encrypt_totp_secret(secret, user_id=user_id)
    finally:
        os.environ["OGNIVAR_MFA_ENCRYPTION_KEY"] = current
        if previous is None:
            os.environ.pop("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", None)
        else:
            os.environ["OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS"] = previous
        get_settings.cache_clear()


def _create_mfa_user(
    session_factory,
    *,
    confirmed: bool = True,
    old_key: bool = False,
    recovery_count: int = 4,
    updated_at: datetime | None = None,
):
    now = updated_at or datetime.now(UTC)
    organization_id = str(uuid.uuid4())
    user_id = str(uuid.uuid4())
    credential_id = str(uuid.uuid4())
    secret = generate_totp_secret()
    ciphertext = _encrypt_with_key(secret, user_id, key=PREVIOUS_KEY if old_key else CURRENT_KEY)
    if recovery_count:
        display_codes, code_hashes = generate_recovery_codes(count=recovery_count)
    else:
        display_codes, code_hashes = [], []
    with session_factory() as session:
        session.add(
            Organization(
                id=organization_id,
                name="MFA Lifecycle PostgreSQL Organisation",
                slug=f"mfa-lifecycle-pg-{uuid.uuid4().hex[:12]}",
                created_at=now,
            )
        )
        session.flush()
        session.add(
            User(
                id=user_id,
                email=f"mfa-lifecycle-{uuid.uuid4().hex[:10]}@example.com",
                display_name="MFA Lifecycle PostgreSQL User",
                password_hash=_password_hash(),
                created_at=now,
                email_verified_at=now,
            )
        )
        session.flush()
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
        session.add(
            UserSession(
                id=str(uuid.uuid4()),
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
                last_used_at=now if confirmed else None,
                last_used_totp_counter=None,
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
        "organization_id": organization_id,
        "credential_id": credential_id,
        "secret": secret,
        "ciphertext": ciphertext,
        "recovery_codes": display_codes,
        "updated_at": now,
    }


def _request(session_factory) -> Request:
    app = SimpleNamespace(state=SimpleNamespace(rate_limit_session_factory=session_factory))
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


def _verify_login(session_factory, raw_token: str, code: str):
    with session_factory() as session:
        try:
            result = verify_mfa_login(
                MFAVerifyRequest(challenge_token=raw_token, code=code),
                _request(session_factory),
                Response(),
                session,
            )
            return ("accepted", result.token)
        except HTTPException as exc:
            return ("rejected", exc.status_code)


def _create_challenge(session_factory, user: dict):
    with session_factory() as session:
        challenge, raw_token = create_login_challenge(
            session,
            user_id=user["id"],
            organization_id=user["organization_id"],
        )
        session.commit()
        return raw_token, challenge.id


def _run_concurrently(targets: dict[str, callable]):
    barrier = threading.Barrier(len(targets))
    results: dict[str, object] = {}

    def runner(name: str, target):
        barrier.wait(timeout=15)
        results[name] = target()

    threads = [
        threading.Thread(target=runner, args=(name, target), name=f"mfa-lifecycle-{name}")
        for name, target in targets.items()
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads), "Concurrent MFA lifecycle hung"
    return results


def test_concurrent_rotation_workers_migrate_all_once_and_preserve_timestamps(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    users = [_create_mfa_user(session_factory, old_key=True, recovery_count=2) for _ in range(8)]

    summary_a, summary_b = _run_concurrently(
        {
            "a": lambda: rotate_mfa_secrets(session_factory, dry_run=False, batch_size=2),
            "b": lambda: rotate_mfa_secrets(session_factory, dry_run=False, batch_size=3),
        }
    ).values()
    assert {summary.scanned for summary in (summary_a, summary_b)} == {len(users)}
    assert {summary.already_current + summary.migrated for summary in (summary_a, summary_b)} == {
        len(users)
    }
    assert sum(summary.migrated for summary in (summary_a, summary_b)) == len(users)
    assert summary_a.errors == 0
    assert summary_b.errors == 0
    assert summary_a.conflicts == 0
    assert summary_b.conflicts == 0
    assert summary_a.complete is True
    assert summary_b.complete is True

    verification = verify_mfa_key_retirement(session_factory, batch_size=3)
    assert verification.complete is True
    assert verification.remaining_previous == 0
    assert verification.unknown_key == 0
    assert verification.malformed == 0
    assert verification.undecryptable == 0
    with session_factory() as session:
        for user in users:
            credential = session.get(MFACredential, user["credential_id"])
            assert credential.secret_ciphertext != user["ciphertext"]
            assert credential.updated_at == user["updated_at"]
            assert credential.confirmed_at is not None
            assert (
                decrypt_totp_secret(credential.secret_ciphertext, user_id=user["id"])
                == user["secret"]
            )


def test_rotation_with_concurrent_totp_login_preserves_secret_and_replay_state(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory, old_key=True, recovery_count=2)
    raw_token, _challenge_id = _create_challenge(session_factory, user)
    code = generate_totp_code(user["secret"])

    results = _run_concurrently(
        {
            "rotate": lambda: rotate_mfa_secrets(session_factory, dry_run=False, batch_size=1),
            "verify": lambda: _verify_login(session_factory, raw_token, code),
        }
    )
    assert results["rotate"].complete is True
    assert results["rotate"].migrated + results["rotate"].already_current == 1
    assert results["verify"][0] == "accepted"

    with session_factory() as session:
        credential = session.get(MFACredential, user["credential_id"])
        assert totp_envelope_key_id(credential.secret_ciphertext) != totp_envelope_key_id(
            user["ciphertext"]
        )
        assert (
            decrypt_totp_secret(credential.secret_ciphertext, user_id=user["id"]) == user["secret"]
        )
        assert credential.last_used_totp_counter is not None
    verification = verify_mfa_key_retirement(session_factory, batch_size=1)
    assert verification.complete is True

    recovery_token, _challenge_id = _create_challenge(session_factory, user)
    recovery_result = _verify_login(session_factory, recovery_token, user["recovery_codes"][0])
    assert recovery_result[0] == "accepted"
    second_recovery_token, _challenge_id = _create_challenge(session_factory, user)
    assert _verify_login(session_factory, second_recovery_token, user["recovery_codes"][0]) == (
        "rejected",
        401,
    )


def test_rotation_with_pending_enrollment_confirmation_and_replacement(
    postgres_factory,
):
    session_factory, _engine = postgres_factory
    pending = _create_mfa_user(session_factory, confirmed=False, old_key=True, recovery_count=0)
    pending_code = generate_totp_code(pending["secret"])

    def rotate():
        return rotate_mfa_secrets(session_factory, dry_run=False, batch_size=1)

    def confirm():
        with session_factory() as session:
            try:
                from app.mfa import confirm_enrollment

                confirm_enrollment(
                    session,
                    user_id=pending["id"],
                    code=pending_code,
                )
                session.commit()
                return "confirmed"
            except MFAEnrollmentRequiredError:
                return "missing"

    results = _run_concurrently({"rotate": rotate, "confirm": confirm})
    assert results["rotate"].complete is True
    assert results["confirm"] == "confirmed"
    with session_factory() as session:
        credential = session.get(MFACredential, pending["credential_id"])
        assert credential.confirmed_at is not None
        assert (
            decrypt_totp_secret(credential.secret_ciphertext, user_id=pending["id"])
            == pending["secret"]
        )
        assert (
            session.scalar(
                select(func.count(MFARecoveryCode.id)).where(
                    MFARecoveryCode.credential_id == pending["credential_id"]
                )
            )
            == 10
        )

    abandoned = _create_mfa_user(session_factory, confirmed=False, old_key=True, recovery_count=0)
    new_secret = generate_totp_secret()
    new_ciphertext = _encrypt_with_key(new_secret, abandoned["id"], key=CURRENT_KEY)

    def replace_enrollment():
        from sqlalchemy import update

        with session_factory() as session:
            result = session.execute(
                update(MFACredential)
                .where(
                    MFACredential.id == abandoned["credential_id"],
                    MFACredential.confirmed_at.is_(None),
                )
                .values(
                    secret_ciphertext=new_ciphertext,
                    updated_at=datetime.now(UTC),
                )
                .execution_options(synchronize_session=False)
            )
            session.commit()
            return int(result.rowcount or 0)

    replacement_results = _run_concurrently({"rotate": rotate, "replace": replace_enrollment})
    assert replacement_results["replace"] == 1
    with session_factory() as session:
        credential = session.get(MFACredential, abandoned["credential_id"])
        assert (
            decrypt_totp_secret(credential.secret_ciphertext, user_id=abandoned["id"]) == new_secret
        )
    assert verify_mfa_key_retirement(session_factory, batch_size=10).complete is True


def test_rotation_with_concurrent_disable_and_interrupted_resume(postgres_factory):
    session_factory, _engine = postgres_factory
    disabled_user = _create_mfa_user(session_factory, old_key=True, recovery_count=2)
    results = _run_concurrently(
        {
            "rotate": lambda: rotate_mfa_secrets(session_factory, dry_run=False, batch_size=10),
            "disable": lambda: _disable_direct(session_factory, disabled_user["id"]),
        }
    )
    assert results["disable"] in {"disabled", "missing"}
    assert results["rotate"].errors == 0
    with session_factory() as session:
        assert session.get(MFACredential, disabled_user["credential_id"]) is None
        assert (
            session.scalar(
                select(func.count(MFARecoveryCode.id)).where(
                    MFARecoveryCode.credential_id == disabled_user["credential_id"]
                )
            )
            == 0
        )
    assert verify_mfa_key_retirement(session_factory, batch_size=10).complete is True

    resumable_users = [
        _create_mfa_user(session_factory, old_key=True, recovery_count=1) for _ in range(3)
    ]
    # Simulate a partial run by migrating one credential manually and confirming resume.
    with session_factory() as session:
        first = session.get(MFACredential, resumable_users[0]["credential_id"])
        first.secret_ciphertext = _encrypt_with_key(
            resumable_users[0]["secret"], resumable_users[0]["id"], key=CURRENT_KEY
        )
        session.commit()
    resumed = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=1)
    assert resumed.scanned == 3
    assert resumed.already_current == 1
    assert resumed.migrated == 2
    assert resumed.complete is True
    assert verify_mfa_key_retirement(session_factory, batch_size=10).complete is True


def _disable_direct(session_factory, user_id: str) -> str:
    from app.mfa import disable_mfa

    with session_factory() as session:
        try:
            disable_mfa(session, user_id=user_id)
            session.commit()
            return "disabled"
        except MFAEnrollmentRequiredError:
            return "missing"


def test_cleanup_with_concurrent_challenge_use_and_confirmation_race(postgres_factory):
    session_factory, _engine = postgres_factory
    user = _create_mfa_user(session_factory, old_key=False, recovery_count=2)
    raw_token, challenge_id = _create_challenge(session_factory, user)

    def use_challenge():
        with session_factory() as session:
            from app.mfa import find_valid_login_challenge

            challenge = find_valid_login_challenge(session, raw_token=raw_token)
            consume_login_challenge(session, challenge=challenge)
            session.commit()
            return "consumed"

    results = _run_concurrently(
        {
            "cleanup": lambda: prune_expired_mfa_challenges(
                session_factory, retention_hours=1, batch_size=10
            ),
            "use": use_challenge,
        }
    )
    assert results["use"] == "consumed"
    assert results["cleanup"] == 0
    with session_factory() as session:
        assert session.get(MFALoginChallenge, challenge_id) is not None

    now = datetime.now(UTC)
    stale_user = _create_mfa_user(
        session_factory,
        confirmed=False,
        recovery_count=2,
        updated_at=now - timedelta(hours=30),
    )
    stale_code = generate_totp_code(stale_user["secret"], at_time=now + timedelta(seconds=30))
    pending_cleanup_results = _run_concurrently(
        {
            "cleanup": lambda: prune_pending_mfa_enrollments(
                session_factory,
                retention_hours=1,
                batch_size=10,
                now=now,
            ),
            "confirm": lambda: _confirm_direct(session_factory, stale_user["id"], stale_code, now),
        }
    )
    assert pending_cleanup_results["cleanup"] in {0, 1}
    with session_factory() as session:
        credential = session.get(MFACredential, stale_user["credential_id"])
        if credential is None:
            assert pending_cleanup_results["cleanup"] == 1
            assert pending_cleanup_results["confirm"] == "missing"
            assert (
                session.scalar(
                    select(func.count(MFARecoveryCode.id)).where(
                        MFARecoveryCode.credential_id == stale_user["credential_id"]
                    )
                )
                == 0
            )
        else:
            assert credential.confirmed_at is not None
            assert pending_cleanup_results["cleanup"] == 0
            assert pending_cleanup_results["confirm"] == "confirmed"
            assert (
                session.scalar(
                    select(func.count(MFARecoveryCode.id)).where(
                        MFARecoveryCode.credential_id == stale_user["credential_id"]
                    )
                )
                == 10
            )


def _confirm_direct(session_factory, user_id: str, code: str, now: datetime) -> str:
    from app.mfa import confirm_enrollment

    with session_factory() as session:
        try:
            confirm_enrollment(session, user_id=user_id, code=code, now=now)
            session.commit()
            return "confirmed"
        except MFAEnrollmentRequiredError:
            session.rollback()
            return "missing"
        except MFAInvalidCodeError:
            session.rollback()
            return "invalid"


def test_pending_cleanup_and_rotation_race_never_loses_current_secret(postgres_factory):
    session_factory, _engine = postgres_factory
    now = datetime.now(UTC)
    pending = _create_mfa_user(
        session_factory,
        confirmed=False,
        old_key=True,
        recovery_count=2,
        updated_at=now - timedelta(hours=30),
    )
    results = _run_concurrently(
        {
            "cleanup": lambda: prune_pending_mfa_enrollments(
                session_factory,
                retention_hours=1,
                batch_size=10,
                now=now,
            ),
            "rotate": lambda: rotate_mfa_secrets(session_factory, dry_run=False, batch_size=10),
        }
    )
    assert results["rotate"].complete is True
    with session_factory() as session:
        credential = session.get(MFACredential, pending["credential_id"])
        if credential is not None:
            assert results["cleanup"] == 0
            assert (
                decrypt_totp_secret(credential.secret_ciphertext, user_id=pending["id"])
                == pending["secret"]
            )
            assert (
                session.scalar(
                    select(func.count(MFARecoveryCode.id)).where(
                        MFARecoveryCode.credential_id == pending["credential_id"]
                    )
                )
                == 2
            )
        else:
            assert results["cleanup"] == 1
            assert (
                session.scalar(
                    select(func.count(MFARecoveryCode.id)).where(
                        MFARecoveryCode.credential_id == pending["credential_id"]
                    )
                )
                == 0
            )
