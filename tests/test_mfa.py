import base64
import hashlib
import hmac
import importlib
import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import func, inspect, select, text

from app.auth import hash_token
from app.config import get_settings
from app.identity import password_hasher, redeem_password_reset_token
from app.identity_tokens import derive_identity_token
from app.mfa import create_login_challenge
from app.mfa_crypto import (
    MFAConfigurationError,
    MFAInvalidCiphertextError,
    build_totp_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_code,
    generate_totp_secret,
    hash_mfa_challenge_token,
    hash_recovery_code,
    normalize_recovery_code,
    require_mfa_encryption_configured,
    verify_totp_code,
)
from app.models import (
    AuditEvent,
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    Organization,
    OrganizationInvitation,
    OrganizationMembership,
    PasswordResetToken,
    RateLimitBucket,
    User,
    UserSession,
)
from app.rate_limiting import POLICIES, get_rate_limit_policy

TEST_ENCRYPTION_KEY = "M" * 40
ROTATED_ENCRYPTION_KEY = "N" * 40
PREVIOUS_ENCRYPTION_KEY = "P" * 40
PASSWORD = "a-secure-test-passphrase"
NEW_PASSWORD = "replacement-secure-passphrase"
DEFAULT_API_KEY = "test-secret-key"
DEFAULT_ORGANIZATION_ID = "test-default-organization"
BOOTSTRAP_HEADERS = {"X-OGNIVAR-Bootstrap-Key": "test-bootstrap-secret"}
INVALID_LONG_CODE = "WRONG-CODE-0000-XXXX"
INVALID_CHALLENGE_DETAIL = "Invalid or expired multi-factor authentication challenge"
MFA_UNAVAILABLE_DETAIL = "Multi-factor authentication is temporarily unavailable"
RATE_LIMIT_UNAVAILABLE_DETAIL = "Request protection is temporarily unavailable"
_PASSWORD_HASH_CACHE: dict[str, str] = {}


class _TestClock:
    def __init__(self, current: datetime):
        self.current = current

    def advance(self, **kwargs) -> None:
        self.current = self.current + timedelta(**kwargs)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _frozen_datetime_class(clock: _TestClock):
    real_datetime = datetime

    class FrozenDateTime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            value = clock.current
            if tz is None:
                return real_datetime(
                    value.year,
                    value.month,
                    value.day,
                    value.hour,
                    value.minute,
                    value.second,
                    value.microsecond,
                )
            return value.astimezone(tz)

        @classmethod
        def fromtimestamp(cls, timestamp, tz=None):
            return real_datetime.fromtimestamp(timestamp, tz)

        @classmethod
        def utcfromtimestamp(cls, timestamp):
            return real_datetime.utcfromtimestamp(timestamp)

        @classmethod
        def utcnow(cls):
            value = clock.current
            return real_datetime(
                value.year,
                value.month,
                value.day,
                value.hour,
                value.minute,
                value.second,
                value.microsecond,
            )

    return FrozenDateTime


@pytest.fixture(autouse=True)
def mfa_environment(monkeypatch):
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", TEST_ENCRYPTION_KEY)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_CHALLENGE_MINUTES", raising=False)
    monkeypatch.delenv("OGNIVAR_IDENTITY_TOKEN_KEY", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch):
    clock = _TestClock(datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC))
    frozen_datetime = _frozen_datetime_class(clock)
    for module_name in (
        "app.api",
        "app.auth",
        "app.identity",
        "app.mfa",
        "app.mfa_crypto",
        "app.models",
        "app.rate_limiting",
    ):
        module = importlib.import_module(module_name)
        monkeypatch.setattr(module, "datetime", frozen_datetime)
    return clock


def _reload_settings() -> None:
    get_settings.cache_clear()


def _password_hash(password: str) -> str:
    if password not in _PASSWORD_HASH_CACHE:
        _PASSWORD_HASH_CACHE[password] = password_hasher.hash(password)
    return _PASSWORD_HASH_CACHE[password]


def _use_bearer(client, token: str) -> None:
    client.headers.pop("X-API-Key", None)
    client.headers.pop("Authorization", None)
    client.headers["Authorization"] = f"Bearer {token}"


def _use_api_key(client) -> None:
    client.headers.pop("Authorization", None)
    client.headers["X-API-Key"] = DEFAULT_API_KEY


def _anonymous(client) -> None:
    client.headers.pop("X-API-Key", None)
    client.headers.pop("Authorization", None)


def _create_user(
    session_factory,
    clock: _TestClock,
    *,
    email: str,
    password: str = PASSWORD,
    role: str = "owner",
    organization_id: str = DEFAULT_ORGANIZATION_ID,
    with_membership: bool = True,
    verified: bool = True,
    disabled: bool = False,
):
    now = clock.current
    user_id = str(uuid.uuid4())
    memberships = []
    with session_factory() as session:
        session.add(
            User(
                id=user_id,
                email=email.lower(),
                display_name="MFA Test User",
                password_hash=_password_hash(password),
                created_at=now,
                email_verified_at=now if verified else None,
                disabled_at=now if disabled else None,
            )
        )
        session.flush()
        if with_membership:
            membership = OrganizationMembership(
                id=str(uuid.uuid4()),
                organization_id=organization_id,
                user_id=user_id,
                role=role,
                created_at=now,
                updated_at=now,
            )
            session.add(membership)
            memberships.append(membership.id)
        session.commit()
    return {
        "id": user_id,
        "email": email.lower(),
        "password": password,
        "membership_id": memberships[0] if memberships else None,
    }


def _add_session(
    session_factory,
    clock: _TestClock,
    *,
    user_id: str,
    token: str,
    organization_id: str = DEFAULT_ORGANIZATION_ID,
) -> str:
    now = clock.current
    with session_factory() as session:
        session.add(
            UserSession(
                user_id=user_id,
                organization_id=organization_id,
                token_hash=hash_token(token),
                created_at=now,
                expires_at=now + timedelta(hours=2),
            )
        )
        session.commit()
    return token


def _enable_mfa_direct(
    session_factory,
    clock: _TestClock,
    *,
    user_id: str,
    secret: str | None = None,
    recovery_count: int = 0,
    confirmed: bool = True,
    last_used_totp_counter: int | None = None,
):
    secret = secret or generate_totp_secret()
    ciphertext = encrypt_totp_secret(secret, user_id=user_id)
    now = clock.current
    display_codes: list[str] = []
    with session_factory() as session:
        credential = MFACredential(
            user_id=user_id,
            secret_ciphertext=ciphertext,
            created_at=now,
            updated_at=now,
            confirmed_at=now if confirmed else None,
            last_used_at=None,
            last_used_totp_counter=last_used_totp_counter,
        )
        session.add(credential)
        session.flush()
        if recovery_count:
            display_codes, hashes = generate_recovery_codes(count=recovery_count)
            for code_hash in hashes:
                session.add(
                    MFARecoveryCode(
                        credential_id=credential.id,
                        code_hash=code_hash,
                        created_at=now,
                    )
                )
        session.commit()
        return {
            "secret": secret,
            "credential_id": credential.id,
            "ciphertext": ciphertext,
            "recovery_codes": display_codes,
        }


def _create_challenge(
    session_factory,
    clock: _TestClock,
    *,
    user_id: str,
    organization_id: str = DEFAULT_ORGANIZATION_ID,
) -> str:
    with session_factory() as session:
        challenge, raw_token = create_login_challenge(
            session,
            user_id=user_id,
            organization_id=organization_id,
            now=clock.current,
        )
        session.commit()
        assert challenge.id
    return raw_token


def _code(secret: str, clock: _TestClock, offset_seconds: int = 0) -> str:
    return generate_totp_code(
        secret,
        at_time=clock.current + timedelta(seconds=offset_seconds),
    )


def _unused_totp_code(secret: str, clock: _TestClock) -> str:
    matching = {_code(secret, clock, offset_seconds=30 * offset) for offset in (-1, 0, 1)}
    for candidate in ("000000", "111111", "222222", "333333", "444444", "555555"):
        if candidate not in matching:
            return candidate
    raise AssertionError("Unable to construct an unused TOTP code")


def _bootstrap(client, *, email: str, org_slug: str = "default", mfa_code: str | None = None):
    payload = {
        "organization_slug": org_slug,
        "email": email,
        "display_name": "Bootstrap Owner",
        "password": PASSWORD,
    }
    if mfa_code is not None:
        payload["mfa_code"] = mfa_code
    return client.post(
        "/api/v1/auth/bootstrap-owner",
        headers=BOOTSTRAP_HEADERS,
        json=payload,
    )


def _login(client, *, email: str, password: str, org_slug: str = "default"):
    return client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": org_slug,
            "email": email,
            "password": password,
        },
    )


def _verify(client, challenge_token: str, code: str):
    return client.post(
        "/api/v1/auth/mfa/verify",
        json={"challenge_token": challenge_token, "code": code},
    )


def _audit_events(session_factory, action: str | None = None) -> list[dict]:
    with session_factory() as session:
        statement = select(AuditEvent)
        if action is not None:
            statement = statement.where(AuditEvent.action == action)
        return [
            {
                "action": event.action,
                "target_type": event.target_type,
                "target_id": event.target_id,
                "actor_user_id": event.actor_user_id,
                "details": dict(event.details or {}),
            }
            for event in session.scalars(statement)
        ]


def _count(session_factory, model, *criteria) -> int:
    with session_factory() as session:
        return int(session.scalar(select(func.count()).select_from(model).where(*criteria)))


def _database_text(session_factory) -> str:
    lines: list[str] = []
    with session_factory() as session:
        inspector = inspect(session.get_bind())
        for table_name in sorted(inspector.get_table_names()):
            rows = session.execute(text(f'SELECT * FROM "{table_name}"')).all()
            for row in rows:
                lines.append(f"{table_name}:{row}")
    return "\n".join(lines)


def _assert_not_stored(session_factory, values: list[str]) -> None:
    dump = _database_text(session_factory)
    for value in values:
        if value:
            assert value not in dump, f"Sensitive value leaked into database: {value!r}"


def _assert_no_store(response) -> None:
    assert response.headers.get("Cache-Control") == "no-store"


def _assert_mfa_unavailable(response) -> None:
    assert response.status_code == 503
    assert response.json() == {"detail": MFA_UNAVAILABLE_DETAIL}
    assert response.headers.get("Retry-After") == "5"
    assert response.headers.get("Cache-Control") == "no-store"


def _account_bucket_key(bucket_name: str, client_address: str) -> str:
    key = get_settings().ognivar_rate_limit_hash_key
    message = f"{bucket_name}:{client_address}".encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def _rate_limit_rows(session_factory) -> list[dict]:
    with session_factory() as session:
        return [
            {
                "bucket_key": row.bucket_key,
                "window_started_at": row.window_started_at,
                "request_count": row.request_count,
            }
            for row in session.scalars(select(RateLimitBucket))
        ]


def _bucket_row(session_factory, bucket_name: str, client_address: str) -> dict | None:
    expected = _account_bucket_key(bucket_name, client_address)
    for row in _rate_limit_rows(session_factory):
        if row["bucket_key"] == expected:
            return row
    return None


def _assert_bucket_privacy(session_factory, raw_values: list[str]) -> None:
    rows = _rate_limit_rows(session_factory)
    for row in rows:
        assert len(row["bucket_key"]) == 64
        assert re.fullmatch(r"[0-9a-f]{64}", row["bucket_key"])
    text_dump = "\n".join(str(row) for row in rows)
    for value in raw_values:
        if value:
            assert value not in text_dump


def _parse_iso(value: str) -> datetime:
    return _as_utc(datetime.fromisoformat(value.replace("Z", "+00:00")))


def _configure_email(monkeypatch) -> None:
    monkeypatch.setenv("OGNIVAR_EMAIL_API_KEY", "test-resend-key")
    monkeypatch.setenv("OGNIVAR_EMAIL_FROM", "OGNIVAR Tests <notifications@example.test>")
    monkeypatch.setenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "https://app.example.test/actions")
    _reload_settings()


class _FailingSessionFactory:
    def __call__(self):
        raise RuntimeError("rate limit database unavailable")


def test_mfa_config_validation_and_defaults(monkeypatch):
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    monkeypatch.delenv("OGNIVAR_MFA_CHALLENGE_MINUTES", raising=False)
    _reload_settings()
    settings = get_settings()
    assert settings.ognivar_mfa_encryption_key == ""
    assert settings.ognivar_mfa_encryption_key_previous == ""
    assert settings.mfa_challenge_minutes == 5

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "x" * 31)
    _reload_settings()
    with pytest.raises(
        ValueError,
        match="OGNIVAR_MFA_ENCRYPTION_KEY must be at least 32 characters long",
    ):
        get_settings()

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "x" * 32)
    _reload_settings()
    assert get_settings().ognivar_mfa_encryption_key == "x" * 32

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "x" * 16 + " " + "x" * 16)
    _reload_settings()
    with pytest.raises(
        ValueError,
        match="OGNIVAR_MFA_ENCRYPTION_KEY must not contain whitespace",
    ):
        get_settings()

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "x" * 32)
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", "p" * 31)
    _reload_settings()
    with pytest.raises(
        ValueError,
        match="OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS must be at least 32 characters long",
    ):
        get_settings()

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", "p" * 33 + "\t")
    _reload_settings()
    with pytest.raises(
        ValueError,
        match="OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS must not contain whitespace",
    ):
        get_settings()

    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS")
    for value in ("1", "30"):
        monkeypatch.setenv("OGNIVAR_MFA_CHALLENGE_MINUTES", value)
        _reload_settings()
        assert get_settings().mfa_challenge_minutes == int(value)
    for value, message in (
        ("0", "OGNIVAR_MFA_CHALLENGE_MINUTES must be between 1 and 30"),
        ("31", "OGNIVAR_MFA_CHALLENGE_MINUTES must be between 1 and 30"),
        ("not-a-number", "OGNIVAR_MFA_CHALLENGE_MINUTES must be an integer"),
    ):
        monkeypatch.setenv("OGNIVAR_MFA_CHALLENGE_MINUTES", value)
        _reload_settings()
        with pytest.raises(ValueError, match=message):
            get_settings()


def test_mfa_encryption_roundtrip_rotation_user_binding_and_tamper_detection(monkeypatch):
    secret = generate_totp_secret()
    user_id = "user-encryption-a"
    other_user_id = "user-encryption-b"

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", TEST_ENCRYPTION_KEY)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()
    assert require_mfa_encryption_configured() == TEST_ENCRYPTION_KEY

    first_ciphertext = encrypt_totp_secret(secret, user_id=user_id)
    second_ciphertext = encrypt_totp_secret(secret, user_id=user_id)
    assert first_ciphertext != second_ciphertext
    assert first_ciphertext.startswith("mfa1:")
    assert len(first_ciphertext.split(":")) == 3
    assert secret not in first_ciphertext
    assert decrypt_totp_secret(first_ciphertext, user_id=user_id) == secret
    assert decrypt_totp_secret(second_ciphertext, user_id=user_id) == secret
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret(first_ciphertext, user_id=other_user_id)

    _, _, payload = first_ciphertext.split(":")
    raw = bytearray(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    raw[-1] ^= 0x01
    tampered = (
        "mfa1:"
        + first_ciphertext.split(":")[1]
        + ":"
        + base64.urlsafe_b64encode(bytes(raw)).decode("ascii").rstrip("=")
    )
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret(tampered, user_id=user_id)
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret("mfa1:only-two-parts", user_id=user_id)
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret(f"mfa1:{first_ciphertext.split(':')[1]}:", user_id=user_id)
    with pytest.raises(MFAConfigurationError):
        decrypt_totp_secret("mfa1:keyid:", user_id=user_id)
    short_payload = base64.urlsafe_b64encode(b"short").decode("ascii").rstrip("=")
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret(
            f"mfa1:{first_ciphertext.split(':')[1]}:{short_payload}", user_id=user_id
        )

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", ROTATED_ENCRYPTION_KEY)
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", TEST_ENCRYPTION_KEY)
    _reload_settings()
    assert decrypt_totp_secret(first_ciphertext, user_id=user_id) == secret
    rotated_ciphertext = encrypt_totp_secret(secret, user_id=user_id)
    assert rotated_ciphertext.split(":")[1] != first_ciphertext.split(":")[1]
    assert decrypt_totp_secret(rotated_ciphertext, user_id=user_id) == secret

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "Q" * 40)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()
    with pytest.raises(MFAConfigurationError):
        decrypt_totp_secret(first_ciphertext, user_id=user_id)

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", ROTATED_ENCRYPTION_KEY)
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", "R" * 40)
    _reload_settings()
    with pytest.raises(MFAConfigurationError):
        decrypt_totp_secret(first_ciphertext, user_id=user_id)

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", "")
    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", TEST_ENCRYPTION_KEY)
    _reload_settings()
    with pytest.raises(MFAConfigurationError):
        require_mfa_encryption_configured()
    with pytest.raises(MFAConfigurationError):
        decrypt_totp_secret(first_ciphertext, user_id=user_id)

    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS")
    _reload_settings()
    with pytest.raises(MFAConfigurationError):
        require_mfa_encryption_configured()
    with pytest.raises(MFAConfigurationError):
        encrypt_totp_secret(secret, user_id=user_id)
    with pytest.raises(MFAConfigurationError):
        decrypt_totp_secret(first_ciphertext, user_id=user_id)


def test_totp_rfc6238_vector_drift_formatting_and_uri():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    at_epoch = datetime(1970, 1, 1, 0, 0, 59, tzinfo=UTC)
    assert generate_totp_code(secret, at_time=at_epoch) == "287082"
    assert verify_totp_code(secret, "287082", at_time=at_epoch) == 1

    generated = generate_totp_secret()
    assert len(generated) == 32
    assert "=" not in generated
    assert re.fullmatch(r"[A-Z2-7]{32}", generated)

    base = datetime(2026, 1, 15, 12, 0, 15, tzinfo=UTC)
    base_counter = int(base.timestamp()) // 30
    for offset in (-1, 0, 1):
        code = generate_totp_code(
            generated,
            at_time=base + timedelta(seconds=30 * offset),
        )
        assert verify_totp_code(generated, code, at_time=base) == base_counter + offset
    for offset in (-2, 2):
        code = generate_totp_code(
            generated,
            at_time=base + timedelta(seconds=30 * offset),
        )
        assert verify_totp_code(generated, code, at_time=base) is None

    current = generate_totp_code(generated, at_time=base)
    assert verify_totp_code(generated, f"{current[:3]}-{current[3:]}", at_time=base) == base_counter
    assert (
        verify_totp_code(generated, f" {current[:2]} {current[2:]} ", at_time=base) == base_counter
    )
    assert verify_totp_code(generated, "", at_time=base) is None
    assert verify_totp_code(generated, "12345", at_time=base) is None
    assert verify_totp_code(generated, "ABCDEF", at_time=base) is None
    assert verify_totp_code("not-base32!", current, at_time=base) is None

    uri = build_totp_uri(generated, account_email="owner@example.com")
    parsed = urlsplit(uri)
    assert parsed.scheme == "otpauth"
    assert parsed.netloc == "totp"
    assert parsed.path == "/OGNIVAR%20Monitor:owner%40example.com"
    query = parse_qs(parsed.query)
    assert query["secret"] == [generated]
    assert query["issuer"] == ["OGNIVAR Monitor"]
    assert query["algorithm"] == ["SHA1"]
    assert query["digits"] == ["6"]
    assert query["period"] == ["30"]


def test_recovery_code_generation_normalization_and_hashing():
    display_codes, hashes = generate_recovery_codes()
    assert len(display_codes) == 10
    assert len(hashes) == 10
    assert len(set(display_codes)) == 10
    assert len(set(hashes)) == 10
    for display_code, code_hash in zip(display_codes, hashes, strict=True):
        assert re.fullmatch(r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}", display_code)
        assert re.fullmatch(r"[0-9a-f]{64}", code_hash)
        normalized = normalize_recovery_code(display_code)
        assert normalized == display_code.replace("-", "")
        assert code_hash == hash_recovery_code(display_code)
        assert code_hash == hash_recovery_code(display_code.lower())
        assert code_hash == hash_recovery_code(display_code.lower().replace("-", " "))
        assert code_hash == hash_recovery_code(f"  {display_code.replace('-', ' - ')}  ")
        assert display_code not in code_hash
        assert normalized not in code_hash
    assert normalize_recovery_code(" abcd-efgh \t") == "ABCDEFGH"
    with pytest.raises(ValueError):
        generate_recovery_codes(count=0)


def test_mfa_enrollment_pending_rotation_status_confirm_and_leakage(
    client,
    session_factory,
    frozen_clock,
    caplog,
):
    caplog.set_level(logging.INFO)
    owner_response = _bootstrap(client, email="owner-enroll@example.com")
    assert owner_response.status_code == 201, owner_response.text
    owner = owner_response.json()
    _use_bearer(client, owner["token"])
    user_id = owner["user"]["id"]

    # Enrollment requires fresh proof of the account password, not merely a live session.
    wrong_password_enrollment = client.post(
        "/api/v1/auth/mfa/enrollment",
        json={"password": "incorrect-password"},
    )
    assert wrong_password_enrollment.status_code == 401
    assert wrong_password_enrollment.json() == {"detail": "Invalid credentials"}
    assert _count(session_factory, MFACredential, MFACredential.user_id == user_id) == 0

    _add_session(
        session_factory,
        frozen_clock,
        user_id=user_id,
        token="owner-enroll-second-session",
    )
    unrelated_user = _create_user(
        session_factory,
        frozen_clock,
        email="unrelated-enroll@example.com",
    )
    _add_session(
        session_factory,
        frozen_clock,
        user_id=unrelated_user["id"],
        token="unrelated-enroll-session",
    )

    initial_status = client.get("/api/v1/auth/mfa/status")
    assert initial_status.status_code == 200
    assert initial_status.json() == {
        "enabled": False,
        "enabled_at": None,
        "pending_enrollment": False,
        "recovery_codes_remaining": 0,
    }
    _assert_no_store(initial_status)

    first_enrollment = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    assert first_enrollment.status_code == 200, first_enrollment.text
    _assert_no_store(first_enrollment)
    first_body = first_enrollment.json()
    assert set(first_body) == {
        "secret",
        "otpauth_uri",
        "algorithm",
        "digits",
        "period_seconds",
    }
    assert first_body["algorithm"] == "SHA1"
    assert first_body["digits"] == 6
    assert first_body["period_seconds"] == 30
    assert first_body["otpauth_uri"].startswith("otpauth://totp/")
    first_secret = first_body["secret"]
    assert first_secret in first_body["otpauth_uri"]

    pending_status = client.get("/api/v1/auth/mfa/status")
    assert pending_status.status_code == 200
    assert pending_status.json()["pending_enrollment"] is True
    assert pending_status.json()["enabled"] is False
    _assert_no_store(pending_status)

    with session_factory() as session:
        credential = session.scalar(select(MFACredential).where(MFACredential.user_id == user_id))
        assert credential is not None
        assert credential.confirmed_at is None
        assert credential.secret_ciphertext.startswith("mfa1:")
        credential_id = credential.id
        first_ciphertext = credential.secret_ciphertext
    _assert_not_stored(session_factory, [first_secret])
    start_audits = _audit_events(session_factory, "mfa.enrollment_started")
    assert len(start_audits) == 1
    assert start_audits[0]["details"] == {"method": "totp"}

    second_enrollment = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    assert second_enrollment.status_code == 200, second_enrollment.text
    second_secret = second_enrollment.json()["secret"]
    assert second_secret != first_secret
    with session_factory() as session:
        credential = session.get(MFACredential, credential_id)
        assert credential is not None
        assert credential.confirmed_at is None
        assert credential.secret_ciphertext != first_ciphertext
    _assert_not_stored(session_factory, [first_secret, second_secret])

    wrong_password_confirm = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": "incorrect-password", "code": _code(second_secret, frozen_clock)},
    )
    assert wrong_password_confirm.status_code == 401
    assert wrong_password_confirm.json() == {"detail": "Invalid credentials"}
    assert _count(session_factory, MFARecoveryCode) == 0

    old_secret_confirm = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": _code(first_secret, frozen_clock)},
    )
    assert old_secret_confirm.status_code == 400
    assert old_secret_confirm.json() == {"detail": "Invalid authentication code"}
    assert _count(session_factory, MFARecoveryCode) == 0

    confirm_code = _code(second_secret, frozen_clock)
    confirmed = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": confirm_code},
    )
    assert confirmed.status_code == 200, confirmed.text
    _assert_no_store(confirmed)
    confirmed_body = confirmed.json()

    # MFA activation revokes every session for this global account, but no other account.
    assert (
        _count(
            session_factory,
            UserSession,
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
        == 0
    )
    assert (
        _count(
            session_factory,
            UserSession,
            UserSession.user_id == unrelated_user["id"],
            UserSession.revoked_at.is_(None),
        )
        == 1
    )
    with session_factory() as session:
        revoked_sessions = list(
            session.scalars(select(UserSession).where(UserSession.user_id == user_id))
        )
        assert len(revoked_sessions) == 2
        assert all(row.revoked_at is not None for row in revoked_sessions)

    # A new session is issued only after completing the second factor.
    _anonymous(client)
    mfa_login = _login(client, email="owner-enroll@example.com", password=PASSWORD)
    assert mfa_login.status_code == 200, mfa_login.text
    assert mfa_login.json()["mfa_required"] is True
    reauthenticated = _verify(
        client,
        mfa_login.json()["challenge_token"],
        confirmed_body["recovery_codes"][0],
    )
    assert reauthenticated.status_code == 200, reauthenticated.text
    _use_bearer(client, reauthenticated.json()["token"])
    assert confirmed_body["mfa_enabled"] is True
    assert _parse_iso(confirmed_body["enabled_at"]) == frozen_clock.current
    assert len(confirmed_body["recovery_codes"]) == 10
    assert len(set(confirmed_body["recovery_codes"])) == 10
    assert confirmed_body["remaining_recovery_codes"] == 10

    expected_counter = int(frozen_clock.current.timestamp()) // 30
    with session_factory() as session:
        credential = session.get(MFACredential, credential_id)
        assert credential is not None
        assert credential.confirmed_at is not None
        assert credential.last_used_totp_counter == expected_counter
        recovery_rows = list(
            session.scalars(
                select(MFARecoveryCode).where(MFARecoveryCode.credential_id == credential_id)
            )
        )
        assert len(recovery_rows) == 10
        assert {row.code_hash for row in recovery_rows} == {
            hash_recovery_code(code) for code in confirmed_body["recovery_codes"]
        }
        consumed_hashes = {row.code_hash for row in recovery_rows if row.consumed_at is not None}
        assert consumed_hashes == {hash_recovery_code(confirmed_body["recovery_codes"][0])}
        assert sum(row.consumed_at is None for row in recovery_rows) == 9

    sensitive_values = [
        first_secret,
        second_secret,
        *confirmed_body["recovery_codes"],
        *(normalize_recovery_code(code) for code in confirmed_body["recovery_codes"]),
    ]
    _assert_not_stored(session_factory, sensitive_values)
    enabled_audits = _audit_events(session_factory, "mfa.enabled")
    assert len(enabled_audits) == 1
    assert enabled_audits[0]["details"] == {
        "method": "totp",
        "recovery_code_count": 10,
        "sessions_revoked": 2,
    }
    assert all(code not in str(enabled_audits[0]["details"]) for code in sensitive_values)

    enabled_status = client.get("/api/v1/auth/mfa/status")
    assert enabled_status.status_code == 200
    _assert_no_store(enabled_status)
    enabled_payload = enabled_status.json()
    assert enabled_payload["enabled"] is True
    assert _parse_iso(enabled_payload["enabled_at"]) == _parse_iso(confirmed_body["enabled_at"])
    assert enabled_payload["pending_enrollment"] is False
    assert enabled_payload["recovery_codes_remaining"] == 9
    assert second_secret not in enabled_status.text
    assert all(code not in enabled_status.text for code in confirmed_body["recovery_codes"])

    repeat_enrollment = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    assert repeat_enrollment.status_code == 409
    assert repeat_enrollment.json() == {"detail": "Multi-factor authentication is already enabled"}
    repeat_confirm = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": confirm_code},
    )
    assert repeat_confirm.status_code == 409
    assert repeat_confirm.json() == {"detail": "Multi-factor authentication is already enabled"}

    _anonymous(client)
    login = _login(client, email="owner-enroll@example.com", password=PASSWORD)
    assert login.status_code == 200, login.text
    challenge_token = login.json()["challenge_token"]
    replay_confirm_code = _verify(client, challenge_token, confirm_code)
    assert replay_confirm_code.status_code == 401
    assert replay_confirm_code.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(challenge_token)
            )
        )
        assert challenge is not None
        assert challenge.consumed_at is None
        assert challenge.attempt_count == 1

    frozen_clock.advance(seconds=30)
    fresh_code = _code(second_secret, frozen_clock)
    verified = _verify(client, challenge_token, fresh_code)
    assert verified.status_code == 200, verified.text
    _assert_no_store(verified)
    assert verified.json()["token"].startswith("ogns_")

    for value in [*sensitive_values, challenge_token, verified.json()["token"], confirm_code]:
        assert value not in caplog.text
    _assert_not_stored(
        session_factory,
        [*sensitive_values, challenge_token, verified.json()["token"]],
    )


def test_mfa_management_endpoints_require_user_session_and_reject_api_keys(client):
    endpoints = [
        ("POST", "/api/v1/auth/mfa/enrollment", {"password": PASSWORD}),
        (
            "POST",
            "/api/v1/auth/mfa/enrollment/confirm",
            {"password": PASSWORD, "code": "123456"},
        ),
        ("GET", "/api/v1/auth/mfa/status", None),
        (
            "POST",
            "/api/v1/auth/mfa/recovery-codes/regenerate",
            {"password": PASSWORD, "code": "123456"},
        ),
        (
            "POST",
            "/api/v1/auth/mfa/disable",
            {"password": PASSWORD, "code": "123456"},
        ),
    ]
    for method, path, body in endpoints:
        _use_api_key(client)
        api_key_response = client.request(method, path, json=body)
        assert api_key_response.status_code == 403, (path, api_key_response.text)
        assert api_key_response.json() == {"detail": "An organisation user session is required"}
        assert "secret" not in api_key_response.text
        assert "recovery_codes" not in api_key_response.text

        _anonymous(client)
        anonymous_response = client.request(method, path, json=body)
        assert anonymous_response.status_code == 401, (path, anonymous_response.text)
        assert anonymous_response.json()["detail"] == "Authentication required"


def test_mfa_management_not_enabled_conflicts_and_status(client, session_factory, frozen_clock):
    user = _create_user(session_factory, frozen_clock, email="not-enabled@example.com")
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="not-enabled-session-token",
    )
    _use_bearer(client, session_token)

    status_response = client.get("/api/v1/auth/mfa/status")
    assert status_response.status_code == 200
    assert status_response.json() == {
        "enabled": False,
        "enabled_at": None,
        "pending_enrollment": False,
        "recovery_codes_remaining": 0,
    }
    _assert_no_store(status_response)

    confirm_response = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": "123456"},
    )
    assert confirm_response.status_code == 409
    assert confirm_response.json() == {"detail": "MFA enrollment has not been started"}

    regenerate_response = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": "123456"},
    )
    assert regenerate_response.status_code == 409
    assert regenerate_response.json() == {"detail": "Multi-factor authentication is not enabled"}

    disable_response = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": PASSWORD, "code": "123456"},
    )
    assert disable_response.status_code == 409
    assert disable_response.json() == {"detail": "Multi-factor authentication is not enabled"}
    assert _count(session_factory, MFACredential) == 0
    assert _audit_events(session_factory, "mfa.enabled") == []
    assert _audit_events(session_factory, "mfa.disabled") == []


def test_password_login_regression_for_non_mfa_and_pending_enrollment_users(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    non_mfa = _create_user(
        session_factory,
        frozen_clock,
        email="password-only@example.com",
        role="member",
    )
    non_mfa_login = _login(client, email=non_mfa["email"], password=PASSWORD)
    assert non_mfa_login.status_code == 200, non_mfa_login.text
    non_mfa_body = non_mfa_login.json()
    assert "mfa_required" not in non_mfa_body
    assert non_mfa_body["token"].startswith("ogns_")
    assert non_mfa_body["role"] == "member"
    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(UserSession)
                .where(UserSession.user_id == non_mfa["id"])
            )
            == 1
        )
    created_audits = _audit_events(session_factory, "identity.session_created")
    assert len(created_audits) == 1
    assert created_audits[0]["details"] == {"role": "member"}

    pending = _create_user(
        session_factory,
        frozen_clock,
        email="pending-login@example.com",
        role="owner",
    )
    _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=pending["id"],
        confirmed=False,
    )
    pending_login = _login(client, email=pending["email"], password=PASSWORD)
    assert pending_login.status_code == 200, pending_login.text
    pending_body = pending_login.json()
    assert "mfa_required" not in pending_body
    assert pending_body["token"].startswith("ogns_")
    assert _count(session_factory, MFALoginChallenge) == 0

    mfa_user = _create_user(
        session_factory,
        frozen_clock,
        email="wrong-password-mfa@example.com",
    )
    _enable_mfa_direct(session_factory, frozen_clock, user_id=mfa_user["id"])
    wrong_password = _login(client, email=mfa_user["email"], password="wrong-password")
    assert wrong_password.status_code == 401
    assert wrong_password.json() == {"detail": "Invalid email, password or organisation"}
    assert _count(session_factory, MFALoginChallenge) == 0
    assert _count(session_factory, UserSession, UserSession.user_id == mfa_user["id"]) == 0
    assert _audit_events(session_factory, "mfa.login_challenge_issued") == []

    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()
    blank_key_login = _login(client, email=non_mfa["email"], password=PASSWORD)
    assert blank_key_login.status_code == 200, blank_key_login.text
    assert "mfa_required" not in blank_key_login.json()


def test_login_mfa_challenge_verify_totp_single_use_replay_and_no_store(
    client,
    session_factory,
    frozen_clock,
    caplog,
):
    caplog.set_level(logging.INFO)
    user = _create_user(
        session_factory,
        frozen_clock,
        email="mfa-login@example.com",
        role="owner",
    )
    enabled = _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    secret = enabled["secret"]

    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200, login.text
    _assert_no_store(login)
    challenge_body = login.json()
    assert set(challenge_body) == {
        "mfa_required",
        "challenge_token",
        "expires_at",
        "methods",
    }
    assert challenge_body["mfa_required"] is True
    challenge_token = challenge_body["challenge_token"]
    assert challenge_token.startswith("ogmc_")
    assert challenge_body["methods"] == ["totp", "recovery_code"]
    assert _parse_iso(challenge_body["expires_at"]) == frozen_clock.current + timedelta(minutes=5)
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0
    assert _audit_events(session_factory, "identity.session_created") == []
    challenge_audits = _audit_events(session_factory, "mfa.login_challenge_issued")
    assert len(challenge_audits) == 1
    assert challenge_audits[0]["details"] == {
        "expires_at": (frozen_clock.current + timedelta(minutes=5)).isoformat(),
        "methods": ["totp", "recovery_code"],
    }
    with session_factory() as session:
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.token_hash == hash_mfa_challenge_token(challenge_token)
        assert challenge.token_hash != challenge_token
        assert challenge.attempt_count == 0
        assert challenge.consumed_at is None
        assert challenge.revoked_at is None
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.last_used_totp_counter is None
    _assert_not_stored(session_factory, [secret, challenge_token])

    _use_bearer(client, challenge_token)
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/services").status_code == 401
    _anonymous(client)

    code = _code(secret, frozen_clock)
    verified = _verify(client, challenge_token, code)
    assert verified.status_code == 200, verified.text
    _assert_no_store(verified)
    session_body = verified.json()
    session_token = session_body["token"]
    assert session_token.startswith("ogns_")
    assert session_body["role"] == "owner"
    expected_counter = int(frozen_clock.current.timestamp()) // 30
    with session_factory() as session:
        sessions = list(
            session.scalars(select(UserSession).where(UserSession.user_id == user["id"]))
        )
        assert len(sessions) == 1
        assert sessions[0].token_hash == hash_token(session_token)
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.consumed_at is not None
        assert challenge.revoked_at is None
        assert challenge.attempt_count == 0
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.last_used_totp_counter == expected_counter
    verified_audits = _audit_events(session_factory, "mfa.login_verified")
    assert len(verified_audits) == 1
    assert verified_audits[0]["details"] == {"method": "totp"}
    session_audits = _audit_events(session_factory, "identity.session_created")
    assert len(session_audits) == 1
    assert session_audits[0]["details"] == {
        "role": "owner",
        "mfa": True,
        "mfa_method": "totp",
    }
    _assert_not_stored(session_factory, [secret, challenge_token, session_token])

    replay_challenge = _verify(client, challenge_token, code)
    assert replay_challenge.status_code == 401
    assert replay_challenge.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1

    second_login = _login(client, email=user["email"], password=PASSWORD)
    assert second_login.status_code == 200, second_login.text
    second_challenge_token = second_login.json()["challenge_token"]
    replay_totp = _verify(client, second_challenge_token, code)
    assert replay_totp.status_code == 401
    assert replay_totp.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        second_challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(second_challenge_token)
            )
        )
        assert second_challenge is not None
        assert second_challenge.consumed_at is None
        assert second_challenge.attempt_count == 1
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.last_used_totp_counter == expected_counter
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1

    frozen_clock.advance(seconds=30)
    next_code = _code(secret, frozen_clock)
    second_verified = _verify(client, second_challenge_token, next_code)
    assert second_verified.status_code == 200, second_verified.text
    _assert_no_store(second_verified)
    second_session_token = second_verified.json()["token"]
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 2

    _use_bearer(client, second_session_token)
    assert client.get("/api/v1/auth/me").status_code == 200
    logout = client.post("/api/v1/auth/logout")
    assert logout.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401

    for value in [
        secret,
        challenge_token,
        second_challenge_token,
        code,
        next_code,
        session_token,
        second_session_token,
    ]:
        assert value not in caplog.text
    _assert_not_stored(
        session_factory,
        [secret, challenge_token, second_challenge_token, session_token, second_session_token],
    )


def test_mfa_challenge_attempt_cap_revokes_challenge(client, session_factory, frozen_clock):
    user = _create_user(session_factory, frozen_clock, email="attempt-cap@example.com")
    enabled = _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    secret = enabled["secret"]
    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200
    challenge_token = login.json()["challenge_token"]
    invalid_code = _unused_totp_code(secret, frozen_clock)

    for attempt in range(1, 6):
        response = _verify(client, challenge_token, invalid_code)
        assert response.status_code == 401
        assert response.json() == {"detail": INVALID_CHALLENGE_DETAIL}
        with session_factory() as session:
            challenge = session.scalar(select(MFALoginChallenge))
            assert challenge is not None
            assert challenge.attempt_count == attempt
            if attempt < 5:
                assert challenge.revoked_at is None
                assert challenge.consumed_at is None
            else:
                assert challenge.revoked_at is not None
                assert challenge.consumed_at is None
                assert _as_utc(challenge.revoked_at) == frozen_clock.current
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0

    frozen_clock.advance(seconds=30)
    valid_code = _code(secret, frozen_clock)
    after_cap = _verify(client, challenge_token, valid_code)
    assert after_cap.status_code == 401
    assert after_cap.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.attempt_count == 5
        assert challenge.revoked_at is not None
        assert challenge.consumed_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0


def test_mfa_challenge_expiration_uses_configured_minutes(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    monkeypatch.setenv("OGNIVAR_MFA_CHALLENGE_MINUTES", "1")
    _reload_settings()
    user = _create_user(session_factory, frozen_clock, email="expiry@example.com")
    enabled = _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    secret = enabled["secret"]

    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200, login.text
    body = login.json()
    challenge_token = body["challenge_token"]
    assert _parse_iso(body["expires_at"]) == frozen_clock.current + timedelta(minutes=1)

    frozen_clock.advance(seconds=61)
    expired_code = _code(secret, frozen_clock)
    expired = _verify(client, challenge_token, expired_code)
    assert expired.status_code == 401
    assert expired.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.consumed_at is None
        assert challenge.revoked_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0

    fresh_login = _login(client, email=user["email"], password=PASSWORD)
    assert fresh_login.status_code == 200, fresh_login.text
    fresh_challenge = fresh_login.json()["challenge_token"]
    fresh_verified = _verify(client, fresh_challenge, _code(secret, frozen_clock))
    assert fresh_verified.status_code == 200, fresh_verified.text
    assert fresh_verified.json()["token"].startswith("ogns_")
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1


def test_mfa_verify_rejects_disabled_user_and_removed_membership(
    client,
    session_factory,
    frozen_clock,
):
    disabled_user = _create_user(
        session_factory,
        frozen_clock,
        email="disabled-user@example.com",
    )
    disabled_secret = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=disabled_user["id"],
    )["secret"]
    disabled_login = _login(client, email=disabled_user["email"], password=PASSWORD)
    assert disabled_login.status_code == 200
    disabled_challenge = disabled_login.json()["challenge_token"]
    with session_factory() as session:
        user = session.get(User, disabled_user["id"])
        assert user is not None
        user.disabled_at = frozen_clock.current
        session.commit()
    disabled_verify = _verify(
        client,
        disabled_challenge,
        _code(disabled_secret, frozen_clock),
    )
    assert disabled_verify.status_code == 401
    assert disabled_verify.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(disabled_challenge)
            )
        )
        assert challenge is not None
        assert challenge.revoked_at is not None
        assert challenge.consumed_at is None
    assert (
        _count(
            session_factory,
            UserSession,
            UserSession.user_id == disabled_user["id"],
        )
        == 0
    )

    removed_user = _create_user(
        session_factory,
        frozen_clock,
        email="removed-membership@example.com",
        role="member",
    )
    removed_secret = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=removed_user["id"],
    )["secret"]
    removed_login = _login(client, email=removed_user["email"], password=PASSWORD)
    assert removed_login.status_code == 200
    removed_challenge = removed_login.json()["challenge_token"]
    with session_factory() as session:
        membership = session.scalar(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == removed_user["id"]
            )
        )
        assert membership is not None
        session.delete(membership)
        session.commit()
    removed_verify = _verify(
        client,
        removed_challenge,
        _code(removed_secret, frozen_clock),
    )
    assert removed_verify.status_code == 401
    assert removed_verify.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(removed_challenge)
            )
        )
        assert challenge is not None
        assert challenge.revoked_at is not None
        assert challenge.consumed_at is None
    assert (
        _count(
            session_factory,
            UserSession,
            UserSession.user_id == removed_user["id"],
        )
        == 0
    )


def test_recovery_code_login_normalization_single_use_and_remaining_count(
    client,
    session_factory,
    frozen_clock,
):
    user = _create_user(session_factory, frozen_clock, email="recovery-login@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=10,
    )
    recovery_codes = enabled["recovery_codes"]
    first_code = recovery_codes[0].lower().replace("-", " ")
    second_code = recovery_codes[1]

    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200, login.text
    first_challenge = login.json()["challenge_token"]
    verified = _verify(client, first_challenge, first_code)
    assert verified.status_code == 200, verified.text
    _assert_no_store(verified)
    session_token = verified.json()["token"]
    with session_factory() as session:
        consumed = list(
            session.scalars(select(MFARecoveryCode).where(MFARecoveryCode.consumed_at.is_not(None)))
        )
        assert len(consumed) == 1
        assert consumed[0].code_hash == hash_recovery_code(recovery_codes[0])
    verified_audits = _audit_events(session_factory, "mfa.login_verified")
    assert verified_audits[-1]["details"] == {"method": "recovery_code"}
    session_audits = _audit_events(session_factory, "identity.session_created")
    assert session_audits[-1]["details"] == {
        "role": "owner",
        "mfa": True,
        "mfa_method": "recovery_code",
    }
    _assert_not_stored(
        session_factory,
        [*recovery_codes, *(normalize_recovery_code(code) for code in recovery_codes)],
    )

    _use_bearer(client, session_token)
    status_response = client.get("/api/v1/auth/mfa/status")
    assert status_response.status_code == 200
    assert status_response.json()["recovery_codes_remaining"] == 9
    _assert_no_store(status_response)

    _anonymous(client)
    second_login = _login(client, email=user["email"], password=PASSWORD)
    assert second_login.status_code == 200, second_login.text
    second_challenge = second_login.json()["challenge_token"]
    replay = _verify(client, second_challenge, recovery_codes[0])
    assert replay.status_code == 401
    assert replay.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(second_challenge)
            )
        )
        assert challenge is not None
        assert challenge.attempt_count == 1
        assert challenge.consumed_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1

    second_verified = _verify(client, second_challenge, second_code)
    assert second_verified.status_code == 200, second_verified.text
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 2
    with session_factory() as session:
        consumed = list(
            session.scalars(select(MFARecoveryCode).where(MFARecoveryCode.consumed_at.is_not(None)))
        )
        assert len(consumed) == 2
        assert {row.code_hash for row in consumed} == {
            hash_recovery_code(recovery_codes[0]),
            hash_recovery_code(recovery_codes[1]),
        }
    _use_bearer(client, second_verified.json()["token"])
    final_status = client.get("/api/v1/auth/mfa/status")
    assert final_status.status_code == 200
    assert final_status.json()["recovery_codes_remaining"] == 8
    assert second_code not in final_status.text


def test_mfa_login_missing_key_fails_closed(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    user = _create_user(session_factory, frozen_clock, email="missing-key-login@example.com")
    _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()

    response = _login(client, email=user["email"], password=PASSWORD)
    _assert_mfa_unavailable(response)
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0
    assert _count(session_factory, MFALoginChallenge) == 0
    assert _audit_events(session_factory, "mfa.login_challenge_issued") == []
    assert _audit_events(session_factory, "identity.session_created") == []


def test_mfa_verify_missing_mismatched_and_rotated_key_fails_closed(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    user = _create_user(session_factory, frozen_clock, email="verify-key@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=1,
    )
    secret = enabled["secret"]
    recovery_code = enabled["recovery_codes"][0]
    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200
    challenge_token = login.json()["challenge_token"]
    code = _code(secret, frozen_clock)

    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()
    missing_key = _verify(client, challenge_token, code)
    _assert_mfa_unavailable(missing_key)
    missing_key_recovery = _verify(client, challenge_token, recovery_code)
    _assert_mfa_unavailable(missing_key_recovery)
    with session_factory() as session:
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.consumed_at is None
        assert challenge.revoked_at is None
        credential = session.scalar(select(MFACredential))
        assert credential is not None
        assert credential.last_used_totp_counter is None
        recovery_row = session.scalar(select(MFARecoveryCode))
        assert recovery_row is not None
        assert recovery_row.consumed_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", ROTATED_ENCRYPTION_KEY)
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()
    mismatched_key = _verify(client, challenge_token, code)
    _assert_mfa_unavailable(mismatched_key)
    mismatched_key_recovery = _verify(client, challenge_token, recovery_code)
    _assert_mfa_unavailable(mismatched_key_recovery)
    with session_factory() as session:
        challenge = session.scalar(select(MFALoginChallenge))
        assert challenge is not None
        assert challenge.consumed_at is None
        assert challenge.revoked_at is None
        recovery_row = session.scalar(select(MFARecoveryCode))
        assert recovery_row is not None
        assert recovery_row.consumed_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", TEST_ENCRYPTION_KEY)
    _reload_settings()
    rotated_verified = _verify(client, challenge_token, code)
    assert rotated_verified.status_code == 200, rotated_verified.text
    assert rotated_verified.json()["token"].startswith("ogns_")
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1


def test_mfa_management_missing_key_fails_closed(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    pending_user = _create_user(
        session_factory,
        frozen_clock,
        email="missing-key-management@example.com",
    )
    pending_session = _add_session(
        session_factory,
        frozen_clock,
        user_id=pending_user["id"],
        token="missing-key-pending-session",
    )
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    _reload_settings()

    _use_bearer(client, pending_session)
    enrollment_unavailable = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    _assert_mfa_unavailable(enrollment_unavailable)
    assert _count(session_factory, MFACredential) == 0
    assert _audit_events(session_factory, "mfa.enrollment_started") == []

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", TEST_ENCRYPTION_KEY)
    _reload_settings()
    started = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    assert started.status_code == 200, started.text
    pending_secret = started.json()["secret"]
    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    _reload_settings()
    confirm_unavailable = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": _code(pending_secret, frozen_clock)},
    )
    _assert_mfa_unavailable(confirm_unavailable)
    with session_factory() as session:
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == pending_user["id"])
        )
        assert credential is not None
        assert credential.confirmed_at is None
    assert _count(session_factory, MFARecoveryCode) == 0
    assert _audit_events(session_factory, "mfa.enabled") == []

    monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", TEST_ENCRYPTION_KEY)
    _reload_settings()
    enabled_user = _create_user(
        session_factory,
        frozen_clock,
        email="missing-key-enabled@example.com",
    )
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=enabled_user["id"],
        recovery_count=2,
    )
    enabled_session = _add_session(
        session_factory,
        frozen_clock,
        user_id=enabled_user["id"],
        token="missing-key-enabled-session",
    )
    _use_bearer(client, enabled_session)
    with session_factory() as session:
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == enabled_user["id"])
        )
        assert credential is not None
        credential_id = credential.id
        ciphertext = credential.secret_ciphertext
        recovery_hashes = set(
            session.scalars(
                select(MFARecoveryCode.code_hash).where(
                    MFARecoveryCode.credential_id == credential_id
                )
            )
        )

    monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY")
    _reload_settings()
    valid_code = _code(enabled["secret"], frozen_clock)
    regenerate_unavailable = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": valid_code},
    )
    _assert_mfa_unavailable(regenerate_unavailable)
    disable_unavailable = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": PASSWORD, "code": valid_code},
    )
    _assert_mfa_unavailable(disable_unavailable)
    with session_factory() as session:
        credential = session.get(MFACredential, credential_id)
        assert credential is not None
        assert credential.confirmed_at is not None
        assert credential.secret_ciphertext == ciphertext
        assert (
            set(
                session.scalars(
                    select(MFARecoveryCode.code_hash).where(
                        MFARecoveryCode.credential_id == credential_id
                    )
                )
            )
            == recovery_hashes
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 0
        )
    assert _audit_events(session_factory, "mfa.recovery_codes_regenerated") == []
    assert _audit_events(session_factory, "mfa.disabled") == []
    status_response = client.get("/api/v1/auth/mfa/status")
    assert status_response.status_code == 200
    assert status_response.json()["enabled"] is True
    assert status_response.json()["recovery_codes_remaining"] == 2


def test_regenerate_recovery_codes_requires_password_totp_and_replaces_old_codes(
    client,
    session_factory,
    frozen_clock,
):
    user = _create_user(session_factory, frozen_clock, email="regenerate@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=10,
    )
    secret = enabled["secret"]
    old_codes = enabled["recovery_codes"]
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="regenerate-session-token",
    )
    with session_factory() as session:
        old_hashes = set(
            session.scalars(
                select(MFARecoveryCode.code_hash).where(
                    MFARecoveryCode.credential_id == enabled["credential_id"]
                )
            )
        )
    _use_bearer(client, session_token)

    wrong_password = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": "wrong-password", "code": _code(secret, frozen_clock)},
    )
    assert wrong_password.status_code == 401
    assert wrong_password.json() == {"detail": "Invalid credentials"}
    assert _audit_events(session_factory, "mfa.recovery_codes_regenerated") == []

    recovery_code_attempt = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": old_codes[0]},
    )
    assert recovery_code_attempt.status_code == 400
    assert recovery_code_attempt.json() == {"detail": "Invalid authentication code"}
    with session_factory() as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 0
        )
        assert (
            set(
                session.scalars(
                    select(MFARecoveryCode.code_hash).where(
                        MFARecoveryCode.credential_id == enabled["credential_id"]
                    )
                )
            )
            == old_hashes
        )

    valid_code = _code(secret, frozen_clock)
    regenerated = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": valid_code},
    )
    assert regenerated.status_code == 200, regenerated.text
    _assert_no_store(regenerated)
    body = regenerated.json()
    assert body["mfa_enabled"] is True
    assert _parse_iso(body["enabled_at"]) == frozen_clock.current
    assert len(body["recovery_codes"]) == 10
    assert set(body["recovery_codes"]).isdisjoint(old_codes)
    assert body["remaining_recovery_codes"] == 10
    expected_counter = int(frozen_clock.current.timestamp()) // 30
    with session_factory() as session:
        credential = session.get(MFACredential, enabled["credential_id"])
        assert credential is not None
        assert credential.last_used_totp_counter == expected_counter
        new_hashes = set(
            session.scalars(
                select(MFARecoveryCode.code_hash).where(
                    MFARecoveryCode.credential_id == enabled["credential_id"]
                )
            )
        )
        assert len(new_hashes) == 10
        assert new_hashes == {hash_recovery_code(code) for code in body["recovery_codes"]}
        assert new_hashes.isdisjoint(old_hashes)
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 0
        )
    regenerate_audits = _audit_events(session_factory, "mfa.recovery_codes_regenerated")
    assert len(regenerate_audits) == 1
    assert regenerate_audits[0]["details"] == {"recovery_code_count": 10}
    _assert_not_stored(
        session_factory,
        [
            secret,
            *old_codes,
            *body["recovery_codes"],
            *(normalize_recovery_code(code) for code in body["recovery_codes"]),
        ],
    )

    reused_totp = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": PASSWORD, "code": valid_code},
    )
    assert reused_totp.status_code == 400
    assert reused_totp.json() == {"detail": "Invalid authentication code"}
    with session_factory() as session:
        assert (
            set(
                session.scalars(
                    select(MFARecoveryCode.code_hash).where(
                        MFARecoveryCode.credential_id == enabled["credential_id"]
                    )
                )
            )
            == new_hashes
        )
    assert len(_audit_events(session_factory, "mfa.recovery_codes_regenerated")) == 1

    _anonymous(client)
    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200, login.text
    challenge_token = login.json()["challenge_token"]
    old_code_attempt = _verify(client, challenge_token, old_codes[0])
    assert old_code_attempt.status_code == 401
    assert old_code_attempt.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    new_code = body["recovery_codes"][0].lower().replace("-", " ")
    new_code_attempt = _verify(client, challenge_token, new_code)
    assert new_code_attempt.status_code == 200, new_code_attempt.text
    with session_factory() as session:
        consumed = list(
            session.scalars(select(MFARecoveryCode).where(MFARecoveryCode.consumed_at.is_not(None)))
        )
        assert len(consumed) == 1
        assert consumed[0].code_hash == hash_recovery_code(body["recovery_codes"][0])


def test_disable_mfa_wrong_credentials_leave_enabled_and_success_disables(
    client,
    session_factory,
    frozen_clock,
):
    user = _create_user(session_factory, frozen_clock, email="disable-totp@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=3,
    )
    secret = enabled["secret"]
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="disable-totp-session-token",
    )
    first_challenge = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    second_challenge = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    _use_bearer(client, session_token)

    wrong_password = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": "wrong-password", "code": _code(secret, frozen_clock)},
    )
    assert wrong_password.status_code == 401
    assert wrong_password.json() == {"detail": "Invalid credentials"}
    assert _count(session_factory, MFACredential, MFACredential.user_id == user["id"]) == 1

    wrong_code = client.post(
        "/api/v1/auth/mfa/disable",
        json={
            "password": PASSWORD,
            "code": _unused_totp_code(secret, frozen_clock),
        },
    )
    assert wrong_code.status_code == 400
    assert wrong_code.json() == {"detail": "Invalid authentication code"}
    assert _count(session_factory, MFACredential, MFACredential.user_id == user["id"]) == 1
    assert _count(session_factory, MFARecoveryCode) == 3
    assert _audit_events(session_factory, "mfa.disabled") == []
    with session_factory() as session:
        for token_value in (first_challenge, second_challenge):
            challenge = session.scalar(
                select(MFALoginChallenge).where(
                    MFALoginChallenge.token_hash == hash_mfa_challenge_token(token_value)
                )
            )
            assert challenge is not None
            assert challenge.revoked_at is None
            assert challenge.consumed_at is None

    disabled = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": PASSWORD, "code": _code(secret, frozen_clock)},
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json() == {"detail": "Multi-factor authentication disabled."}
    _assert_no_store(disabled)
    assert _count(session_factory, MFACredential, MFACredential.user_id == user["id"]) == 0
    assert _count(session_factory, MFARecoveryCode) == 0
    with session_factory() as session:
        revoked_challenges = []
        for token_value in (first_challenge, second_challenge):
            challenge = session.scalar(
                select(MFALoginChallenge).where(
                    MFALoginChallenge.token_hash == hash_mfa_challenge_token(token_value)
                )
            )
            assert challenge is not None
            assert challenge.revoked_at is not None
            revoked_challenges.append(challenge)
    disable_audits = _audit_events(session_factory, "mfa.disabled")
    assert len(disable_audits) == 1
    assert disable_audits[0]["details"] == {"method": "totp", "challenges_revoked": 2}
    _assert_not_stored(session_factory, [secret])

    _anonymous(client)
    old_challenge_verify = _verify(
        client,
        first_challenge,
        _code(secret, frozen_clock),
    )
    assert old_challenge_verify.status_code == 401
    assert old_challenge_verify.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    password_login = _login(client, email=user["email"], password=PASSWORD)
    assert password_login.status_code == 200, password_login.text
    assert "mfa_required" not in password_login.json()
    assert password_login.json()["token"].startswith("ogns_")

    _use_bearer(client, session_token)
    status_response = client.get("/api/v1/auth/mfa/status")
    assert status_response.status_code == 200
    assert status_response.json() == {
        "enabled": False,
        "enabled_at": None,
        "pending_enrollment": False,
        "recovery_codes_remaining": 0,
    }


def test_disable_mfa_with_recovery_code_succeeds_and_reports_method(
    client,
    session_factory,
    frozen_clock,
):
    user = _create_user(session_factory, frozen_clock, email="disable-recovery@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=5,
    )
    recovery_code = enabled["recovery_codes"][0].lower().replace("-", " ")
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="disable-recovery-session-token",
    )
    challenge = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    _use_bearer(client, session_token)

    disabled = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": PASSWORD, "code": recovery_code},
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json() == {"detail": "Multi-factor authentication disabled."}
    _assert_no_store(disabled)
    assert _count(session_factory, MFACredential, MFACredential.user_id == user["id"]) == 0
    assert _count(session_factory, MFARecoveryCode) == 0
    with session_factory() as session:
        stored_challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(challenge)
            )
        )
        assert stored_challenge is not None
        assert stored_challenge.revoked_at is not None
    audits = _audit_events(session_factory, "mfa.disabled")
    assert len(audits) == 1
    assert audits[0]["details"] == {"method": "recovery_code", "challenges_revoked": 1}
    _assert_not_stored(
        session_factory,
        [enabled["secret"], *enabled["recovery_codes"]],
    )

    _anonymous(client)
    login = _login(client, email=user["email"], password=PASSWORD)
    assert login.status_code == 200, login.text
    assert "mfa_required" not in login.json()
    assert login.json()["token"].startswith("ogns_")


def test_bootstrap_owner_enforces_mfa_for_existing_mfa_users(
    client,
    session_factory,
    frozen_clock,
):
    user = _create_user(
        session_factory,
        frozen_clock,
        email="bootstrap-mfa@example.com",
        with_membership=False,
    )
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=2,
    )
    secret = enabled["secret"]

    missing_code = _bootstrap(client, email=user["email"])
    assert missing_code.status_code == 400
    assert missing_code.json() == {"detail": "MFA code is required"}
    assert _count(session_factory, OrganizationMembership) == 0
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0
    assert _audit_events(session_factory, "identity.owner_bootstrapped") == []
    with session_factory() as session:
        credential = session.scalar(select(MFACredential))
        assert credential is not None
        assert credential.last_used_totp_counter is None

    invalid_code = _bootstrap(
        client,
        email=user["email"],
        mfa_code=_unused_totp_code(secret, frozen_clock),
    )
    assert invalid_code.status_code == 401
    assert invalid_code.json() == {"detail": "Invalid authentication code"}
    assert _count(session_factory, OrganizationMembership) == 0
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0
    assert _audit_events(session_factory, "identity.owner_bootstrapped") == []

    valid = _bootstrap(
        client,
        email=user["email"],
        mfa_code=_code(secret, frozen_clock),
    )
    assert valid.status_code == 201, valid.text
    body = valid.json()
    assert body["role"] == "owner"
    assert body["token"].startswith("ogns_")
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == user["id"],
        )
        == 1
    )
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1
    audits = _audit_events(session_factory, "identity.owner_bootstrapped")
    assert len(audits) == 1
    assert audits[0]["details"] == {"role": "owner", "mfa_method": "totp"}
    with session_factory() as session:
        credential = session.scalar(select(MFACredential))
        assert credential is not None
        assert credential.last_used_totp_counter == int(frozen_clock.current.timestamp()) // 30
    _assert_not_stored(session_factory, [secret, body["token"]])


def test_bootstrap_owner_new_and_non_mfa_existing_users_remain_password_only(
    client,
    session_factory,
    frozen_clock,
):
    new_owner = _bootstrap(client, email="new-bootstrap@example.com")
    assert new_owner.status_code == 201, new_owner.text
    new_body = new_owner.json()
    assert new_body["token"].startswith("ogns_")
    assert _count(session_factory, MFACredential) == 0
    new_audits = _audit_events(session_factory, "identity.owner_bootstrapped")
    assert new_audits[0]["details"] == {"role": "owner"}

    with session_factory() as session:
        session.add(
            Organization(
                id="second-organization",
                name="Second Organization",
                slug="second",
                created_at=frozen_clock.current,
            )
        )
        session.commit()
    existing_non_mfa = _create_user(
        session_factory,
        frozen_clock,
        email="existing-bootstrap@example.com",
        with_membership=False,
    )
    existing_response = _bootstrap(
        client,
        email=existing_non_mfa["email"],
        org_slug="second",
    )
    assert existing_response.status_code == 201, existing_response.text
    existing_body = existing_response.json()
    assert existing_body["token"].startswith("ogns_")
    assert existing_body["organization"]["slug"] == "second"
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == existing_non_mfa["id"],
            OrganizationMembership.organization_id == "second-organization",
        )
        == 1
    )
    existing_audits = [
        audit
        for audit in _audit_events(session_factory, "identity.owner_bootstrapped")
        if audit["target_id"] == existing_non_mfa["id"]
    ]
    assert len(existing_audits) == 1
    assert existing_audits[0]["details"] == {"role": "owner"}


def test_invitation_accept_enforces_mfa_for_existing_mfa_users_atomically(
    client,
    session_factory,
    frozen_clock,
):
    owner_response = _bootstrap(client, email="owner-invite-mfa@example.com")
    assert owner_response.status_code == 201, owner_response.text
    _use_bearer(client, owner_response.json()["token"])

    existing_user = _create_user(
        session_factory,
        frozen_clock,
        email="invite-mfa-user@example.com",
        with_membership=False,
    )
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=existing_user["id"],
        recovery_count=5,
    )
    secret = enabled["secret"]
    recovery_code = enabled["recovery_codes"][0].lower().replace("-", " ")

    invitation = client.post(
        "/api/v1/invitations",
        json={"email": existing_user["email"], "role": "member"},
    )
    assert invitation.status_code == 201, invitation.text
    invitation_token = invitation.json()["token"]
    invitation_id = invitation.json()["id"]

    _anonymous(client)
    missing_code = client.post(
        "/api/v1/invitations/accept",
        json={"token": invitation_token, "password": PASSWORD},
    )
    assert missing_code.status_code == 400
    assert missing_code.json() == {"detail": "MFA code is required"}
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == existing_user["id"],
        )
        == 0
    )
    assert _count(session_factory, UserSession, UserSession.user_id == existing_user["id"]) == 0
    assert _audit_events(session_factory, "membership.invitation_accepted") == []
    with session_factory() as session:
        stored_invitation = session.get(OrganizationInvitation, invitation_id)
        assert stored_invitation is not None
        assert stored_invitation.accepted_at is None

    invalid_code = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation_token,
            "password": PASSWORD,
            "mfa_code": _unused_totp_code(secret, frozen_clock),
        },
    )
    assert invalid_code.status_code == 401
    assert invalid_code.json() == {"detail": "Invalid authentication code"}
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == existing_user["id"],
        )
        == 0
    )
    assert _count(session_factory, UserSession, UserSession.user_id == existing_user["id"]) == 0
    assert _audit_events(session_factory, "membership.invitation_accepted") == []
    with session_factory() as session:
        stored_invitation = session.get(OrganizationInvitation, invitation_id)
        assert stored_invitation is not None
        assert stored_invitation.accepted_at is None
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 0
        )

    accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": invitation_token,
            "password": PASSWORD,
            "mfa_code": recovery_code,
        },
    )
    assert accepted.status_code == 201, accepted.text
    accepted_body = accepted.json()
    assert accepted_body["role"] == "member"
    assert accepted_body["token"].startswith("ogns_")
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == existing_user["id"],
        )
        == 1
    )
    assert _count(session_factory, UserSession, UserSession.user_id == existing_user["id"]) == 1
    with session_factory() as session:
        stored_invitation = session.get(OrganizationInvitation, invitation_id)
        assert stored_invitation is not None
        assert stored_invitation.accepted_at is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 1
        )
    audits = _audit_events(session_factory, "membership.invitation_accepted")
    assert len(audits) == 1
    assert audits[0]["details"] == {
        "role": "member",
        "invitation_id": invitation_id,
        "mfa_method": "recovery_code",
    }
    _assert_not_stored(
        session_factory,
        [secret, *enabled["recovery_codes"], accepted_body["token"]],
    )
    assert secret not in str(audits[0]["details"])
    assert recovery_code not in str(audits[0]["details"])

    replay = client.post(
        "/api/v1/invitations/accept",
        json={"token": invitation_token, "password": PASSWORD, "mfa_code": recovery_code},
    )
    assert replay.status_code == 400


def test_invitation_accept_new_and_non_mfa_existing_users_unchanged(
    client,
    session_factory,
    frozen_clock,
):
    owner_response = _bootstrap(client, email="owner-invite-plain@example.com")
    assert owner_response.status_code == 201, owner_response.text
    _use_bearer(client, owner_response.json()["token"])

    new_user_invitation = client.post(
        "/api/v1/invitations",
        json={"email": "invite-new-user@example.com", "role": "member"},
    )
    assert new_user_invitation.status_code == 201, new_user_invitation.text
    existing_non_mfa = _create_user(
        session_factory,
        frozen_clock,
        email="invite-existing-plain@example.com",
        with_membership=False,
    )
    existing_invitation = client.post(
        "/api/v1/invitations",
        json={"email": existing_non_mfa["email"], "role": "viewer"},
    )
    assert existing_invitation.status_code == 201, existing_invitation.text

    _anonymous(client)
    new_accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": new_user_invitation.json()["token"],
            "display_name": "New Invited User",
            "password": PASSWORD,
        },
    )
    assert new_accepted.status_code == 201, new_accepted.text
    assert new_accepted.json()["role"] == "member"
    assert new_accepted.json()["token"].startswith("ogns_")

    existing_accepted = client.post(
        "/api/v1/invitations/accept",
        json={
            "token": existing_invitation.json()["token"],
            "password": PASSWORD,
        },
    )
    assert existing_accepted.status_code == 201, existing_accepted.text
    assert existing_accepted.json()["role"] == "viewer"
    assert existing_accepted.json()["token"].startswith("ogns_")
    assert _count(session_factory, MFACredential) == 0
    audits = _audit_events(session_factory, "membership.invitation_accepted")
    assert len(audits) == 2
    for audit in audits:
        assert "mfa_method" not in audit["details"]
    assert (
        _count(
            session_factory,
            OrganizationMembership,
            OrganizationMembership.user_id == existing_non_mfa["id"],
        )
        == 1
    )


def test_password_reset_revokes_outstanding_mfa_challenges_and_keeps_mfa_enabled(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    _configure_email(monkeypatch)
    user = _create_user(session_factory, frozen_clock, email="reset-mfa@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=3,
    )
    secret = enabled["secret"]
    existing_session_token = "reset-mfa-existing-session"
    _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token=existing_session_token,
    )

    first_login = _login(client, email=user["email"], password=PASSWORD)
    second_login = _login(client, email=user["email"], password=PASSWORD)
    assert first_login.status_code == 200, first_login.text
    assert second_login.status_code == 200, second_login.text
    old_challenges = [
        first_login.json()["challenge_token"],
        second_login.json()["challenge_token"],
    ]

    _anonymous(client)
    reset_request = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": user["email"]},
    )
    assert reset_request.status_code == 202, reset_request.text
    with session_factory() as session:
        reset_token = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.user_id == user["id"])
        )
        assert reset_token is not None
        token_hash = reset_token.token_hash
        raw_reset_token = derive_identity_token(
            "password_reset",
            reset_token.id,
            get_settings().ognivar_identity_token_key,
        )
    assert token_hash == hash_token(raw_reset_token)
    assert raw_reset_token not in _database_text(session_factory)

    reset_confirm = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": raw_reset_token, "password": NEW_PASSWORD},
    )
    assert reset_confirm.status_code == 200, reset_confirm.text
    assert reset_confirm.json() == {
        "detail": "Password reset completed. Sign in with your new password."
    }
    with session_factory() as session:
        stored_user = session.get(User, user["id"])
        assert stored_user is not None
        assert password_hasher.verify(stored_user.password_hash, NEW_PASSWORD)
        with pytest.raises(VerifyMismatchError):
            password_hasher.verify(stored_user.password_hash, PASSWORD)
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.confirmed_at is not None
        assert credential.secret_ciphertext == enabled["ciphertext"]
        assert (
            session.scalar(
                select(func.count())
                .select_from(MFARecoveryCode)
                .where(MFARecoveryCode.consumed_at.is_not(None))
            )
            == 0
        )
        stored_session = session.scalar(
            select(UserSession).where(UserSession.token_hash == hash_token(existing_session_token))
        )
        assert stored_session is not None
        assert stored_session.revoked_at is not None
        for token_value in old_challenges:
            challenge = session.scalar(
                select(MFALoginChallenge).where(
                    MFALoginChallenge.token_hash == hash_mfa_challenge_token(token_value)
                )
            )
            assert challenge is not None
            assert challenge.revoked_at is not None
            assert challenge.consumed_at is None
    audit_events = _audit_events(session_factory, "identity.password_reset_completed")
    assert len(audit_events) == 1
    assert audit_events[0]["details"] == {
        "sessions_revoked": 1,
        "other_reset_tokens_revoked": 0,
        "mfa_challenges_revoked": 2,
    }
    for value in [raw_reset_token, secret, *enabled["recovery_codes"]]:
        assert value not in str(audit_events[0]["details"])
    _assert_not_stored(
        session_factory,
        [raw_reset_token, secret, *enabled["recovery_codes"], existing_session_token],
    )

    old_challenge_verify = _verify(
        client,
        old_challenges[0],
        _code(secret, frozen_clock),
    )
    assert old_challenge_verify.status_code == 401
    assert old_challenge_verify.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 1

    old_password_login = _login(client, email=user["email"], password=PASSWORD)
    assert old_password_login.status_code == 401
    assert old_password_login.json() == {"detail": "Invalid email, password or organisation"}

    new_password_login = _login(client, email=user["email"], password=NEW_PASSWORD)
    assert new_password_login.status_code == 200, new_password_login.text
    new_login_body = new_password_login.json()
    assert new_login_body["mfa_required"] is True
    new_challenge = new_login_body["challenge_token"]
    new_verified = _verify(client, new_challenge, _code(secret, frozen_clock))
    assert new_verified.status_code == 200, new_verified.text
    assert new_verified.json()["token"].startswith("ogns_")
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 2


def test_redeem_password_reset_token_directly_revokes_challenges_and_records_audit(
    session_factory,
    frozen_clock,
):
    user = _create_user(session_factory, frozen_clock, email="direct-reset@example.com")
    _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=2,
    )
    first_challenge = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    second_challenge = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    raw_reset_token = f"reset-{uuid.uuid4().hex}"
    with session_factory() as session:
        session.add(
            PasswordResetToken(
                id=str(uuid.uuid4()),
                user_id=user["id"],
                email=user["email"],
                token_hash=hash_token(raw_reset_token),
                created_at=frozen_clock.current,
                expires_at=frozen_clock.current + timedelta(minutes=30),
            )
        )
        session.commit()

    with session_factory() as session:
        reset_user = redeem_password_reset_token(
            session,
            raw_reset_token,
            NEW_PASSWORD,
            now=frozen_clock.current,
        )
        assert reset_user.id == user["id"]
        assert password_hasher.verify(reset_user.password_hash, NEW_PASSWORD)
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.confirmed_at is not None
        for token_value in (first_challenge, second_challenge):
            challenge = session.scalar(
                select(MFALoginChallenge).where(
                    MFALoginChallenge.token_hash == hash_mfa_challenge_token(token_value)
                )
            )
            assert challenge is not None
            assert challenge.revoked_at is not None
            assert challenge.consumed_at is None
    audits = _audit_events(session_factory, "identity.password_reset_completed")
    assert len(audits) == 1
    assert audits[0]["details"]["mfa_challenges_revoked"] == 2
    assert raw_reset_token not in str(audits[0]["details"])
    _assert_not_stored(session_factory, [raw_reset_token])


def test_rate_limit_policy_table_for_mfa_routes():
    expected = {
        ("POST", "/api/v1/auth/mfa/verify"): ("auth-mfa-verify", 10, 300),
        ("POST", "/api/v1/auth/mfa/enrollment"): ("auth-mfa-enrollment", 10, 300),
        (
            "POST",
            "/api/v1/auth/mfa/enrollment/confirm",
        ): ("auth-mfa-enrollment-confirm", 10, 300),
        ("GET", "/api/v1/auth/mfa/status"): ("auth-mfa-status", 60, 60),
        (
            "POST",
            "/api/v1/auth/mfa/recovery-codes/regenerate",
        ): ("auth-mfa-recovery-regenerate", 5, 900),
        ("POST", "/api/v1/auth/mfa/disable"): ("auth-mfa-disable", 5, 900),
    }
    for key, (bucket_name, limit, window_seconds) in expected.items():
        policy = get_rate_limit_policy(*key)
        assert policy is not None
        assert policy.bucket_name == bucket_name
        assert policy.limit == limit
        assert policy.window_seconds == window_seconds
        assert POLICIES[key] == policy
    assert get_rate_limit_policy("GET", "/api/v1/auth/mfa/verify") is None
    assert get_rate_limit_policy("POST", "/api/v1/auth/mfa/status") is None


def test_mfa_middleware_rate_limit_429_and_no_raw_secrets_in_buckets(
    client,
    session_factory,
):
    _anonymous(client)
    invalid_challenge = "ogmc_" + "a" * 40
    invalid_code = INVALID_LONG_CODE
    for _ in range(10):
        response = _verify(client, invalid_challenge, invalid_code)
        assert response.status_code == 401
        assert response.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    limited = _verify(client, invalid_challenge, invalid_code)
    assert limited.status_code == 429
    assert limited.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited.headers["Retry-After"]) >= 1
    assert limited.headers.get("Cache-Control") == "no-store"
    assert limited.headers.get("X-RateLimit-Limit") == "10"
    rows = _rate_limit_rows(session_factory)
    assert len(rows) == 1
    assert rows[0]["request_count"] == 11
    _assert_bucket_privacy(session_factory, [invalid_challenge, invalid_code])

    password = "do-not-store-this-password"
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/mfa/disable",
            json={"password": password, "code": INVALID_LONG_CODE},
        )
        assert response.status_code == 401
        assert response.json() == {"detail": "Authentication required"}
    limited_disable = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": password, "code": INVALID_LONG_CODE},
    )
    assert limited_disable.status_code == 429
    assert limited_disable.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited_disable.headers["Retry-After"]) >= 1
    assert limited_disable.headers.get("Cache-Control") == "no-store"
    assert limited_disable.headers.get("X-RateLimit-Limit") == "5"
    _assert_bucket_privacy(session_factory, [password, INVALID_LONG_CODE])


def test_mfa_middleware_fail_closed_503_when_rate_limit_db_unavailable(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    original_factory = client.app.state.rate_limit_session_factory
    client.app.state.rate_limit_session_factory = _FailingSessionFactory()
    _anonymous(client)
    middleware_response = _verify(
        client,
        "ogmc_" + "b" * 40,
        INVALID_LONG_CODE,
    )
    assert middleware_response.status_code == 503
    assert middleware_response.json() == {"detail": RATE_LIMIT_UNAVAILABLE_DETAIL}
    assert middleware_response.headers.get("Retry-After") == "5"
    assert middleware_response.headers.get("Cache-Control") == "no-store"

    user = _create_user(session_factory, frozen_clock, email="fail-closed-account@example.com")
    enabled = _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    challenge_token = _create_challenge(session_factory, frozen_clock, user_id=user["id"])
    monkeypatch.setattr("app.api.get_rate_limit_policy", lambda method, path: None)
    client.app.state.rate_limit_session_factory = _FailingSessionFactory()
    account_response = _verify(
        client,
        challenge_token,
        _code(enabled["secret"], frozen_clock),
    )
    assert account_response.status_code == 503
    assert account_response.json() == {"detail": RATE_LIMIT_UNAVAILABLE_DETAIL}
    assert account_response.headers.get("Retry-After") == "5"
    assert account_response.headers.get("Cache-Control") == "no-store"
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(challenge_token)
            )
        )
        assert challenge is not None
        assert challenge.consumed_at is None
        assert challenge.revoked_at is None
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0
    client.app.state.rate_limit_session_factory = original_factory


def test_mfa_verify_account_rate_limit_and_bucket_privacy(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    monkeypatch.setattr("app.api.get_rate_limit_policy", lambda method, path: None)
    user = _create_user(session_factory, frozen_clock, email="verify-bucket@example.com")
    _enable_mfa_direct(session_factory, frozen_clock, user_id=user["id"])
    _anonymous(client)

    bogus_token = "ogmc_" + "c" * 40
    bogus_response = _verify(client, bogus_token, INVALID_LONG_CODE)
    assert bogus_response.status_code == 401
    assert _bucket_row(session_factory, "auth-mfa-verify-account", user["id"]) is None

    challenges = [
        _create_challenge(session_factory, frozen_clock, user_id=user["id"]) for _ in range(3)
    ]
    attempts_per_challenge = [4, 4, 2]
    for challenge_token, count in zip(challenges, attempts_per_challenge, strict=True):
        for _ in range(count):
            response = _verify(client, challenge_token, INVALID_LONG_CODE)
            assert response.status_code == 401
            assert response.json() == {"detail": INVALID_CHALLENGE_DETAIL}
    bucket = _bucket_row(session_factory, "auth-mfa-verify-account", user["id"])
    assert bucket is not None
    assert bucket["request_count"] == 10

    limited = _verify(client, challenges[2], INVALID_LONG_CODE)
    assert limited.status_code == 429
    assert limited.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited.headers["Retry-After"]) >= 1
    assert limited.headers.get("Cache-Control") == "no-store"
    bucket = _bucket_row(session_factory, "auth-mfa-verify-account", user["id"])
    assert bucket is not None
    assert bucket["request_count"] == 11
    with session_factory() as session:
        challenge = session.scalar(
            select(MFALoginChallenge).where(
                MFALoginChallenge.token_hash == hash_mfa_challenge_token(challenges[2])
            )
        )
        assert challenge is not None
        assert challenge.attempt_count == 2
        assert challenge.consumed_at is None
    _assert_bucket_privacy(
        session_factory,
        [*challenges, bogus_token, INVALID_LONG_CODE, user["id"]],
    )
    assert _count(session_factory, UserSession, UserSession.user_id == user["id"]) == 0


def test_mfa_enrollment_and_confirm_account_rate_limits_and_bucket_privacy(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    monkeypatch.setattr("app.api.get_rate_limit_policy", lambda method, path: None)
    user = _create_user(session_factory, frozen_clock, email="enroll-bucket@example.com")
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="enroll-bucket-session",
    )
    _use_bearer(client, session_token)

    secrets: list[str] = []
    for _ in range(5):
        response = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
        assert response.status_code == 200, response.text
        secrets.append(response.json()["secret"])
    limited_enrollment = client.post("/api/v1/auth/mfa/enrollment", json={"password": PASSWORD})
    assert limited_enrollment.status_code == 429
    assert limited_enrollment.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited_enrollment.headers["Retry-After"]) >= 1
    assert limited_enrollment.headers.get("Cache-Control") == "no-store"
    enrollment_bucket = _bucket_row(session_factory, "auth-mfa-enrollment-user", user["id"])
    assert enrollment_bucket is not None
    assert enrollment_bucket["request_count"] == 6
    _assert_bucket_privacy(
        session_factory,
        [*secrets, session_token, user["id"], "auth-mfa-enrollment-user"],
    )

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/mfa/enrollment/confirm",
            json={"password": PASSWORD, "code": INVALID_LONG_CODE},
        )
        assert response.status_code == 400
        assert response.json() == {"detail": "Invalid authentication code"}
    limited_confirm = client.post(
        "/api/v1/auth/mfa/enrollment/confirm",
        json={"password": PASSWORD, "code": INVALID_LONG_CODE},
    )
    assert limited_confirm.status_code == 429
    assert limited_confirm.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited_confirm.headers["Retry-After"]) >= 1
    assert limited_confirm.headers.get("Cache-Control") == "no-store"
    confirm_bucket = _bucket_row(
        session_factory,
        "auth-mfa-enrollment-confirm-user",
        user["id"],
    )
    assert confirm_bucket is not None
    assert confirm_bucket["request_count"] == 6
    _assert_bucket_privacy(
        session_factory,
        [*secrets, INVALID_LONG_CODE, session_token, user["id"]],
    )
    with session_factory() as session:
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.confirmed_at is None
        assert credential.secret_ciphertext


def test_mfa_regenerate_and_disable_account_rate_limits_and_bucket_privacy(
    client,
    session_factory,
    frozen_clock,
    monkeypatch,
):
    monkeypatch.setattr("app.api.get_rate_limit_policy", lambda method, path: None)
    user = _create_user(session_factory, frozen_clock, email="management-bucket@example.com")
    enabled = _enable_mfa_direct(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        recovery_count=2,
    )
    session_token = _add_session(
        session_factory,
        frozen_clock,
        user_id=user["id"],
        token="management-bucket-session",
    )
    _use_bearer(client, session_token)
    wrong_password = "wrong-password-for-bucket-test"

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/mfa/recovery-codes/regenerate",
            json={"password": wrong_password, "code": INVALID_LONG_CODE},
        )
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid credentials"}
    limited_regenerate = client.post(
        "/api/v1/auth/mfa/recovery-codes/regenerate",
        json={"password": wrong_password, "code": INVALID_LONG_CODE},
    )
    assert limited_regenerate.status_code == 429
    assert limited_regenerate.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited_regenerate.headers["Retry-After"]) >= 1
    assert limited_regenerate.headers.get("Cache-Control") == "no-store"
    regenerate_bucket = _bucket_row(
        session_factory,
        "auth-mfa-recovery-regenerate-user",
        user["id"],
    )
    assert regenerate_bucket is not None
    assert regenerate_bucket["request_count"] == 6
    _assert_bucket_privacy(
        session_factory,
        [wrong_password, INVALID_LONG_CODE, session_token, user["id"]],
    )

    for _ in range(5):
        response = client.post(
            "/api/v1/auth/mfa/disable",
            json={"password": wrong_password, "code": INVALID_LONG_CODE},
        )
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid credentials"}
    limited_disable = client.post(
        "/api/v1/auth/mfa/disable",
        json={"password": wrong_password, "code": INVALID_LONG_CODE},
    )
    assert limited_disable.status_code == 429
    assert limited_disable.json() == {"detail": "Too many requests. Try again later."}
    assert int(limited_disable.headers["Retry-After"]) >= 1
    assert limited_disable.headers.get("Cache-Control") == "no-store"
    disable_bucket = _bucket_row(session_factory, "auth-mfa-disable-user", user["id"])
    assert disable_bucket is not None
    assert disable_bucket["request_count"] == 6
    _assert_bucket_privacy(
        session_factory,
        [wrong_password, INVALID_LONG_CODE, session_token, user["id"]],
    )
    with session_factory() as session:
        credential = session.scalar(
            select(MFACredential).where(MFACredential.user_id == user["id"])
        )
        assert credential is not None
        assert credential.confirmed_at is not None
        assert credential.secret_ciphertext == enabled["ciphertext"]
    assert _count(session_factory, MFARecoveryCode) == 2
    assert _count(session_factory, MFARecoveryCode, MFARecoveryCode.consumed_at.is_not(None)) == 0
    assert _audit_events(session_factory, "mfa.recovery_codes_regenerated") == []
    assert _audit_events(session_factory, "mfa.disabled") == []
