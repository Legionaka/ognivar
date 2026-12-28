import hmac
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, delete, func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.mfa_crypto import (
    TOTP_DIGITS,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_mfa_challenge_token,
    generate_recovery_codes,
    generate_totp_secret,
    hash_mfa_challenge_token,
    hash_recovery_code,
    normalize_recovery_code,
    verify_totp_code,
)
from app.models import MFACredential, MFALoginChallenge, MFARecoveryCode, User

MAX_LOGIN_CHALLENGE_ATTEMPTS = 5


class MFAAlreadyEnabledError(RuntimeError):
    """Raised when MFA is already confirmed for the user."""


class MFAEnrollmentRequiredError(RuntimeError):
    """Raised when no active MFA credential exists for the user."""


class MFAInvalidCodeError(RuntimeError):
    """Raised when a submitted TOTP or recovery code is invalid."""


class MFAChallengeInvalidError(RuntimeError):
    """Raised when an MFA login challenge is missing, expired or unusable."""


def _utcnow(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _strip_code_separators(value: str) -> str:
    return "".join(character for character in value if not character.isspace() and character != "-")


def credential_for_user(
    db: Session, user_id: str, *, for_update: bool = False
) -> MFACredential | None:
    statement = select(MFACredential).where(MFACredential.user_id == user_id)
    if for_update:
        statement = statement.with_for_update()
    return db.scalar(statement)


def active_credential(
    db: Session, user_id: str, *, for_update: bool = False
) -> MFACredential | None:
    statement = select(MFACredential).where(
        MFACredential.user_id == user_id,
        MFACredential.confirmed_at.is_not(None),
    )
    if for_update:
        statement = statement.with_for_update()
    return db.scalar(statement)


def _delete_recovery_codes(db: Session, credential_id: str) -> None:
    db.execute(
        delete(MFARecoveryCode)
        .where(MFARecoveryCode.credential_id == credential_id)
        .execution_options(synchronize_session=False)
    )


def _insert_recovery_codes(
    db: Session, credential_id: str, hashes: list[str], timestamp: datetime
) -> None:
    for code_hash in hashes:
        db.add(
            MFARecoveryCode(
                credential_id=credential_id,
                code_hash=code_hash,
                created_at=timestamp,
            )
        )


def _verify_totp_for_active_credential(
    credential: MFACredential,
    *,
    secret: str,
    code: str,
    timestamp: datetime,
) -> None:
    matched = verify_totp_code(secret, code, at_time=timestamp)
    if matched is None:
        raise MFAInvalidCodeError("Invalid authentication code")
    if (
        credential.last_used_totp_counter is not None
        and matched <= credential.last_used_totp_counter
    ):
        raise MFAInvalidCodeError("Authentication code has already been used")
    credential.last_used_totp_counter = matched
    credential.last_used_at = timestamp
    credential.updated_at = timestamp


def start_enrollment(
    db: Session, *, user: User, now: datetime | None = None
) -> tuple[MFACredential, str]:
    timestamp = _utcnow(now)
    credential = credential_for_user(db, user.id, for_update=True)
    if credential is not None and credential.confirmed_at is not None:
        raise MFAAlreadyEnabledError("MFA is already enabled for this user")

    secret = generate_totp_secret()
    ciphertext = encrypt_totp_secret(secret, user_id=user.id)

    if credential is not None:
        credential.secret_ciphertext = ciphertext
        credential.updated_at = timestamp
        credential.confirmed_at = None
        credential.last_used_at = None
        credential.last_used_totp_counter = None
        _delete_recovery_codes(db, credential.id)
        db.flush()
    else:
        credential = MFACredential(
            user_id=user.id,
            secret_ciphertext=ciphertext,
            created_at=timestamp,
            updated_at=timestamp,
        )
        db.add(credential)
        db.flush()
    return credential, secret


def confirm_enrollment(
    db: Session, *, user_id: str, code: str, now: datetime | None = None
) -> tuple[MFACredential, list[str]]:
    timestamp = _utcnow(now)
    credential = credential_for_user(db, user_id, for_update=True)
    if credential is None:
        raise MFAEnrollmentRequiredError("MFA enrollment is required")
    if credential.confirmed_at is not None:
        raise MFAAlreadyEnabledError("MFA is already enabled for this user")

    secret = decrypt_totp_secret(credential.secret_ciphertext, user_id=user_id)
    matched = verify_totp_code(secret, code, at_time=timestamp)
    if matched is None:
        raise MFAInvalidCodeError("Invalid authentication code")
    if (
        credential.last_used_totp_counter is not None
        and matched <= credential.last_used_totp_counter
    ):
        raise MFAInvalidCodeError("Authentication code has already been used")

    credential.confirmed_at = timestamp
    credential.last_used_at = timestamp
    credential.last_used_totp_counter = matched
    credential.updated_at = timestamp

    _delete_recovery_codes(db, credential.id)
    display_codes, hashes = generate_recovery_codes()
    _insert_recovery_codes(db, credential.id, hashes, timestamp)
    db.flush()
    return credential, display_codes


def verify_second_factor(
    db: Session,
    *,
    user_id: str,
    code: str,
    now: datetime | None = None,
    allow_recovery: bool = True,
) -> tuple[MFACredential, str]:
    timestamp = _utcnow(now)
    credential = active_credential(db, user_id, for_update=True)
    if credential is None:
        raise MFAEnrollmentRequiredError("MFA enrollment is required")

    secret = decrypt_totp_secret(credential.secret_ciphertext, user_id=user_id)
    normalized_code = _strip_code_separators(code)
    if (
        len(normalized_code) == TOTP_DIGITS
        and normalized_code.isascii()
        and normalized_code.isdigit()
    ):
        _verify_totp_for_active_credential(
            credential,
            secret=secret,
            code=normalized_code,
            timestamp=timestamp,
        )
        db.flush()
        return credential, "totp"

    if not allow_recovery:
        raise MFAInvalidCodeError("Invalid authentication code")

    normalized_recovery = normalize_recovery_code(code)
    submitted_hash = hash_recovery_code(normalized_recovery)
    recovery_codes = db.scalars(
        select(MFARecoveryCode)
        .where(
            MFARecoveryCode.credential_id == credential.id,
            MFARecoveryCode.consumed_at.is_(None),
        )
        .with_for_update()
    ).all()
    matched_code = None
    for recovery_code in recovery_codes:
        if hmac.compare_digest(recovery_code.code_hash, submitted_hash):
            matched_code = recovery_code
            break
    if matched_code is None:
        raise MFAInvalidCodeError("Invalid authentication code")

    result = db.execute(
        update(MFARecoveryCode)
        .where(
            MFARecoveryCode.id == matched_code.id,
            MFARecoveryCode.consumed_at.is_(None),
        )
        .values(consumed_at=timestamp)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise MFAInvalidCodeError("Invalid authentication code")

    matched_code.consumed_at = timestamp
    credential.last_used_at = timestamp
    credential.updated_at = timestamp
    db.flush()
    return credential, "recovery_code"


def regenerate_recovery_codes(
    db: Session, *, user_id: str, code: str, now: datetime | None = None
) -> tuple[MFACredential, list[str]]:
    timestamp = _utcnow(now)
    credential = active_credential(db, user_id, for_update=True)
    if credential is None:
        raise MFAEnrollmentRequiredError("MFA enrollment is required")

    secret = decrypt_totp_secret(credential.secret_ciphertext, user_id=user_id)
    _verify_totp_for_active_credential(
        credential,
        secret=secret,
        code=code,
        timestamp=timestamp,
    )

    _delete_recovery_codes(db, credential.id)
    display_codes, hashes = generate_recovery_codes()
    _insert_recovery_codes(db, credential.id, hashes, timestamp)
    db.flush()
    return credential, display_codes


def disable_mfa(db: Session, *, user_id: str, now: datetime | None = None) -> int:
    timestamp = _utcnow(now)
    credential = active_credential(db, user_id, for_update=True)
    if credential is None:
        raise MFAEnrollmentRequiredError("MFA enrollment is required")

    credential_id = credential.id
    _delete_recovery_codes(db, credential_id)
    db.execute(
        delete(MFACredential)
        .where(MFACredential.id == credential_id)
        .execution_options(synchronize_session=False)
    )
    revoked = revoke_user_challenges(db, user_id=user_id, now=timestamp)
    db.flush()
    return revoked


def recovery_codes_remaining(db: Session, *, credential_id: str) -> int:
    total = db.scalar(
        select(func.count())
        .select_from(MFARecoveryCode)
        .where(
            MFARecoveryCode.credential_id == credential_id,
            MFARecoveryCode.consumed_at.is_(None),
        )
    )
    return int(total or 0)


def create_login_challenge(
    db: Session, *, user_id: str, organization_id: str, now: datetime | None = None
) -> tuple[MFALoginChallenge, str]:
    timestamp = _utcnow(now)
    raw_token, token_hash = generate_mfa_challenge_token()
    expires_at = timestamp + timedelta(minutes=get_settings().mfa_challenge_minutes)
    challenge = MFALoginChallenge(
        user_id=user_id,
        organization_id=organization_id,
        token_hash=token_hash,
        created_at=timestamp,
        expires_at=expires_at,
        attempt_count=0,
    )
    db.add(challenge)
    db.flush()
    return challenge, raw_token


def find_valid_login_challenge(
    db: Session, *, raw_token: str, now: datetime | None = None
) -> MFALoginChallenge:
    timestamp = _utcnow(now)
    challenge = db.scalar(
        select(MFALoginChallenge).where(
            MFALoginChallenge.token_hash == hash_mfa_challenge_token(raw_token),
            MFALoginChallenge.consumed_at.is_(None),
            MFALoginChallenge.revoked_at.is_(None),
            MFALoginChallenge.expires_at > timestamp,
        )
    )
    if challenge is None:
        raise MFAChallengeInvalidError("MFA login challenge is invalid or expired")
    return challenge


def record_login_challenge_failure(
    db: Session,
    *,
    challenge: MFALoginChallenge,
    now: datetime | None = None,
) -> int:
    timestamp = _utcnow(now)
    next_attempt = MFALoginChallenge.attempt_count + 1
    result = db.execute(
        update(MFALoginChallenge)
        .where(
            MFALoginChallenge.id == challenge.id,
            MFALoginChallenge.consumed_at.is_(None),
            MFALoginChallenge.revoked_at.is_(None),
            MFALoginChallenge.expires_at > timestamp,
        )
        .values(
            attempt_count=next_attempt,
            revoked_at=case(
                (
                    next_attempt >= MAX_LOGIN_CHALLENGE_ATTEMPTS,
                    timestamp,
                ),
                else_=MFALoginChallenge.revoked_at,
            ),
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        return challenge.attempt_count or 0
    return (challenge.attempt_count or 0) + 1


def consume_login_challenge(
    db: Session,
    *,
    challenge: MFALoginChallenge,
    now: datetime | None = None,
) -> None:
    timestamp = _utcnow(now)
    result = db.execute(
        update(MFALoginChallenge)
        .where(
            MFALoginChallenge.id == challenge.id,
            MFALoginChallenge.consumed_at.is_(None),
            MFALoginChallenge.revoked_at.is_(None),
            MFALoginChallenge.expires_at > timestamp,
        )
        .values(consumed_at=timestamp)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        raise MFAChallengeInvalidError("MFA login challenge is invalid or expired")
    challenge.consumed_at = timestamp
    db.flush()


def revoke_user_challenges(db: Session, *, user_id: str, now: datetime | None = None) -> int:
    timestamp = _utcnow(now)
    result = db.execute(
        update(MFALoginChallenge)
        .where(
            MFALoginChallenge.user_id == user_id,
            MFALoginChallenge.consumed_at.is_(None),
            MFALoginChallenge.revoked_at.is_(None),
        )
        .values(revoked_at=timestamp)
        .execution_options(synchronize_session=False)
    )
    return int(result.rowcount or 0)
