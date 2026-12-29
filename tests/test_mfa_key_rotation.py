import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError

from app import mfa_key_rotation
from app.config import get_settings
from app.mfa_crypto import (
    MFAConfigurationError,
    MFAInvalidCiphertextError,
    configured_mfa_key_identifiers,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    parse_totp_envelope,
    reencrypt_totp_secret,
    totp_envelope_key_id,
)
from app.mfa_key_rotation import (
    main,
    rotate_mfa_secrets,
    verify_mfa_key_retirement,
)
from app.models import (
    AuditEvent,
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    OrganizationMembership,
    User,
    UserSession,
)

OLD_KEY = "O" * 40
NEW_KEY = "N" * 40
UNKNOWN_KEY = "U" * 40
DEFAULT_ORGANIZATION_ID = "test-default-organization"
NOW = datetime(2026, 2, 1, 12, 0, tzinfo=UTC)


def _configure_keys(monkeypatch, *, current: str, previous: str = "") -> None:
    if current:
        monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY", current)
    else:
        monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY", raising=False)
    if previous:
        monkeypatch.setenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", previous)
    else:
        monkeypatch.delenv("OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS", raising=False)
    get_settings.cache_clear()


def _encrypt_with_key(monkeypatch, secret: str, user_id: str, *, key: str) -> str:
    _configure_keys(monkeypatch, current=key)
    try:
        return encrypt_totp_secret(secret, user_id=user_id)
    finally:
        _configure_keys(monkeypatch, current=NEW_KEY, previous=OLD_KEY)


@pytest.fixture(autouse=True)
def rotation_environment(monkeypatch):
    _configure_keys(monkeypatch, current=NEW_KEY, previous=OLD_KEY)
    yield
    get_settings.cache_clear()


def _create_credential(
    session_factory,
    monkeypatch,
    *,
    confirmed: bool = True,
    key: str = OLD_KEY,
    secret: str | None = None,
    replay_counter: int | None = None,
    updated_at: datetime | None = None,
    recovery_count: int = 0,
    with_related_state: bool = False,
):
    timestamp = updated_at or NOW
    user_id = str(uuid.uuid4())
    credential_id = str(uuid.uuid4())
    resolved_secret = secret or generate_totp_secret()
    ciphertext = _encrypt_with_key(monkeypatch, resolved_secret, user_id, key=key)
    recovery_hashes = []
    if recovery_count:
        _codes, recovery_hashes = generate_recovery_codes(recovery_count)
    with session_factory() as session:
        session.add(
            User(
                id=user_id,
                email=f"rotation-{uuid.uuid4().hex[:10]}@example.test",
                display_name="Rotation Test User",
                password_hash="$argon2id$test-only",
                created_at=timestamp,
            )
        )
        session.flush()
        session.add(
            MFACredential(
                id=credential_id,
                user_id=user_id,
                secret_ciphertext=ciphertext,
                created_at=timestamp,
                updated_at=timestamp,
                confirmed_at=timestamp if confirmed else None,
                last_used_at=timestamp if confirmed else None,
                last_used_totp_counter=replay_counter if confirmed else None,
            )
        )
        for code_hash in recovery_hashes:
            session.add(
                MFARecoveryCode(
                    credential_id=credential_id,
                    code_hash=code_hash,
                    created_at=timestamp,
                )
            )
        if with_related_state:
            session.add(
                OrganizationMembership(
                    id=str(uuid.uuid4()),
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    user_id=user_id,
                    role="member",
                    created_at=timestamp,
                    updated_at=timestamp,
                )
            )
            session.add(
                UserSession(
                    id=str(uuid.uuid4()),
                    user_id=user_id,
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    token_hash=f"{uuid.uuid4().hex}{uuid.uuid4().hex}",
                    created_at=timestamp,
                    expires_at=timestamp + timedelta(hours=2),
                )
            )
            session.add(
                MFALoginChallenge(
                    id=str(uuid.uuid4()),
                    user_id=user_id,
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    token_hash=f"{uuid.uuid4().hex}{uuid.uuid4().hex}",
                    created_at=timestamp,
                    expires_at=timestamp + timedelta(minutes=5),
                    attempt_count=0,
                )
            )
            session.add(
                AuditEvent(
                    id=str(uuid.uuid4()),
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    actor_user_id=user_id,
                    action="mfa.enabled",
                    target_type="user",
                    target_id=user_id,
                    details={"method": "totp"},
                    created_at=timestamp,
                )
            )
        session.commit()
    return {
        "user_id": user_id,
        "credential_id": credential_id,
        "secret": resolved_secret,
        "ciphertext": ciphertext,
    }


def _tampered_ciphertext(ciphertext: str) -> str:
    _, key_id, payload = ciphertext.split(":")
    raw = bytearray(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    raw[-1] ^= 0x01
    return f"mfa1:{key_id}:{base64.urlsafe_b64encode(bytes(raw)).decode('ascii').rstrip('=')}"


def test_crypto_envelope_helpers_classify_and_reencrypt(monkeypatch):
    secret = generate_totp_secret()
    user_id = "rotation-crypto-user"
    old_ciphertext = _encrypt_with_key(monkeypatch, secret, user_id, key=OLD_KEY)

    identifiers = configured_mfa_key_identifiers()
    assert identifiers.previous_key_id is not None
    assert totp_envelope_key_id(old_ciphertext) == identifiers.previous_key_id
    parsed_key_id, payload = parse_totp_envelope(old_ciphertext)
    assert parsed_key_id == identifiers.previous_key_id
    assert payload

    for malformed in (
        "not-an-envelope",
        "mfa1:only-two-parts",
        "mfa2:keyid:payload",
    ):
        with pytest.raises(MFAInvalidCiphertextError):
            parse_totp_envelope(malformed)
        with pytest.raises(MFAInvalidCiphertextError):
            totp_envelope_key_id(malformed)
    for malformed in (
        "mfa1:keyid:",
        "mfa1:keyid:%%%%",
    ):
        with pytest.raises(MFAInvalidCiphertextError):
            parse_totp_envelope(malformed)

    rotated = reencrypt_totp_secret(old_ciphertext, user_id=user_id)
    assert rotated != old_ciphertext
    assert totp_envelope_key_id(rotated) == identifiers.current_key_id
    assert parse_totp_envelope(rotated)[1] != payload
    assert decrypt_totp_secret(rotated, user_id=user_id) == secret
    _configure_keys(monkeypatch, current=NEW_KEY)
    assert decrypt_totp_secret(rotated, user_id=user_id) == secret
    with pytest.raises(MFAInvalidCiphertextError):
        decrypt_totp_secret(rotated, user_id="other-user")

    _configure_keys(monkeypatch, current="")
    with pytest.raises(MFAConfigurationError):
        configured_mfa_key_identifiers()


def test_dry_run_is_read_only_and_reports_aggregate_counts(session_factory, monkeypatch):
    credential = _create_credential(
        session_factory,
        monkeypatch,
        confirmed=True,
        replay_counter=42,
        recovery_count=3,
        with_related_state=True,
    )
    with session_factory() as session:
        before_credential = session.get(MFACredential, credential["credential_id"])
        before = {
            "secret_ciphertext": before_credential.secret_ciphertext,
            "updated_at": before_credential.updated_at,
            "confirmed_at": before_credential.confirmed_at,
            "last_used_at": before_credential.last_used_at,
            "last_used_totp_counter": before_credential.last_used_totp_counter,
            "user_id": before_credential.user_id,
        }
        before_codes = sorted(
            session.scalars(
                select(MFARecoveryCode.code_hash).where(
                    MFARecoveryCode.credential_id == credential["credential_id"]
                )
            )
        )
        before_sessions = session.scalar(select(func.count(UserSession.id)))
        before_challenges = session.scalar(select(func.count(MFALoginChallenge.id)))
        before_audits = session.scalar(select(func.count(AuditEvent.id)))

    summary = rotate_mfa_secrets(session_factory, dry_run=True, batch_size=10)

    assert summary.mode == "dry-run"
    assert summary.scanned == 1
    assert summary.eligible == 1
    assert summary.migrated == 0
    assert summary.remaining_previous == 1
    assert summary.complete is True

    with session_factory() as session:
        after_credential = session.get(MFACredential, credential["credential_id"])
        assert after_credential.secret_ciphertext == before["secret_ciphertext"]
        assert after_credential.updated_at == before["updated_at"]
        assert after_credential.confirmed_at == before["confirmed_at"]
        assert after_credential.last_used_at == before["last_used_at"]
        assert after_credential.last_used_totp_counter == before["last_used_totp_counter"]
        assert after_credential.user_id == before["user_id"]
        assert (
            sorted(
                session.scalars(
                    select(MFARecoveryCode.code_hash).where(
                        MFARecoveryCode.credential_id == credential["credential_id"]
                    )
                )
            )
            == before_codes
        )
        assert session.scalar(select(func.count(UserSession.id))) == before_sessions
        assert session.scalar(select(func.count(MFALoginChallenge.id))) == before_challenges
        assert session.scalar(select(func.count(AuditEvent.id))) == before_audits


def test_apply_migrates_confirmed_and_pending_and_preserves_state(session_factory, monkeypatch):
    confirmed = _create_credential(
        session_factory,
        monkeypatch,
        confirmed=True,
        replay_counter=77,
        recovery_count=4,
        with_related_state=True,
    )
    pending = _create_credential(session_factory, monkeypatch, confirmed=False)
    with session_factory() as session:
        before_confirmed = session.get(MFACredential, confirmed["credential_id"])
        confirmed_updated_at = before_confirmed.updated_at
        confirmed_last_used_at = before_confirmed.last_used_at
        before_codes = sorted(
            session.scalars(
                select(MFARecoveryCode.code_hash).where(
                    MFARecoveryCode.credential_id == confirmed["credential_id"]
                )
            )
        )
        before_sessions = session.scalar(select(func.count(UserSession.id)))
        before_challenges = session.scalar(select(func.count(MFALoginChallenge.id)))
        before_audits = session.scalar(select(func.count(AuditEvent.id)))

    summary = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=1)

    assert summary.mode == "apply"
    assert summary.scanned == 2
    assert summary.eligible == 2
    assert summary.migrated == 2
    assert summary.already_current == 0
    assert summary.remaining_previous == 0
    assert summary.complete is True
    assert summary.batches == 2

    current_key_id = configured_mfa_key_identifiers().current_key_id
    previous_key_id = configured_mfa_key_identifiers().previous_key_id
    with session_factory() as session:
        rotated_confirmed = session.get(MFACredential, confirmed["credential_id"])
        rotated_pending = session.get(MFACredential, pending["credential_id"])
        assert rotated_confirmed.user_id == confirmed["user_id"]
        assert rotated_pending.user_id == pending["user_id"]
        assert rotated_confirmed.secret_ciphertext != confirmed["ciphertext"]
        assert rotated_pending.secret_ciphertext != pending["ciphertext"]
        assert totp_envelope_key_id(rotated_confirmed.secret_ciphertext) == current_key_id
        assert totp_envelope_key_id(rotated_pending.secret_ciphertext) == current_key_id
        assert totp_envelope_key_id(confirmed["ciphertext"]) == previous_key_id
        assert (
            decrypt_totp_secret(rotated_confirmed.secret_ciphertext, user_id=confirmed["user_id"])
            == confirmed["secret"]
        )
        assert (
            decrypt_totp_secret(rotated_pending.secret_ciphertext, user_id=pending["user_id"])
            == pending["secret"]
        )
        assert rotated_confirmed.confirmed_at is not None
        assert rotated_pending.confirmed_at is None
        assert rotated_confirmed.last_used_totp_counter == 77
        assert rotated_confirmed.updated_at == confirmed_updated_at
        assert rotated_confirmed.last_used_at == confirmed_last_used_at
        assert (
            sorted(
                session.scalars(
                    select(MFARecoveryCode.code_hash).where(
                        MFARecoveryCode.credential_id == confirmed["credential_id"]
                    )
                )
            )
            == before_codes
        )
        assert session.scalar(select(func.count(UserSession.id))) == before_sessions
        assert session.scalar(select(func.count(MFALoginChallenge.id))) == before_challenges
        assert session.scalar(select(func.count(AuditEvent.id))) == before_audits

    repeated = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=10)
    assert repeated.eligible == 0
    assert repeated.migrated == 0
    assert repeated.already_current == 2
    assert repeated.complete is True
    with session_factory() as session:
        assert (
            session.get(MFACredential, confirmed["credential_id"]).secret_ciphertext
            == rotated_confirmed.secret_ciphertext
        )
        assert (
            session.get(MFACredential, pending["credential_id"]).secret_ciphertext
            == rotated_pending.secret_ciphertext
        )

    verification = verify_mfa_key_retirement(session_factory, batch_size=10)
    assert verification.mode == "verify-retirement"
    assert verification.remaining_previous == 0
    assert verification.already_current == 2
    assert verification.complete is True


def test_unknown_malformed_and_undecryptable_envelopes_block_completion(
    session_factory, monkeypatch
):
    valid_old = _create_credential(session_factory, monkeypatch, key=OLD_KEY)
    unknown_key = _create_credential(session_factory, monkeypatch, key=UNKNOWN_KEY)
    malformed_user_id = str(uuid.uuid4())
    malformed_id = str(uuid.uuid4())
    undecryptable_id = str(uuid.uuid4())
    undecryptable_user_id = str(uuid.uuid4())
    tampered = _tampered_ciphertext(valid_old["ciphertext"])
    with session_factory() as session:
        session.add(
            User(
                id=malformed_user_id,
                email=f"malformed-{uuid.uuid4().hex[:10]}@example.test",
                display_name="Malformed User",
                password_hash="$argon2id$test-only",
                created_at=NOW,
            )
        )
        session.add(
            User(
                id=undecryptable_user_id,
                email=f"tampered-{uuid.uuid4().hex[:10]}@example.test",
                display_name="Tampered User",
                password_hash="$argon2id$test-only",
                created_at=NOW,
            )
        )
        session.flush()
        session.add(
            MFACredential(
                id=malformed_id,
                user_id=malformed_user_id,
                secret_ciphertext="not-a-valid-envelope",
                created_at=NOW,
                updated_at=NOW,
                confirmed_at=NOW,
            )
        )
        session.add(
            MFACredential(
                id=undecryptable_id,
                user_id=undecryptable_user_id,
                secret_ciphertext=tampered,
                created_at=NOW,
                updated_at=NOW,
                confirmed_at=NOW,
            )
        )
        session.commit()

    dry_run = rotate_mfa_secrets(session_factory, dry_run=True, batch_size=10)
    assert dry_run.scanned == 4
    assert dry_run.eligible == 1
    assert dry_run.unknown_key == 1
    assert dry_run.malformed == 1
    assert dry_run.undecryptable == 1
    assert dry_run.complete is False

    applied = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=10)
    assert applied.scanned == 4
    assert applied.migrated == 1
    assert applied.unknown_key == 1
    assert applied.malformed == 1
    assert applied.undecryptable == 1
    assert applied.remaining_previous == 0
    assert applied.complete is False

    with session_factory() as session:
        assert (
            session.get(MFACredential, valid_old["credential_id"]).secret_ciphertext
            != valid_old["ciphertext"]
        )
        assert (
            session.get(MFACredential, unknown_key["credential_id"]).secret_ciphertext
            == unknown_key["ciphertext"]
        )
        assert session.get(MFACredential, malformed_id).secret_ciphertext == "not-a-valid-envelope"
        assert session.get(MFACredential, undecryptable_id).secret_ciphertext == tampered

    verification = verify_mfa_key_retirement(session_factory, batch_size=10)
    assert verification.remaining_previous == 0
    assert verification.unknown_key == 1
    assert verification.malformed == 1
    assert verification.undecryptable == 1
    assert verification.complete is False


def test_conditional_update_conflict_preserves_concurrent_ciphertext(session_factory, monkeypatch):
    credential = _create_credential(session_factory, monkeypatch, key=OLD_KEY)
    real_reencrypt = mfa_key_rotation.reencrypt_totp_secret

    def racing_reencrypt(ciphertext, *, user_id):
        new_ciphertext = real_reencrypt(ciphertext, user_id=user_id)
        with session_factory() as other_session:
            row = other_session.get(MFACredential, credential["credential_id"])
            row.secret_ciphertext = new_ciphertext
            other_session.commit()
        return new_ciphertext

    monkeypatch.setattr(mfa_key_rotation, "reencrypt_totp_secret", racing_reencrypt)
    summary = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=10)

    assert summary.conflicts == 1
    assert summary.migrated == 0
    assert summary.complete is False


def test_apply_resumes_after_interruption_and_honors_batches(session_factory, monkeypatch):
    credentials = [_create_credential(session_factory, monkeypatch, key=OLD_KEY) for _ in range(4)]
    real_apply = mfa_key_rotation._apply_one_credential
    calls = 0

    def interrupting_apply(factory, credential_id, *, keys):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return real_apply(factory, credential_id, keys=keys)

    monkeypatch.setattr(mfa_key_rotation, "_apply_one_credential", interrupting_apply)
    with pytest.raises(KeyboardInterrupt):
        rotate_mfa_secrets(session_factory, dry_run=False, batch_size=1)

    with session_factory() as session:
        statuses = [
            totp_envelope_key_id(
                session.get(MFACredential, credential["credential_id"]).secret_ciphertext
            )
            for credential in credentials
        ]
    current_key_id = configured_mfa_key_identifiers().current_key_id
    previous_key_id = configured_mfa_key_identifiers().previous_key_id
    assert statuses.count(current_key_id) == 1
    assert statuses.count(previous_key_id) == 3

    monkeypatch.setattr(mfa_key_rotation, "_apply_one_credential", real_apply)
    resumed = rotate_mfa_secrets(session_factory, dry_run=False, batch_size=2)
    assert resumed.scanned == 4
    assert resumed.migrated == 3
    assert resumed.already_current == 1
    assert resumed.batches == 2
    assert resumed.complete is True


def test_operator_command_modes_output_safety_and_exit_codes(session_factory, monkeypatch, capsys):
    credential = _create_credential(session_factory, monkeypatch, confirmed=True, recovery_count=2)

    default_code = main([], session_factory=session_factory)
    captured = capsys.readouterr()
    assert default_code == 0
    payload = json.loads(captured.out)
    assert payload["mode"] == "dry-run"
    assert payload["eligible"] == 1
    assert captured.err == ""
    with session_factory() as session:
        assert (
            session.get(MFACredential, credential["credential_id"]).secret_ciphertext
            == credential["ciphertext"]
        )

    dry_code = main(["--dry-run", "--batch-size", "1"], session_factory=session_factory)
    captured = capsys.readouterr()
    assert dry_code == 0
    assert json.loads(captured.out)["mode"] == "dry-run"

    apply_code = main(["--apply", "--batch-size", "1"], session_factory=session_factory)
    captured = capsys.readouterr()
    assert apply_code == 0
    payload = json.loads(captured.out)
    assert payload["mode"] == "apply"
    assert payload["migrated"] == 1
    assert payload["complete"] is True
    with session_factory() as session:
        rotated = session.get(MFACredential, credential["credential_id"]).secret_ciphertext
    assert rotated != credential["ciphertext"]
    combined_output = captured.out + captured.err
    for forbidden in (
        OLD_KEY,
        NEW_KEY,
        credential["secret"],
        credential["ciphertext"],
        rotated,
        credential["user_id"],
        credential["credential_id"],
        "sqlite",
        "DATABASE_URL",
    ):
        assert forbidden not in combined_output

    verify_code = main(["--verify-retirement"], session_factory=session_factory)
    captured = capsys.readouterr()
    assert verify_code == 0
    assert json.loads(captured.out)["complete"] is True

    with pytest.raises(SystemExit) as exc_info:
        main(["--dry-run", "--apply"], session_factory=session_factory)
    assert exc_info.value.code == 2
    with pytest.raises(SystemExit) as exc_info:
        main(["--batch-size", "0"], session_factory=session_factory)
    assert exc_info.value.code == 2
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"], session_factory=session_factory)
    assert exc_info.value.code == 0
    capsys.readouterr()


def test_operator_command_configuration_errors_fail_closed(session_factory, monkeypatch, capsys):
    _create_credential(session_factory, monkeypatch, key=OLD_KEY)

    _configure_keys(monkeypatch, current="", previous=OLD_KEY)
    assert main(["--dry-run"], session_factory=session_factory) == 1
    captured = capsys.readouterr()
    assert "configuration_error" in captured.err
    assert OLD_KEY not in captured.out + captured.err

    _configure_keys(monkeypatch, current=NEW_KEY, previous="")
    assert main(["--apply"], session_factory=session_factory) == 1
    captured = capsys.readouterr()
    assert "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS" in captured.err
    assert NEW_KEY not in captured.out + captured.err

    _configure_keys(monkeypatch, current=NEW_KEY, previous=NEW_KEY)
    assert main(["--verify-retirement"], session_factory=session_factory) == 1
    captured = capsys.readouterr()
    assert "distinct" in captured.err
    assert NEW_KEY not in captured.out + captured.err


def test_operator_command_database_failure_does_not_leak_details(capsys):
    class FailingSessionFactory:
        def __call__(self):
            raise OperationalError("SELECT 1", {}, Exception("postgresql://user:secret@host/db"))

    code = main(["--dry-run"], session_factory=FailingSessionFactory())
    captured = capsys.readouterr()
    assert code == 1
    assert "database_error" in captured.err
    assert "OperationalError" in captured.err
    assert "postgresql://" not in captured.out + captured.err
    assert "secret" not in captured.out + captured.err


def test_rotation_services_reject_invalid_batch_sizes(session_factory):
    with pytest.raises(ValueError, match="positive"):
        rotate_mfa_secrets(session_factory, dry_run=True, batch_size=0)
    with pytest.raises(ValueError, match="positive"):
        verify_mfa_key_retirement(session_factory, batch_size=-1)
    with pytest.raises(ValueError, match="at most"):
        rotate_mfa_secrets(
            session_factory, dry_run=False, batch_size=mfa_key_rotation.MAX_BATCH_SIZE + 1
        )
    with pytest.raises(ValueError, match="at most"):
        verify_mfa_key_retirement(session_factory, batch_size=mfa_key_rotation.MAX_BATCH_SIZE + 1)


def test_dry_run_batches_and_non_current_rows_are_counted(session_factory, monkeypatch):
    old_credentials = [
        _create_credential(session_factory, monkeypatch, key=OLD_KEY) for _ in range(3)
    ]
    current_credential = _create_credential(session_factory, monkeypatch, key=NEW_KEY)
    summary = rotate_mfa_secrets(session_factory, dry_run=True, batch_size=2)
    assert summary.scanned == 4
    assert summary.batches == 2
    assert summary.eligible == 3
    assert summary.already_current == 1
    assert summary.complete is True
    del old_credentials, current_credential
