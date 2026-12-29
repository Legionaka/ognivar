"""Operator-maintained rotation of MFA TOTP ciphertexts between encryption keys."""

import argparse
import hmac
import json
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import SessionLocal
from app.mfa_crypto import (
    MFAConfigurationError,
    MFAInvalidCiphertextError,
    configured_mfa_key_identifiers,
    decrypt_totp_secret,
    parse_totp_envelope,
    reencrypt_totp_secret,
)
from app.models import MFACredential

DEFAULT_BATCH_SIZE = 100
MAX_BATCH_SIZE = 10000


@dataclass(frozen=True)
class RotationKeys:
    current_key_id: str
    previous_key_id: str


@dataclass
class RotationSummary:
    mode: str
    scanned: int = 0
    already_current: int = 0
    eligible: int = 0
    migrated: int = 0
    unknown_key: int = 0
    malformed: int = 0
    undecryptable: int = 0
    skipped_locked: int = 0
    skipped_missing: int = 0
    conflicts: int = 0
    errors: int = 0
    batches: int = 0
    remaining_previous: int = 0
    scan_complete: bool = True
    complete: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _require_rotation_keys() -> RotationKeys:
    settings = get_settings()
    if not settings.ognivar_mfa_encryption_key:
        raise MFAConfigurationError(
            "OGNIVAR_MFA_ENCRYPTION_KEY must be configured for MFA key rotation"
        )
    if not settings.ognivar_mfa_encryption_key_previous:
        raise MFAConfigurationError(
            "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS must be configured for MFA key rotation"
        )
    identifiers = configured_mfa_key_identifiers()
    if identifiers.previous_key_id is None or hmac.compare_digest(
        identifiers.current_key_id, identifiers.previous_key_id
    ):
        raise MFAConfigurationError(
            "Current and previous MFA encryption keys must have distinct key identifiers"
        )
    return RotationKeys(
        current_key_id=identifiers.current_key_id,
        previous_key_id=identifiers.previous_key_id,
    )


def _classify_ciphertext(ciphertext: str, *, user_id: str, keys: RotationKeys) -> str:
    try:
        envelope_key_id, _payload = parse_totp_envelope(ciphertext)
    except MFAInvalidCiphertextError:
        return "malformed"
    if hmac.compare_digest(envelope_key_id, keys.current_key_id):
        classification = "current"
    elif hmac.compare_digest(envelope_key_id, keys.previous_key_id):
        classification = "previous"
    else:
        return "unknown_key"
    try:
        decrypt_totp_secret(ciphertext, user_id=user_id)
    except MFAInvalidCiphertextError:
        return "undecryptable"
    return classification


def _iter_credential_batches(session_factory: sessionmaker, *, batch_size: int) -> Iterator[list]:
    last_id: str | None = None
    while True:
        with session_factory() as session:
            statement = (
                select(
                    MFACredential.id,
                    MFACredential.user_id,
                    MFACredential.secret_ciphertext,
                )
                .order_by(MFACredential.id)
                .limit(batch_size)
            )
            if last_id is not None:
                statement = statement.where(MFACredential.id > last_id)
            rows = session.execute(statement).all()
        if not rows:
            return
        yield rows
        last_id = rows[-1].id
        if len(rows) < batch_size:
            return


def _scan_ciphertexts(
    session_factory: sessionmaker, *, keys: RotationKeys, batch_size: int, mode: str
) -> RotationSummary:
    summary = RotationSummary(mode=mode)
    for batch in _iter_credential_batches(session_factory, batch_size=batch_size):
        summary.batches += 1
        for row in batch:
            summary.scanned += 1
            status = _classify_ciphertext(row.secret_ciphertext, user_id=row.user_id, keys=keys)
            if status == "current":
                summary.already_current += 1
            elif status == "previous":
                summary.eligible += 1
                summary.remaining_previous += 1
            elif status == "unknown_key":
                summary.unknown_key += 1
            elif status == "malformed":
                summary.malformed += 1
            else:
                summary.undecryptable += 1
    if mode == "dry-run":
        summary.complete = (
            summary.unknown_key == 0 and summary.malformed == 0 and summary.undecryptable == 0
        )
    else:
        summary.complete = (
            summary.remaining_previous == 0
            and summary.unknown_key == 0
            and summary.malformed == 0
            and summary.undecryptable == 0
        )
    return summary


def _apply_one_credential(
    session_factory: sessionmaker, credential_id: str, *, keys: RotationKeys
) -> str:
    try:
        with session_factory() as session:
            statement = select(MFACredential).where(MFACredential.id == credential_id)
            if session.get_bind().dialect.name == "postgresql":
                statement = statement.with_for_update(skip_locked=True)
            else:
                statement = statement.with_for_update()
            credential = session.scalar(statement)
            if credential is None:
                still_exists = session.scalar(
                    select(MFACredential.id).where(MFACredential.id == credential_id)
                )
                return "locked" if still_exists is not None else "missing"

            status = _classify_ciphertext(
                credential.secret_ciphertext, user_id=credential.user_id, keys=keys
            )
            if status != "previous":
                return status

            old_ciphertext = credential.secret_ciphertext
            old_updated_at = credential.updated_at
            new_ciphertext = reencrypt_totp_secret(old_ciphertext, user_id=credential.user_id)
            new_key_id, _ = parse_totp_envelope(new_ciphertext)
            if not hmac.compare_digest(new_key_id, keys.current_key_id):
                raise MFAConfigurationError(
                    "Re-encrypted MFA envelope is not protected by the current key"
                )
            result = session.execute(
                update(MFACredential)
                .where(
                    MFACredential.id == credential.id,
                    MFACredential.secret_ciphertext == old_ciphertext,
                )
                .values(secret_ciphertext=new_ciphertext, updated_at=old_updated_at)
                .execution_options(synchronize_session=False)
            )
            if result.rowcount != 1:
                session.rollback()
                return "conflict"
            session.commit()
            return "migrated"
    except MFAInvalidCiphertextError:
        return "undecryptable"
    except SQLAlchemyError:
        return "error"


def _record_apply_outcome(summary: RotationSummary, outcome: str) -> None:
    if outcome == "migrated":
        summary.migrated += 1
    elif outcome == "current":
        summary.already_current += 1
    elif outcome == "unknown_key":
        summary.unknown_key += 1
    elif outcome == "malformed":
        summary.malformed += 1
    elif outcome == "undecryptable":
        summary.undecryptable += 1
    elif outcome == "conflict":
        summary.conflicts += 1
    elif outcome == "missing":
        summary.skipped_missing += 1
    else:
        summary.errors += 1


def rotate_mfa_secrets(
    session_factory: sessionmaker,
    *,
    dry_run: bool = True,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> RotationSummary:
    """Scan or migrate MFA TOTP envelopes in bounded, resumable batches."""
    if batch_size < 1:
        raise ValueError("MFA rotation batch size must be positive")
    if batch_size > MAX_BATCH_SIZE:
        raise ValueError(f"MFA rotation batch size must be at most {MAX_BATCH_SIZE}")
    keys = _require_rotation_keys()
    if dry_run:
        return _scan_ciphertexts(session_factory, keys=keys, batch_size=batch_size, mode="dry-run")

    summary = RotationSummary(mode="apply")
    deferred_ids: list[str] = []
    for batch in _iter_credential_batches(session_factory, batch_size=batch_size):
        summary.batches += 1
        for row in batch:
            summary.scanned += 1
            status = _classify_ciphertext(row.secret_ciphertext, user_id=row.user_id, keys=keys)
            if status != "previous":
                _record_apply_outcome(summary, status)
                continue
            summary.eligible += 1
            outcome = _apply_one_credential(session_factory, row.id, keys=keys)
            if outcome == "locked":
                deferred_ids.append(row.id)
            else:
                _record_apply_outcome(summary, outcome)

    for _attempt in range(2):
        if not deferred_ids:
            break
        remaining_deferred: list[str] = []
        for credential_id in deferred_ids:
            outcome = _apply_one_credential(session_factory, credential_id, keys=keys)
            if outcome == "locked":
                remaining_deferred.append(credential_id)
            else:
                _record_apply_outcome(summary, outcome)
        deferred_ids = remaining_deferred
    summary.skipped_locked += len(deferred_ids)

    verification = _scan_ciphertexts(
        session_factory, keys=keys, batch_size=batch_size, mode="verify"
    )
    summary.remaining_previous = verification.remaining_previous
    summary.unknown_key = max(summary.unknown_key, verification.unknown_key)
    summary.malformed = max(summary.malformed, verification.malformed)
    summary.undecryptable = max(summary.undecryptable, verification.undecryptable)
    summary.complete = (
        summary.scan_complete
        and summary.remaining_previous == 0
        and summary.unknown_key == 0
        and summary.malformed == 0
        and summary.undecryptable == 0
        and summary.conflicts == 0
        and summary.errors == 0
    )
    return summary


def verify_mfa_key_retirement(
    session_factory: sessionmaker, *, batch_size: int = DEFAULT_BATCH_SIZE
) -> RotationSummary:
    """Confirm that no persisted MFA envelope still depends on the previous key."""
    if batch_size < 1:
        raise ValueError("MFA rotation batch size must be positive")
    if batch_size > MAX_BATCH_SIZE:
        raise ValueError(f"MFA rotation batch size must be at most {MAX_BATCH_SIZE}")
    keys = _require_rotation_keys()
    return _scan_ciphertexts(
        session_factory, keys=keys, batch_size=batch_size, mode="verify-retirement"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.mfa_key_rotation",
        description=(
            "Inspect or rotate MFA TOTP secret encryption envelopes between the "
            "configured previous and current keys. Output is aggregate only."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="report envelope counts without changing any stored data (default)",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="re-encrypt previous-key MFA envelopes with the current key",
    )
    mode.add_argument(
        "--verify-retirement",
        action="store_true",
        help="verify that no envelope still requires the previous key",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=f"rows fetched per batch (1-{MAX_BATCH_SIZE}, default {DEFAULT_BATCH_SIZE})",
    )
    return parser


def main(argv: list[str] | None = None, *, session_factory: sessionmaker | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not 1 <= args.batch_size <= MAX_BATCH_SIZE:
        parser.error(f"--batch-size must be between 1 and {MAX_BATCH_SIZE}")

    factory = session_factory or SessionLocal
    try:
        if args.verify_retirement:
            result = verify_mfa_key_retirement(factory, batch_size=args.batch_size)
        else:
            result = rotate_mfa_secrets(
                factory,
                dry_run=not args.apply,
                batch_size=args.batch_size,
            )
    except (MFAConfigurationError, ValueError) as exc:
        print(
            json.dumps({"error": "configuration_error", "detail": str(exc)}),
            file=sys.stderr,
        )
        return 1
    except SQLAlchemyError as exc:
        print(
            json.dumps({"error": "database_error", "detail": type(exc).__name__}),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result.to_dict(), sort_keys=True))
    return 0 if result.complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
