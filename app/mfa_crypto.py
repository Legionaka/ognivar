import base64
import binascii
import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import quote, urlencode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import get_settings

MFA_CHALLENGE_TOKEN_PREFIX = "ogmc_"
TOTP_DIGITS = 6
TOTP_PERIOD_SECONDS = 30
TOTP_ALLOWED_DRIFT_STEPS = 1
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_BYTES = 10

_ENVELOPE_VERSION = "mfa1"
_NONCE_BYTES = 12
_KEY_ID_PREFIX = b"ognivar-mfa-key-id:"


class MFAConfigurationError(RuntimeError):
    """Raised when MFA cryptographic configuration is missing or unusable."""


class MFAInvalidCiphertextError(RuntimeError):
    """Raised when an encrypted TOTP secret cannot be parsed or decrypted."""


@dataclass(frozen=True)
class MFAKeyIdentifiers:
    current_key_id: str
    previous_key_id: str | None


def _derive_key(key_string: str) -> bytes:
    return hashlib.sha256(key_string.encode("utf-8")).digest()


def _key_id(key_bytes: bytes) -> str:
    return hashlib.sha256(_KEY_ID_PREFIX + key_bytes).hexdigest()[:16]


def _secret_aad(user_id: str) -> bytes:
    return f"ognivar-mfa-secret:{user_id}".encode()


def require_mfa_encryption_configured() -> str:
    """Return the configured MFA encryption key or fail closed."""
    settings = get_settings()
    key = settings.ognivar_mfa_encryption_key
    if not key:
        raise MFAConfigurationError(
            "OGNIVAR_MFA_ENCRYPTION_KEY must be configured to use MFA encryption"
        )
    return key


def encrypt_totp_secret(secret: str, *, user_id: str) -> str:
    """Encrypt a TOTP secret with AES-256-GCM bound to the owning user."""
    key_string = require_mfa_encryption_configured()
    key_bytes = _derive_key(key_string)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    ciphertext = AESGCM(key_bytes).encrypt(nonce, secret.encode("utf-8"), _secret_aad(user_id))
    payload = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return f"{_ENVELOPE_VERSION}:{_key_id(key_bytes)}:{payload}"


def _parse_envelope_structure(ciphertext: str) -> tuple[str, str]:
    if not isinstance(ciphertext, str):
        raise MFAInvalidCiphertextError("MFA secret ciphertext envelope is malformed")
    parts = ciphertext.split(":")
    if len(parts) != 3 or parts[0] != _ENVELOPE_VERSION or not parts[1]:
        raise MFAInvalidCiphertextError("MFA secret ciphertext envelope is malformed")
    _, envelope_key_id, payload = parts
    return envelope_key_id, payload


def _decode_payload(payload: str) -> bytes:
    padding = "=" * (-len(payload) % 4)
    try:
        return base64.urlsafe_b64decode(payload + padding)
    except (binascii.Error, ValueError) as exc:
        raise MFAInvalidCiphertextError("MFA secret ciphertext payload is malformed") from exc


def configured_mfa_key_identifiers() -> MFAKeyIdentifiers:
    """Return key identifiers for configured MFA encryption keys, failing closed."""
    settings = get_settings()
    current_key = settings.ognivar_mfa_encryption_key
    if not current_key:
        raise MFAConfigurationError(
            "OGNIVAR_MFA_ENCRYPTION_KEY must be configured to use MFA encryption"
        )
    previous_key = settings.ognivar_mfa_encryption_key_previous or None
    return MFAKeyIdentifiers(
        current_key_id=_key_id(_derive_key(current_key)),
        previous_key_id=_key_id(_derive_key(previous_key)) if previous_key else None,
    )


def parse_totp_envelope(ciphertext: str) -> tuple[str, bytes]:
    """Validate envelope structure and return its key id and raw payload bytes."""
    envelope_key_id, payload = _parse_envelope_structure(ciphertext)
    raw_payload = _decode_payload(payload)
    if len(raw_payload) <= _NONCE_BYTES:
        raise MFAInvalidCiphertextError("MFA secret ciphertext payload is truncated")
    return envelope_key_id, raw_payload


def totp_envelope_key_id(ciphertext: str) -> str:
    """Return the key identifier from a structurally valid envelope."""
    return _parse_envelope_structure(ciphertext)[0]


def decrypt_totp_secret(ciphertext: str, *, user_id: str) -> str:
    """Decrypt a TOTP secret using the current or previous configured key."""
    envelope_key_id, payload = _parse_envelope_structure(ciphertext)

    settings = get_settings()
    current_key = settings.ognivar_mfa_encryption_key
    if not current_key:
        raise MFAConfigurationError(
            "OGNIVAR_MFA_ENCRYPTION_KEY must be configured to decrypt MFA secrets"
        )
    configured_keys = [current_key]
    if settings.ognivar_mfa_encryption_key_previous:
        configured_keys.append(settings.ognivar_mfa_encryption_key_previous)

    candidate_keys = []
    for key_string in configured_keys:
        key_bytes = _derive_key(key_string)
        if hmac.compare_digest(_key_id(key_bytes), envelope_key_id):
            candidate_keys.append(key_bytes)
    if not candidate_keys:
        raise MFAConfigurationError(
            "No configured OGNIVAR_MFA_ENCRYPTION_KEY matches the MFA secret key id"
        )

    raw_payload = _decode_payload(payload)
    if len(raw_payload) <= _NONCE_BYTES:
        raise MFAInvalidCiphertextError("MFA secret ciphertext payload is truncated")
    nonce = raw_payload[:_NONCE_BYTES]
    encrypted = raw_payload[_NONCE_BYTES:]
    aad = _secret_aad(user_id)

    for key_bytes in candidate_keys:
        try:
            plaintext = AESGCM(key_bytes).decrypt(nonce, encrypted, aad)
        except InvalidTag as exc:
            raise MFAInvalidCiphertextError("MFA secret ciphertext failed authentication") from exc
        try:
            return plaintext.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MFAInvalidCiphertextError("MFA secret plaintext is not valid UTF-8") from exc
    raise MFAInvalidCiphertextError("MFA secret ciphertext could not be decrypted")


def reencrypt_totp_secret(ciphertext: str, *, user_id: str) -> str:
    """Decrypt an authenticated envelope and re-encrypt the same secret with the current key."""
    secret = decrypt_totp_secret(ciphertext, user_id=user_id)
    return encrypt_totp_secret(secret, user_id=user_id)


def generate_totp_secret() -> str:
    """Generate a 160-bit base32-encoded TOTP secret without padding."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, *, account_email: str, issuer: str = "OGNIVAR Monitor") -> str:
    """Build a standard otpauth provisioning URI for authenticator apps."""
    label = f"{quote(issuer, safe='')}:{quote(account_email, safe='')}"
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_PERIOD_SECONDS,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def _decode_totp_secret(secret: str) -> bytes:
    if not isinstance(secret, str):
        raise ValueError("TOTP secret must be a string")
    normalized = "".join(
        character for character in secret if not character.isspace() and character != "-"
    ).upper()
    if not normalized:
        raise ValueError("TOTP secret must not be empty")
    padding = "=" * (-len(normalized) % 8)
    try:
        decoded = base64.b32decode(normalized + padding, casefold=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("TOTP secret must be valid base32") from exc
    if not decoded:
        raise ValueError("TOTP secret must not decode to empty bytes")
    return decoded


def _normalize_time(at_time: datetime | None) -> datetime:
    if at_time is None:
        return datetime.now(UTC)
    if at_time.tzinfo is None:
        return at_time.replace(tzinfo=UTC)
    return at_time.astimezone(UTC)


def _hotp(secret_bytes: bytes, counter: int, digits: int) -> str:
    message = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10**digits)).zfill(digits)


def _time_step(at_time: datetime | None, period: int) -> int:
    if period <= 0:
        raise ValueError("TOTP period must be positive")
    return int(_normalize_time(at_time).timestamp()) // period


def generate_totp_code(
    secret: str,
    *,
    at_time: datetime | None = None,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
) -> str:
    """Generate an RFC 6238 TOTP code for the given secret and time."""
    if digits < 1:
        raise ValueError("TOTP digits must be positive")
    secret_bytes = _decode_totp_secret(secret)
    counter = _time_step(at_time, period)
    if counter < 0:
        raise ValueError("TOTP time step must be nonnegative")
    return _hotp(secret_bytes, counter, digits)


def _normalize_submitted_code(code: object) -> str:
    if not isinstance(code, str):
        return ""
    return "".join(character for character in code if not character.isspace() and character != "-")


def verify_totp_code(
    secret: str,
    code: str,
    *,
    at_time: datetime | None = None,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
    allowed_drift: int = TOTP_ALLOWED_DRIFT_STEPS,
) -> int | None:
    """Verify a submitted TOTP code and return the matched time-step counter."""
    normalized = _normalize_submitted_code(code)
    if len(normalized) != digits or not normalized.isascii() or not normalized.isdigit():
        return None
    try:
        secret_bytes = _decode_totp_secret(secret)
        base_counter = _time_step(at_time, period)
    except ValueError:
        return None
    if base_counter < 0:
        return None

    drift = max(0, allowed_drift)
    offsets = [0]
    for distance in range(1, drift + 1):
        offsets.extend((-distance, distance))
    expected_bytes = normalized.encode("ascii")
    for offset in offsets:
        counter = base_counter + offset
        if counter < 0:
            continue
        expected = _hotp(secret_bytes, counter, digits).encode("ascii")
        if hmac.compare_digest(expected, expected_bytes):
            return counter
    return None


def hash_mfa_challenge_token(value: str) -> str:
    """Hash a high-entropy MFA login challenge token for storage."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_mfa_challenge_token() -> tuple[str, str]:
    """Create a one-time MFA login challenge token and its stored hash."""
    raw_token = f"{MFA_CHALLENGE_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return raw_token, hash_mfa_challenge_token(raw_token)


def normalize_recovery_code(code: str) -> str:
    """Normalize a recovery code by removing separators and uppercasing."""
    return "".join(
        character for character in code if not character.isspace() and character != "-"
    ).upper()


def hash_recovery_code(code: str) -> str:
    """Hash a normalized recovery code for storage; plaintext is never persisted."""
    return hashlib.sha256(normalize_recovery_code(code).encode("utf-8")).hexdigest()


def generate_recovery_codes(
    count: int = RECOVERY_CODE_COUNT,
) -> tuple[list[str], list[str]]:
    """Generate recovery codes and their storage hashes."""
    if count < 1:
        raise ValueError("Recovery code count must be at least 1")
    display_codes: list[str] = []
    hashes: list[str] = []
    for _ in range(count):
        encoded = (
            base64.b32encode(secrets.token_bytes(RECOVERY_CODE_BYTES)).decode("ascii").rstrip("=")
        )
        display_code = "-".join(encoded[index : index + 4] for index in range(0, len(encoded), 4))
        display_codes.append(display_code)
        hashes.append(hash_recovery_code(display_code))
    return display_codes, hashes
