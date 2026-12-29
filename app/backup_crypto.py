"""Authenticated streaming encryption for OGNIVAR backup artifacts.

Backup encryption keys are independent from MFA encryption keys. Key identifiers
are one-way digests and are safe to record in manifests; key material is never
written to backups, manifests, state files or logs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.backup_common import EXIT_VERIFY_FAILED, BackupError

ENCRYPTION_FORMAT = "ognivar-backup-encryption-v1"
ENCRYPTION_CIPHER = "AES-256-GCM"
ENCRYPTION_MAGIC = b"OGNIVAR-BACKUP-ENCRYPTED-V1\n"
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_HEADER_BYTES = 4096
_NONCE_BYTES = 12
_LENGTH_BYTES = 4
_KEY_ID_PREFIX = b"ognivar-backup-encryption-key-id:"
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BackupEncryptionKey:
    key_id: str
    key_bytes: bytes = field(repr=False)


def _derive_key_id(key_bytes: bytes) -> str:
    return hashlib.sha256(_KEY_ID_PREFIX + key_bytes).hexdigest()[:16]


def parse_backup_encryption_key(name: str, value: str) -> BackupEncryptionKey:
    """Parse a 32-byte backup key supplied as base64/base64url or 64 hex characters."""
    if not isinstance(value, str) or not value:
        raise BackupError(
            "backup_encryption_key_missing",
            f"{name} must contain a 32-byte backup encryption key",
        )
    if any(character.isspace() for character in value):
        raise BackupError(
            "backup_encryption_key_invalid",
            f"{name} must not contain whitespace",
        )
    key_bytes: bytes | None = None
    if len(value) == 64 and all(character in "0123456789abcdefABCDEF" for character in value):
        try:
            key_bytes = bytes.fromhex(value)
        except ValueError:
            key_bytes = None
    if key_bytes is None:
        padded = value + "=" * (-len(value) % 4)
        for altchars in (b"-_", None):
            try:
                decoded = base64.b64decode(padded.encode("ascii"), altchars=altchars, validate=True)
            except (binascii.Error, ValueError, UnicodeEncodeError):
                continue
            if len(decoded) == 32:
                key_bytes = decoded
                break
    if key_bytes is None or len(key_bytes) != 32:
        raise BackupError(
            "backup_encryption_key_invalid",
            f"{name} must decode to exactly 32 bytes (base64 or 64 hex characters)",
        )
    return BackupEncryptionKey(key_id=_derive_key_id(key_bytes), key_bytes=key_bytes)


@dataclass(frozen=True)
class BackupKeyRing:
    current: BackupEncryptionKey
    previous: BackupEncryptionKey | None = None

    @classmethod
    def from_values(cls, current: str, previous: str = "") -> BackupKeyRing | None:
        if not current:
            if previous:
                raise BackupError(
                    "backup_encryption_key_invalid",
                    "A previous backup encryption key requires a current backup encryption key",
                )
            return None
        current_key = parse_backup_encryption_key("OGNIVAR_BACKUP_ENCRYPTION_KEY", current)
        previous_key = None
        if previous:
            previous_key = parse_backup_encryption_key(
                "OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", previous
            )
            if hmac.compare_digest(previous_key.key_id, current_key.key_id):
                raise BackupError(
                    "backup_encryption_key_invalid",
                    "Previous and current backup encryption keys must be distinct",
                )
        return cls(current=current_key, previous=previous_key)

    @classmethod
    def from_environment(cls) -> BackupKeyRing | None:
        return cls.from_values(
            os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", ""),
            os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", ""),
        )

    def key_for_id(self, key_id: str) -> BackupEncryptionKey | None:
        for key in (self.current, self.previous):
            if key is not None and hmac.compare_digest(key.key_id, key_id):
                return key
        return None

    @property
    def key_ids(self) -> list[str]:
        return [key.key_id for key in (self.current, self.previous) if key is not None]


def generate_backup_encryption_key() -> str:
    """Return a new URL-safe base64-encoded 32-byte key for operator provisioning."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")


def _sha256_and_size(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            block = handle.read(DEFAULT_CHUNK_SIZE)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _encode_header(header: dict[str, Any]) -> bytes:
    serialized = json.dumps(
        header, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    if len(serialized) > MAX_HEADER_BYTES:
        raise BackupError(
            "backup_encryption_invalid_format",
            "Backup encryption header exceeds the supported size",
        )
    return ENCRYPTION_MAGIC + serialized + b"\n"


def inspect_encrypted_header(encrypted_path: str | Path) -> dict[str, Any]:
    """Read and validate non-secret encryption metadata from an encrypted artifact."""
    path = Path(encrypted_path)
    try:
        with path.open("rb") as handle:
            magic = handle.read(len(ENCRYPTION_MAGIC))
            if magic != ENCRYPTION_MAGIC:
                raise BackupError(
                    "backup_encryption_invalid_format",
                    "Backup artifact does not contain the supported encryption header",
                )
            header_line = handle.readline(MAX_HEADER_BYTES + 2)
            header_size = len(ENCRYPTION_MAGIC) + len(header_line)
            if not header_line.endswith(b"\n") or len(header_line) > MAX_HEADER_BYTES + 1:
                raise BackupError(
                    "backup_encryption_invalid_format",
                    "Backup encryption header is malformed",
                )
            handle.seek(0)
            header_bytes = handle.read(header_size)
            if len(header_bytes) != header_size:
                raise BackupError(
                    "artifact_unreadable", "Encrypted backup artifact could not be read"
                )
    except OSError:
        raise BackupError(
            "artifact_unreadable", "Encrypted backup artifact could not be read"
        ) from None
    try:
        header = json.loads(header_line.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption header is not valid JSON"
        ) from None
    if not isinstance(header, dict):
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption header must be an object"
        )
    _validate_header(header)
    return {
        "format": header["format"],
        "cipher": header["cipher"],
        "key_id": header["key_id"],
        "chunk_size": header["chunk_size"],
        "chunk_count": header["chunk_count"],
        "plaintext_size": header["plaintext_size"],
        "plaintext_sha256": header["plaintext_sha256"],
        "header_size": header_size,
        "header_bytes": header_bytes,
    }


def _validate_header(header: dict[str, Any]) -> None:
    expected_keys = {
        "format",
        "cipher",
        "key_id",
        "chunk_size",
        "chunk_count",
        "plaintext_size",
        "plaintext_sha256",
    }
    if set(header) != expected_keys:
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption header fields are invalid"
        )
    if header.get("format") != ENCRYPTION_FORMAT or header.get("cipher") != ENCRYPTION_CIPHER:
        raise BackupError(
            "backup_encryption_invalid_format",
            "Backup encryption algorithm or format is not supported",
        )
    key_id = header.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption key identifier is invalid"
        )
    chunk_size = header.get("chunk_size")
    if (
        not isinstance(chunk_size, int)
        or isinstance(chunk_size, bool)
        or not 4096 <= chunk_size <= 16 * 1024 * 1024
    ):
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption chunk size is invalid"
        )
    for name in ("chunk_count", "plaintext_size"):
        value = header.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise BackupError(
                "backup_encryption_invalid_format", "Backup encryption size metadata is invalid"
            )
    if header["chunk_count"] < 1:
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption chunk count is invalid"
        )
    expected_chunks = max(1, (header["plaintext_size"] + chunk_size - 1) // chunk_size)
    if header["chunk_count"] != expected_chunks:
        raise BackupError(
            "backup_encryption_invalid_format",
            "Backup encryption chunk count is inconsistent with plaintext size",
        )
    digest = header.get("plaintext_sha256")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption digest metadata is invalid"
        )


def _chunk_aad(header_bytes: bytes, chunk_index: int, *, final: bool) -> bytes:
    return header_bytes + struct.pack(">Q", chunk_index) + (b"\x01" if final else b"\x00")


def encrypt_backup_file(
    source_path: str | Path,
    destination_path: str | Path,
    key_ring: BackupKeyRing,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Encrypt a staging artifact with AES-256-GCM before it leaves trusted storage."""
    if chunk_size < 4096 or chunk_size > 16 * 1024 * 1024:
        raise BackupError(
            "backup_encryption_invalid_format", "Backup encryption chunk size is invalid"
        )
    source = Path(source_path)
    destination = Path(destination_path)
    if destination.exists() or destination.is_symlink():
        raise BackupError(
            "artifact_exists", "Refusing to overwrite an existing encrypted staging artifact"
        )
    try:
        plaintext_sha256, plaintext_size = _sha256_and_size(source)
    except OSError:
        raise BackupError(
            "backup_staging_unreadable", "Backup staging artifact could not be read"
        ) from None
    chunk_count = max(1, (plaintext_size + chunk_size - 1) // chunk_size)
    header = {
        "format": ENCRYPTION_FORMAT,
        "cipher": ENCRYPTION_CIPHER,
        "key_id": key_ring.current.key_id,
        "chunk_size": chunk_size,
        "chunk_count": chunk_count,
        "plaintext_size": plaintext_size,
        "plaintext_sha256": plaintext_sha256,
    }
    header_bytes = _encode_header(header)
    cipher = AESGCM(key_ring.current.key_bytes)
    try:
        descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise BackupError(
            "temp_file_unavailable", "Could not create a private encrypted staging artifact"
        ) from None
    try:
        with os.fdopen(descriptor, "wb") as output_handle, source.open("rb") as input_handle:
            output_handle.write(header_bytes)
            for chunk_index in range(chunk_count):
                remaining = plaintext_size - chunk_index * chunk_size
                read_size = min(chunk_size, max(0, remaining))
                chunk = input_handle.read(read_size) if read_size else b""
                if len(chunk) != read_size:
                    raise BackupError(
                        "backup_encryption_failed",
                        "Backup plaintext changed while it was being encrypted",
                    )
                final = chunk_index == chunk_count - 1
                nonce = secrets.token_bytes(_NONCE_BYTES)
                aad = _chunk_aad(header_bytes, chunk_index, final=final)
                encrypted = cipher.encrypt(nonce, chunk, aad)
                output_handle.write(nonce)
                output_handle.write(struct.pack(">I", len(encrypted)))
                output_handle.write(encrypted)
            if input_handle.read(1):
                raise BackupError(
                    "backup_encryption_failed",
                    "Backup plaintext grew while it was being encrypted",
                )
            output_handle.flush()
            os.fsync(output_handle.fileno())
        os.chmod(destination, 0o600)
    except OSError:
        try:
            if destination.exists() or destination.is_symlink():
                destination.unlink()
        except OSError:
            pass
        raise BackupError(
            "backup_staging_unreadable", "Backup staging artifact could not be read"
        ) from None
    except BaseException:
        try:
            if destination.exists() or destination.is_symlink():
                destination.unlink()
        except OSError:
            pass
        raise
    try:
        encrypted_sha256, encrypted_size = _sha256_and_size(destination)
    except OSError:
        try:
            if destination.exists() or destination.is_symlink():
                destination.unlink()
        except OSError:
            pass
        raise BackupError(
            "backup_encryption_failed", "Encrypted staging artifact could not be verified"
        ) from None
    return {
        "encryption_format": ENCRYPTION_FORMAT,
        "encryption_cipher": ENCRYPTION_CIPHER,
        "encryption_key_id": key_ring.current.key_id,
        "encrypted_plaintext_byte_size": plaintext_size,
        "encrypted_plaintext_sha256": plaintext_sha256,
        "artifact_byte_size": encrypted_size,
        "artifact_sha256": encrypted_sha256,
    }


def decrypt_backup_file(
    source_path: str | Path,
    destination_path: str | Path,
    key_ring: BackupKeyRing | None,
) -> dict[str, Any]:
    """Authenticate and decrypt an encrypted artifact into a private staging file."""
    source = Path(source_path)
    destination = Path(destination_path)
    if destination.exists() or destination.is_symlink():
        raise BackupError(
            "artifact_exists", "Refusing to overwrite an existing decrypted staging artifact"
        )
    metadata = inspect_encrypted_header(source)
    header_bytes = metadata.pop("header_bytes")
    header = {
        "format": metadata["format"],
        "cipher": metadata["cipher"],
        "key_id": metadata["key_id"],
        "chunk_size": metadata["chunk_size"],
        "chunk_count": metadata["chunk_count"],
        "plaintext_size": metadata["plaintext_size"],
        "plaintext_sha256": metadata["plaintext_sha256"],
    }
    if key_ring is None:
        raise BackupError(
            "backup_encryption_key_unavailable",
            "A backup encryption key is required to decrypt this artifact",
            exit_code=EXIT_VERIFY_FAILED,
            details={"key_id": metadata["key_id"]},
        )
    key = key_ring.key_for_id(metadata["key_id"])
    if key is None:
        raise BackupError(
            "backup_encryption_key_unavailable",
            "No configured backup encryption key matches this artifact key identifier",
            exit_code=EXIT_VERIFY_FAILED,
            details={"key_id": metadata["key_id"]},
        )
    cipher = AESGCM(key.key_bytes)
    digest = hashlib.sha256()
    written = 0
    chunk_size = metadata["chunk_size"]
    try:
        descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except OSError:
        raise BackupError(
            "temp_file_unavailable", "Could not create a private decrypted staging artifact"
        ) from None
    try:
        with os.fdopen(descriptor, "wb") as output_handle, source.open("rb") as input_handle:
            input_handle.seek(len(header_bytes))
            for chunk_index in range(header["chunk_count"]):
                nonce = input_handle.read(_NONCE_BYTES)
                length_bytes = input_handle.read(_LENGTH_BYTES)
                if len(nonce) != _NONCE_BYTES or len(length_bytes) != _LENGTH_BYTES:
                    raise BackupError(
                        "backup_encryption_truncated",
                        "Encrypted backup artifact is truncated",
                        exit_code=EXIT_VERIFY_FAILED,
                    )
                ciphertext_size = struct.unpack(">I", length_bytes)[0]
                if ciphertext_size > chunk_size + 16 or ciphertext_size < 16:
                    raise BackupError(
                        "backup_encryption_invalid_format",
                        "Encrypted backup chunk length is invalid",
                        exit_code=EXIT_VERIFY_FAILED,
                    )
                encrypted = input_handle.read(ciphertext_size)
                if len(encrypted) != ciphertext_size:
                    raise BackupError(
                        "backup_encryption_truncated",
                        "Encrypted backup artifact is truncated",
                        exit_code=EXIT_VERIFY_FAILED,
                    )
                final = chunk_index == header["chunk_count"] - 1
                aad = _chunk_aad(header_bytes, chunk_index, final=final)
                try:
                    plaintext = cipher.decrypt(nonce, encrypted, aad)
                except InvalidTag:
                    raise BackupError(
                        "backup_encryption_authentication_failed",
                        "Encrypted backup artifact failed authentication",
                        exit_code=EXIT_VERIFY_FAILED,
                        details={"key_id": metadata["key_id"]},
                    ) from None
                expected_chunk_size = min(
                    chunk_size, max(0, header["plaintext_size"] - chunk_index * chunk_size)
                )
                if len(plaintext) != expected_chunk_size:
                    raise BackupError(
                        "backup_encryption_invalid_format",
                        "Decrypted backup chunk size does not match header metadata",
                        exit_code=EXIT_VERIFY_FAILED,
                    )
                output_handle.write(plaintext)
                digest.update(plaintext)
                written += len(plaintext)
            if input_handle.read(1):
                raise BackupError(
                    "backup_encryption_trailing_data",
                    "Encrypted backup artifact contains unexpected trailing data",
                    exit_code=EXIT_VERIFY_FAILED,
                )
            output_handle.flush()
            os.fsync(output_handle.fileno())
        os.chmod(destination, 0o600)
    except OSError:
        try:
            if destination.exists() or destination.is_symlink():
                destination.unlink()
        except OSError:
            pass
        raise BackupError(
            "artifact_unreadable",
            "Encrypted backup artifact could not be read",
            exit_code=EXIT_VERIFY_FAILED,
        ) from None
    except BaseException:
        try:
            if destination.exists() or destination.is_symlink():
                destination.unlink()
        except OSError:
            pass
        raise
    if written != header["plaintext_size"] or digest.hexdigest() != header["plaintext_sha256"]:
        try:
            destination.unlink()
        except OSError:
            pass
        raise BackupError(
            "backup_encryption_checksum_mismatch",
            "Decrypted backup plaintext does not match authenticated header metadata",
            exit_code=EXIT_VERIFY_FAILED,
        )
    return {
        "encryption_format": header["format"],
        "encryption_cipher": header["cipher"],
        "encryption_key_id": header["key_id"],
        "encrypted_plaintext_byte_size": header["plaintext_size"],
        "encrypted_plaintext_sha256": header["plaintext_sha256"],
        "decrypted_byte_size": written,
    }
