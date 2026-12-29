"""Operator-managed PostgreSQL backup, verification, restore, and retention tooling."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.backup_common import (
    EXIT_ERROR,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_RESTORE_FAILED,
    EXIT_UNSAFE_TARGET,
    EXIT_VALIDATION_FAILED,
    EXIT_VERIFY_FAILED,
    BackupError,
    ToolExecutionError,
)
from app.backup_config import BackupSettings, load_backup_settings, validate_backup_settings
from app.backup_crypto import (
    ENCRYPTION_CIPHER,
    ENCRYPTION_FORMAT,
    BackupKeyRing,
    decrypt_backup_file,
    encrypt_backup_file,
    inspect_encrypted_header,
)
from app.backup_storage import (
    BackupStorage,
    LocalBackupStorage,
    S3CompatibleStorage,
    StorageEntry,
    build_backup_storage,
    manifest_name_for,
    validate_object_name,
)
from app.config import get_settings, is_neon_pooled_url, normalize_database_url
from app.recovery_validation import current_alembic_head, validate_recovery_smoke

TOOL_VERSION = "7.8.0"
MANIFEST_FORMAT_VERSION = 1
ENCRYPTED_MANIFEST_FORMAT_VERSION = 2

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_ARTIFACT_RE = re.compile(r"^ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump$")
_MANIFEST_RE = re.compile(r"^(ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump)\.manifest\.json$")
_FATAL_BACKUP_STORAGE_CODES = frozenset(
    {
        "backup_storage_unavailable",
        "backup_storage_access_denied",
        "backup_storage_request_failed",
        "backup_storage_response_invalid",
        "backup_storage_transfer_failed",
    }
)

_PROHIBITED_TARGET_ENV_ALIASES = frozenset(
    {
        "DATABASE_URL",
        "DATABASE_URL_UNPOOLED",
        "PROD_DATABASE_URL",
        "PRODUCTION_DATABASE_URL",
        "DATABASE_URL_PROD",
        "DATABASE_URL_PRODUCTION",
        "NEON_DATABASE_URL",
        "NEON_DATABASE_URL_UNPOOLED",
        "POSTGRES_URL",
        "POSTGRES_URL_NON_POOLING",
        "PGHOST",
        "PGDATABASE",
        "PGURL",
    }
)
_PRODUCTION_ENV_TOKEN_RE = re.compile(r"(^|_)(PROD|PRODUCTION)($|_)")
_SUSPICIOUS_PRODUCTION_DATABASE_NAMES = frozenset(
    {"production", "prod", "ognivar", "ognivar_prod", "ognivar_production"}
)

_URL_QUERY_ENV_MAP = {
    "sslmode": "PGSSLMODE",
    "sslrootcert": "PGSSLROOTCERT",
    "sslcert": "PGSSLCERT",
    "sslkey": "PGSSLKEY",
    "sslcrl": "PGSSLCRL",
    "sslpassword": "PGSSLPASSWORD",
    "channel_binding": "PGCHANNELBINDING",
    "connect_timeout": "PGCONNECT_TIMEOUT",
    "application_name": "PGAPPNAME",
    "options": "PGOPTIONS",
    "target_session_attrs": "PGTARGETSESSIONATTRS",
    "hostaddr": "PGHOSTADDR",
}
_ACCEPTABLE_NONLOCAL_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})

_MANIFEST_KEYS = frozenset(
    {
        "manifest_format_version",
        "tool_version",
        "created_at",
        "postgresql_server_version",
        "postgresql_server_major",
        "backup_client_version",
        "backup_client_major",
        "archive_format",
        "artifact_file_name",
        "artifact_byte_size",
        "artifact_sha256",
        "source_database_identity_sha256",
        "application_revision",
        "alembic_revision",
        "verification_status",
    }
)
_MANIFEST_V2_ENCRYPTION_KEYS = frozenset(
    {
        "encryption_format",
        "encryption_cipher",
        "encryption_key_id",
        "encrypted_plaintext_byte_size",
        "encrypted_plaintext_sha256",
    }
)
_MANIFEST_V2_KEYS = _MANIFEST_KEYS | _MANIFEST_V2_ENCRYPTION_KEYS


@dataclass(frozen=True)
class PostgresEndpoint:
    host: str
    port: int
    username: str
    password: str | None = field(repr=False)
    database: str
    query: dict[str, str] = field(repr=False)
    normalized_url: str = field(repr=False)
    sslmode: str | None

    @property
    def is_neon(self) -> bool:
        return self.host.lower().endswith(".neon.tech")

    @property
    def is_local(self) -> bool:
        host = self.host.lower().strip("[]")
        return host in {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class ToolInfo:
    path: str = field(repr=False)
    name: str
    version: str
    major: int


@dataclass(frozen=True)
class DatabaseInspection:
    server_version: str
    server_major: int
    identity_sha256: str
    is_empty: bool
    alembic_revision: str | None
    live_host: str = field(repr=False)
    live_port: int
    live_database: str = field(repr=False)


@dataclass(frozen=True)
class ToolResult:
    returncode: int | None
    timed_out: bool
    stdout_size: int
    stderr_size: int
    stdout_preview: bytes = field(repr=False, default=b"")


def _sha256_bytes(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _stream_size(handle) -> int:
    handle.flush()
    handle.seek(0, os.SEEK_END)
    return handle.tell()


def _terminate_process(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    if os.name != "nt":
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except OSError:
            try:
                process.terminate()
            except OSError:
                return
        try:
            process.wait(timeout=2)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
        except OSError:
            try:
                process.kill()
            except OSError:
                pass
    else:
        try:
            process.kill()
        except OSError:
            pass


def _minimal_environment() -> dict[str, str]:
    environment: dict[str, str] = {}
    for name in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "LANG", "LC_ALL"):
        value = os.getenv(name)
        if value is not None:
            environment[name] = value
    return environment


def _run_tool(
    args: list[str],
    *,
    env: dict[str, str],
    timeout_seconds: float,
    tool_name: str,
    capture_stdout: bool = False,
) -> ToolResult:
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise BackupError("invalid_timeout", "Subprocess timeout must be a positive number")
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": stdout_file,
            "stderr": stderr_file,
            "env": env,
            "shell": False,
            "close_fds": True,
        }
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if creationflags:
                popen_kwargs["creationflags"] = creationflags
        else:
            popen_kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(args, **popen_kwargs)
        except OSError as exc:
            code = "tool_missing" if isinstance(exc, FileNotFoundError) else "tool_start_failed"
            raise ToolExecutionError(
                code,
                f"Could not start PostgreSQL tool {tool_name}",
                details={"tool": tool_name, "error_type": type(exc).__name__},
            ) from None
        timed_out = False
        try:
            try:
                returncode = process.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_process(process)
                try:
                    returncode = process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    returncode = None
        except KeyboardInterrupt:
            _terminate_process(process)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise
        stdout_size = _stream_size(stdout_file)
        stderr_size = _stream_size(stderr_file)
        preview = b""
        if capture_stdout and stdout_size > 0:
            stdout_file.seek(0)
            preview = stdout_file.read(min(4096, stdout_size))
        return ToolResult(
            returncode=returncode,
            timed_out=timed_out,
            stdout_size=stdout_size,
            stderr_size=stderr_size,
            stdout_preview=preview,
        )


def _parse_version(value: str) -> tuple[str, int] | None:
    match = _VERSION_RE.match(value.strip())
    if match is None:
        return None
    parts = [part for part in match.groups() if part is not None]
    if len(parts) == 1:
        normalized = f"{parts[0]}.0"
    else:
        normalized = ".".join(parts[:2])
        if len(parts) == 2:
            normalized = f"{parts[0]}.{parts[1]}"
    return normalized, int(match.group(1))


def _get_tool_info(tool_path: str, tool_name: str, *, timeout_seconds: float = 10.0) -> ToolInfo:
    env = _minimal_environment()
    result = _run_tool(
        [tool_path, "--version"],
        env=env,
        timeout_seconds=timeout_seconds,
        tool_name=tool_name,
        capture_stdout=True,
    )
    if result.timed_out:
        raise ToolExecutionError(
            "tool_version_timeout",
            f"PostgreSQL tool {tool_name} timed out while reporting its version",
            details={"tool": tool_name, "timed_out": True},
        )
    if result.returncode != 0:
        raise ToolExecutionError(
            "tool_version_failed",
            f"PostgreSQL tool {tool_name} failed to report its version",
            details={"tool": tool_name, "returncode": result.returncode},
        )
    raw_version = result.stdout_preview.decode("utf-8", errors="replace").strip()
    match = re.search(r"\(PostgreSQL\)\s+(\d+(?:\.\d+)*)", raw_version)
    candidate = match.group(1) if match else raw_version.splitlines()[0] if raw_version else ""
    parsed = _parse_version(candidate)
    if parsed is None:
        raise ToolExecutionError(
            "tool_version_unparseable",
            f"PostgreSQL tool {tool_name} returned an unrecognized version",
            details={"tool": tool_name},
        )
    version, major = parsed
    return ToolInfo(path=tool_path, name=tool_name, version=version, major=major)


def _resolve_pg_tool(
    name: str,
    override: str | None = None,
    *,
    timeout_seconds: float = 10.0,
) -> ToolInfo:
    env_override_name = "OGNIVAR_PG_DUMP" if name == "pg_dump" else "OGNIVAR_PG_RESTORE"
    candidate = override or os.getenv(env_override_name)
    if candidate:
        resolved_candidate = candidate if os.path.isabs(candidate) else shutil.which(candidate)
        if not resolved_candidate or not Path(resolved_candidate).is_file():
            raise BackupError(
                "pg_tool_missing",
                f"Configured PostgreSQL tool {name} was not found or is not a file",
                details={"tool": name},
            )
        tool_path = str(Path(resolved_candidate))
    else:
        found = shutil.which(name)
        if not found:
            raise BackupError(
                "pg_tool_missing",
                f"PostgreSQL tool {name} was not found on PATH",
                details={"tool": name},
            )
        tool_path = found
    return _get_tool_info(tool_path, name, timeout_seconds=timeout_seconds)


def parse_postgres_endpoint(raw_url: str) -> PostgresEndpoint:
    """Parse and normalize a PostgreSQL connection URL without exposing secrets."""
    if not raw_url or not raw_url.strip():
        raise BackupError("missing_database_configuration", "A PostgreSQL URL is required")
    try:
        normalized = normalize_database_url(raw_url.strip())
        parsed = make_url(normalized)
    except Exception:
        raise BackupError(
            "invalid_database_configuration",
            "The configured PostgreSQL URL could not be parsed safely",
        ) from None
    if parsed.get_backend_name() != "postgresql" or parsed.drivername != "postgresql+psycopg":
        raise BackupError(
            "unsupported_database_url",
            "Only PostgreSQL URLs using the psycopg driver are supported",
        )
    query = {str(key): str(value) for key, value in dict(parsed.query).items()}
    for key in query:
        if key not in _URL_QUERY_ENV_MAP and key not in {"host", "port"}:
            raise BackupError(
                "unsupported_database_url_parameter",
                "The PostgreSQL URL contains an unsupported query parameter",
                details={"parameter": key},
            )
    host = parsed.host or query.get("host") or ""
    if not host:
        raise BackupError(
            "invalid_database_configuration",
            "The PostgreSQL URL must identify a host",
        )
    try:
        port = int(parsed.port or query.get("port") or 5432)
    except ValueError:
        raise BackupError(
            "invalid_database_configuration",
            "The PostgreSQL URL contains an invalid port",
        ) from None
    if not 1 <= port <= 65535:
        raise BackupError(
            "invalid_database_configuration",
            "The PostgreSQL URL contains an out-of-range port",
        )
    username = parsed.username or ""
    database = parsed.database or ""
    if not username or not database:
        raise BackupError(
            "invalid_database_configuration",
            "The PostgreSQL URL must identify a username and database",
        )
    sslmode = query.get("sslmode")
    if sslmode is not None and sslmode.strip().lower() == "disable":
        raise BackupError(
            "insecure_tls_disabled",
            "PostgreSQL TLS must not be explicitly disabled",
        )
    return PostgresEndpoint(
        host=host,
        port=port,
        username=username,
        password=parsed.password,
        database=database,
        query=query,
        normalized_url=normalized,
        sslmode=sslmode,
    )


def _ensure_transport_security(endpoint: PostgresEndpoint, *, exit_code: int = EXIT_ERROR) -> None:
    if endpoint.is_local:
        return
    sslmode = (endpoint.sslmode or "").strip().lower()
    if sslmode not in _ACCEPTABLE_NONLOCAL_SSLMODES:
        raise BackupError(
            "insecure_tls_configuration",
            "Nonlocal PostgreSQL endpoints require an explicit sslmode of "
            "require, verify-ca, or verify-full",
            exit_code=exit_code,
        )


def _endpoint_identity_key(endpoint: PostgresEndpoint) -> tuple[str, int, str]:
    host = endpoint.host.lower().strip("[]")
    if endpoint.is_neon:
        host = re.sub(r"-pooler(?=\.)", "", host)
    return (host, endpoint.port, endpoint.database)


def _endpoint_env(endpoint: PostgresEndpoint, *, application_name: str) -> dict[str, str]:
    environment = _minimal_environment()
    environment["PGHOST"] = endpoint.host
    environment["PGPORT"] = str(endpoint.port)
    environment["PGUSER"] = endpoint.username
    environment["PGDATABASE"] = endpoint.database
    environment["PGAPPNAME"] = application_name
    if endpoint.password is not None:
        environment["PGPASSWORD"] = endpoint.password
    for key, value in endpoint.query.items():
        env_name = _URL_QUERY_ENV_MAP.get(key)
        if env_name is not None:
            environment[env_name] = value
    return environment


def _build_database_engine(endpoint: PostgresEndpoint, *, connect_timeout_seconds: int = 10):
    parsed = make_url(endpoint.normalized_url)
    query = {**dict(parsed.query), "connect_timeout": str(max(1, connect_timeout_seconds))}
    return create_engine(
        parsed.set(query=query),
        poolclass=NullPool,
        pool_pre_ping=False,
    )


def _parse_server_version(raw_version: str, raw_num: str) -> tuple[str, int]:
    match = _VERSION_RE.match(raw_version.strip())
    if match is None:
        raise BackupError(
            "invalid_server_version",
            "PostgreSQL server returned an unrecognized version",
        )
    normalized = match.group(0)
    try:
        server_major = int(raw_num) // 10000
    except ValueError:
        server_major = int(match.group(1))
    return normalized, server_major


def inspect_database(
    endpoint: PostgresEndpoint,
    *,
    connect_timeout_seconds: int = 10,
    include_emptiness: bool = True,
) -> DatabaseInspection:
    engine = _build_database_engine(endpoint, connect_timeout_seconds=connect_timeout_seconds)
    try:
        with engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT current_setting('server_version'), "
                    "current_setting('server_version_num'), current_database(), "
                    "coalesce(host(inet_server_addr()), ''), "
                    "coalesce(inet_server_port(), 0)"
                )
            ).one()
            server_version, server_major = _parse_server_version(str(row[0]), str(row[1]))
            live_database = str(row[2])
            live_host = str(row[3])
            live_port = int(row[4])
            is_empty = True
            if include_emptiness:
                empty_count = connection.execute(
                    text(
                        "SELECT count(*) FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
                        "AND n.nspname NOT LIKE 'pg_toast%' "
                        "AND n.nspname NOT LIKE 'pg_temp%' "
                        "AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')"
                    )
                ).scalar_one()
                is_empty = int(empty_count) == 0
            alembic_revision: str | None = None
            try:
                revisions = (
                    connection.execute(text("SELECT version_num FROM alembic_version"))
                    .scalars()
                    .all()
                )
                if len(revisions) == 1:
                    alembic_revision = str(revisions[0])
                elif len(revisions) > 1:
                    connection.rollback()
            except SQLAlchemyError:
                connection.rollback()
        identity_host = (live_host or endpoint.host).lower()
        identity_port = live_port or endpoint.port
        identity_sha256 = _sha256_bytes(
            f"ognivar-db-identity-v1|{identity_host}|{identity_port}|{live_database}"
        )
        return DatabaseInspection(
            server_version=server_version,
            server_major=server_major,
            identity_sha256=identity_sha256,
            is_empty=is_empty,
            alembic_revision=alembic_revision,
            live_host=identity_host,
            live_port=identity_port,
            live_database=live_database,
        )
    except BackupError:
        raise
    except Exception as exc:
        raise BackupError(
            "database_connection_failed",
            "Could not connect to or inspect the configured PostgreSQL database",
            details={"error_type": type(exc).__name__},
        ) from None
    finally:
        engine.dispose()


def _application_revision() -> str | None:
    env_value = os.getenv("OGNIVAR_APP_REVISION", "").strip()
    if env_value and len(env_value) <= 128 and "\n" not in env_value and "\r" not in env_value:
        return env_value
    root = Path(__file__).resolve().parent.parent
    git_dir = root / ".git"
    try:
        if git_dir.is_file():
            git_dir_text = git_dir.read_text(encoding="utf-8").strip()
            if git_dir_text.startswith("gitdir:"):
                git_dir = (root / git_dir_text.split(":", 1)[1].strip()).resolve()
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            ref_name = head.split(":", 1)[1].strip()
            ref_path = git_dir / ref_name
            if ref_path.is_file():
                candidate = ref_path.read_text(encoding="utf-8").strip()
                if re.fullmatch(r"[0-9a-f]{7,64}", candidate):
                    return candidate
            packed_refs = git_dir / "packed-refs"
            if packed_refs.is_file():
                for line in packed_refs.read_text(encoding="utf-8").splitlines():
                    parts = line.strip().split()
                    if (
                        len(parts) == 2
                        and parts[1] == ref_name
                        and re.fullmatch(r"[0-9a-f]{7,64}", parts[0])
                    ):
                        return parts[0]
        elif re.fullmatch(r"[0-9a-f]{7,64}", head):
            return head
    except OSError:
        return None
    return None


def _validate_manifest_dict(manifest: Any) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    if not isinstance(manifest, dict):
        return [("invalid_manifest", "Backup manifest must be a JSON object")]
    version = manifest.get("manifest_format_version")
    expected_keys = (
        _MANIFEST_V2_KEYS if version == ENCRYPTED_MANIFEST_FORMAT_VERSION else _MANIFEST_KEYS
    )
    missing = sorted(expected_keys - set(manifest))
    extra = sorted(set(manifest) - expected_keys)
    if missing:
        errors.append(("manifest_missing_fields", "Backup manifest is missing required fields"))
    if extra:
        errors.append(("manifest_unknown_fields", "Backup manifest contains unsupported fields"))
    if version not in {MANIFEST_FORMAT_VERSION, ENCRYPTED_MANIFEST_FORMAT_VERSION}:
        errors.append(
            (
                "unsupported_manifest_version",
                "Backup manifest format version is not supported",
            )
        )
    for field_name in (
        "tool_version",
        "created_at",
        "postgresql_server_version",
        "backup_client_version",
        "artifact_file_name",
    ):
        value = manifest.get(field_name)
        if not isinstance(value, str) or not value or len(value) > 128:
            errors.append(
                ("invalid_manifest_field", f"Backup manifest field {field_name} is invalid")
            )
        elif "\n" in value or "\r" in value:
            errors.append(
                ("invalid_manifest_field", f"Backup manifest field {field_name} is invalid")
            )
    created_at = manifest.get("created_at")
    if isinstance(created_at, str):
        try:
            datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        except ValueError:
            errors.append(("invalid_manifest_field", "Backup manifest created_at is invalid"))
    for field_name in ("postgresql_server_major", "backup_client_major"):
        value = manifest.get(field_name)
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            errors.append(
                ("invalid_manifest_field", f"Backup manifest field {field_name} is invalid")
            )
    if manifest.get("archive_format") != "pg_dump_custom":
        errors.append(("invalid_manifest_field", "Backup manifest archive format is invalid"))
    if manifest.get("verification_status") not in {"verified"}:
        errors.append(("invalid_manifest_field", "Backup manifest verification status is invalid"))
    file_name = manifest.get("artifact_file_name")
    if isinstance(file_name, str) and (
        Path(file_name).name != file_name or file_name in {".", ".."}
    ):
        errors.append(("invalid_manifest_field", "Backup manifest artifact file name is invalid"))
    size = manifest.get("artifact_byte_size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        errors.append(("invalid_manifest_field", "Backup manifest artifact byte size is invalid"))
    for field_name in ("artifact_sha256", "source_database_identity_sha256"):
        value = manifest.get(field_name)
        if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
            errors.append(
                ("invalid_manifest_field", f"Backup manifest field {field_name} is invalid")
            )
    for field_name in ("application_revision", "alembic_revision"):
        value = manifest.get(field_name)
        if value is not None and (
            not isinstance(value, str)
            or not value
            or len(value) > 128
            or any(character.isspace() for character in value)
        ):
            errors.append(
                ("invalid_manifest_field", f"Backup manifest field {field_name} is invalid")
            )
    if version == ENCRYPTED_MANIFEST_FORMAT_VERSION:
        if manifest.get("encryption_format") != ENCRYPTION_FORMAT:
            errors.append(
                ("invalid_manifest_field", "Backup manifest encryption format is invalid")
            )
        if manifest.get("encryption_cipher") != ENCRYPTION_CIPHER:
            errors.append(
                ("invalid_manifest_field", "Backup manifest encryption cipher is invalid")
            )
        key_id = manifest.get("encryption_key_id")
        if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{16}", key_id):
            errors.append(
                ("invalid_manifest_field", "Backup manifest encryption key identifier is invalid")
            )
        plaintext_size = manifest.get("encrypted_plaintext_byte_size")
        if (
            not isinstance(plaintext_size, int)
            or isinstance(plaintext_size, bool)
            or plaintext_size < 0
        ):
            errors.append(
                (
                    "invalid_manifest_field",
                    "Backup manifest encrypted plaintext byte size is invalid",
                )
            )
        plaintext_sha = manifest.get("encrypted_plaintext_sha256")
        if not isinstance(plaintext_sha, str) or not _SHA256_RE.fullmatch(plaintext_sha):
            errors.append(
                (
                    "invalid_manifest_field",
                    "Backup manifest encrypted plaintext checksum is invalid",
                )
            )
    for version_field, major_field in (
        ("postgresql_server_version", "postgresql_server_major"),
        ("backup_client_version", "backup_client_major"),
    ):
        version_value = manifest.get(version_field)
        major_value = manifest.get(major_field)
        if isinstance(version_value, str) and isinstance(major_value, int):
            parsed = _parse_version(version_value)
            if parsed is None or parsed[1] != major_value:
                errors.append(
                    ("invalid_manifest_field", "Backup manifest version metadata is inconsistent")
                )
    seen_codes: set[str] = set()
    unique_errors: list[tuple[str, str]] = []
    for code, message in errors:
        key = f"{code}:{message}"
        if key not in seen_codes:
            seen_codes.add(key)
            unique_errors.append((code, message))
    return unique_errors


def _manifest_path_for(artifact_path: Path) -> Path:
    return artifact_path.with_name(artifact_path.name + ".manifest.json")


def _read_manifest_file(
    manifest_path: Path, artifact_name: str
) -> tuple[dict[str, Any] | None, list[tuple[str, str]]]:
    if manifest_path.is_symlink():
        return None, [("manifest_symlink_rejected", "Backup manifest must not be a symlink")]
    if not manifest_path.exists() or not manifest_path.is_file():
        return None, [("manifest_missing", "Backup manifest was not found")]
    try:
        size = manifest_path.stat().st_size
    except OSError:
        return None, [("manifest_unreadable", "Backup manifest could not be read")]
    if size > 65536:
        return None, [("manifest_too_large", "Backup manifest exceeds the allowed size")]
    try:
        raw = manifest_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None, [("manifest_unreadable", "Backup manifest could not be read")]
    try:
        manifest = json.loads(raw)
    except json.JSONDecodeError:
        return None, [("invalid_manifest_json", "Backup manifest is not valid JSON")]
    errors = _validate_manifest_dict(manifest)
    if isinstance(manifest, dict) and manifest.get("artifact_file_name") != artifact_name:
        errors.append(
            ("manifest_artifact_mismatch", "Backup manifest does not describe this artifact")
        )
    if errors:
        return None, errors
    return manifest, []


def _pg_restore_list(
    artifact_path: Path,
    pg_restore: ToolInfo,
    *,
    timeout_seconds: float,
) -> tuple[bool, str | None]:
    try:
        result = _run_tool(
            [pg_restore.path, "--list", str(artifact_path)],
            env=_minimal_environment(),
            timeout_seconds=timeout_seconds,
            tool_name="pg_restore",
        )
    except BackupError as exc:
        return False, exc.code
    if result.timed_out:
        return False, "archive_list_timeout"
    if result.returncode != 0 or result.stdout_size == 0:
        return False, "archive_unreadable"
    return True, None


def verify_backup(
    artifact_path: str | Path,
    *,
    pg_restore_path: str | None = None,
    timeout_seconds: float = 60.0,
    key_ring: BackupKeyRing | None = None,
) -> dict[str, Any]:
    """Verify artifact, manifest, checksum, encryption and archive readability."""
    artifact = Path(artifact_path)
    manifest_path = _manifest_path_for(artifact)
    checks: dict[str, bool] = {
        "artifact_exists": False,
        "artifact_regular_file": False,
        "artifact_not_symlink": False,
        "manifest_exists": False,
        "manifest_regular_file": False,
        "manifest_not_symlink": False,
        "manifest_valid": False,
        "manifest_format_supported": False,
        "artifact_name_matches": False,
        "artifact_size_matches": False,
        "sha256_matches": False,
        "encryption_metadata_valid": True,
        "encryption_key_available": True,
        "encryption_authenticated": True,
        "plaintext_checksum_matches": True,
        "archive_readable": False,
        "tooling_compatible": False,
    }
    errors: list[dict[str, str]] = []
    seen_errors: set[str] = set()

    def add_error(code: str, message: str) -> None:
        if (code, message) not in seen_errors:
            seen_errors.add((code, message))
            errors.append({"code": code, "message": message})

    report: dict[str, Any] = {
        "valid": False,
        "artifact_name": artifact.name,
        "checks": checks,
        "errors": errors,
        "metadata": None,
        "pg_restore_version": None,
        "encrypted": False,
        "integrity_only": True,
        "restore_rehearsed": False,
    }

    actual_size: int | None = None
    actual_sha256: str | None = None
    if artifact.is_symlink():
        add_error("artifact_symlink_rejected", "Backup artifact must not be a symlink")
    else:
        checks["artifact_not_symlink"] = True
        if artifact.exists():
            checks["artifact_exists"] = True
            if artifact.is_file():
                checks["artifact_regular_file"] = True
            else:
                add_error("artifact_not_regular_file", "Backup artifact is not a regular file")
        else:
            add_error("artifact_missing", "Backup artifact was not found")

    if manifest_path.is_symlink():
        add_error("manifest_symlink_rejected", "Backup manifest must not be a symlink")
    else:
        checks["manifest_not_symlink"] = True
        if manifest_path.exists():
            checks["manifest_exists"] = True
            if manifest_path.is_file():
                checks["manifest_regular_file"] = True
            else:
                add_error("manifest_not_regular_file", "Backup manifest is not a regular file")
        else:
            add_error("manifest_missing", "Backup manifest was not found")

    manifest: dict[str, Any] | None = None
    if checks["manifest_regular_file"]:
        manifest, manifest_errors = _read_manifest_file(manifest_path, artifact.name)
        for code, message in manifest_errors:
            add_error(code, message)
        if manifest is not None:
            checks["manifest_valid"] = True
            manifest_version = manifest.get("manifest_format_version")
            checks["manifest_format_supported"] = manifest_version in {
                MANIFEST_FORMAT_VERSION,
                ENCRYPTED_MANIFEST_FORMAT_VERSION,
            }
            report["encrypted"] = manifest_version == ENCRYPTED_MANIFEST_FORMAT_VERSION
            checks["artifact_name_matches"] = manifest.get("artifact_file_name") == artifact.name
            metadata: dict[str, Any] = {
                "manifest_format_version": manifest["manifest_format_version"],
                "tool_version": manifest["tool_version"],
                "created_at": manifest["created_at"],
                "postgresql_server_version": manifest["postgresql_server_version"],
                "backup_client_version": manifest["backup_client_version"],
                "archive_format": manifest["archive_format"],
                "artifact_byte_size": manifest["artifact_byte_size"],
                "artifact_sha256": manifest["artifact_sha256"],
                "application_revision": manifest["application_revision"],
                "alembic_revision": manifest["alembic_revision"],
                "verification_status": manifest["verification_status"],
            }
            if manifest_version == ENCRYPTED_MANIFEST_FORMAT_VERSION:
                metadata.update(
                    {
                        "encryption_format": manifest["encryption_format"],
                        "encryption_cipher": manifest["encryption_cipher"],
                        "encryption_key_id": manifest["encryption_key_id"],
                        "encrypted_plaintext_byte_size": manifest["encrypted_plaintext_byte_size"],
                        "encrypted_plaintext_sha256": manifest["encrypted_plaintext_sha256"],
                    }
                )
            report["metadata"] = metadata

    if checks["artifact_regular_file"]:
        try:
            actual_size = artifact.stat().st_size
            actual_sha256 = _sha256_file(artifact)
        except OSError:
            add_error("artifact_unreadable", "Backup artifact could not be read")
        if actual_size is not None and actual_sha256 is not None and manifest is not None:
            checks["artifact_size_matches"] = actual_size == manifest["artifact_byte_size"]
            if not checks["artifact_size_matches"]:
                add_error("artifact_size_mismatch", "Backup artifact size does not match manifest")
            checks["sha256_matches"] = actual_sha256 == manifest["artifact_sha256"]
            if not checks["sha256_matches"]:
                add_error("checksum_mismatch", "Backup artifact checksum does not match manifest")

    try:
        pg_restore = _resolve_pg_tool(
            "pg_restore",
            pg_restore_path,
            timeout_seconds=min(timeout_seconds, 10.0),
        )
        report["pg_restore_version"] = pg_restore.version
        if manifest is not None:
            checks["tooling_compatible"] = pg_restore.major >= manifest["backup_client_major"]
            if not checks["tooling_compatible"]:
                add_error(
                    "incompatible_tooling",
                    "Available pg_restore is older than the backup client version",
                )
    except BackupError as exc:
        add_error(exc.code, exc.message)
        pg_restore = None

    decrypt_temp_dir: str | None = None
    archive_for_list: Path | None = None
    encrypted_manifest = bool(
        manifest is not None
        and manifest.get("manifest_format_version") == ENCRYPTED_MANIFEST_FORMAT_VERSION
    )
    if checks["artifact_regular_file"] and manifest is not None and encrypted_manifest:
        checks["encryption_metadata_valid"] = False
        checks["encryption_key_available"] = False
        checks["encryption_authenticated"] = False
        checks["plaintext_checksum_matches"] = False
        report["encryption"] = {
            "required": True,
            "key_id": manifest.get("encryption_key_id"),
            "key_available": False,
            "authenticated": False,
            "plaintext_checksum_matches": False,
        }
        try:
            header_metadata = inspect_encrypted_header(artifact)
            header_matches = (
                header_metadata["format"] == manifest.get("encryption_format")
                and header_metadata["cipher"] == manifest.get("encryption_cipher")
                and header_metadata["key_id"] == manifest.get("encryption_key_id")
                and header_metadata["plaintext_size"]
                == manifest.get("encrypted_plaintext_byte_size")
                and header_metadata["plaintext_sha256"]
                == manifest.get("encrypted_plaintext_sha256")
                and header_metadata["format"] == ENCRYPTION_FORMAT
                and header_metadata["cipher"] == ENCRYPTION_CIPHER
            )
            checks["encryption_metadata_valid"] = header_matches
            if not header_matches:
                add_error(
                    "encryption_metadata_mismatch",
                    "Encrypted backup header does not match manifest encryption metadata",
                )
        except BackupError as exc:
            add_error(exc.code, exc.message)
            report["encryption"]["error_code"] = exc.code

        ring = key_ring
        if ring is None:
            try:
                ring = BackupKeyRing.from_environment()
            except BackupError as exc:
                add_error(exc.code, exc.message)
                ring = None
        if checks["encryption_metadata_valid"] and ring is not None:
            # Check key availability before decrypting so reports distinguish key loss.
            key_id = manifest.get("encryption_key_id")
            if not isinstance(key_id, str) or ring.key_for_id(key_id) is None:
                add_error(
                    "backup_encryption_key_unavailable",
                    "No configured backup encryption key matches this artifact key identifier",
                )
                report["encryption"]["error_code"] = "backup_encryption_key_unavailable"
            else:
                checks["encryption_key_available"] = True
                report["encryption"]["key_available"] = True
                decrypt_temp_dir = tempfile.mkdtemp(prefix="ognivar-backup-verify-")
                decrypted_path = Path(decrypt_temp_dir) / "restore.dump"
                try:
                    decrypted = decrypt_backup_file(artifact, decrypted_path, ring)
                    checks["encryption_authenticated"] = True
                    checks["plaintext_checksum_matches"] = bool(
                        decrypted["encrypted_plaintext_byte_size"]
                        == manifest.get("encrypted_plaintext_byte_size")
                        and decrypted["encrypted_plaintext_sha256"]
                        == manifest.get("encrypted_plaintext_sha256")
                        and decrypted["encryption_key_id"] == manifest.get("encryption_key_id")
                    )
                    if not checks["plaintext_checksum_matches"]:
                        add_error(
                            "encryption_metadata_mismatch",
                            "Decrypted backup metadata does not match manifest encryption metadata",
                        )
                    report["encryption"]["authenticated"] = True
                    report["encryption"]["plaintext_checksum_matches"] = checks[
                        "plaintext_checksum_matches"
                    ]
                    archive_for_list = decrypted_path
                except BackupError as exc:
                    add_error(exc.code, exc.message)
                    report["encryption"]["error_code"] = exc.code
                    if exc.code in {
                        "backup_encryption_authentication_failed",
                        "backup_encryption_truncated",
                        "backup_encryption_trailing_data",
                    }:
                        report["encryption"]["authenticated"] = False
                    if exc.code == "backup_encryption_checksum_mismatch":
                        report["encryption"]["authenticated"] = True
                        report["encryption"]["plaintext_checksum_matches"] = False
        elif checks["encryption_metadata_valid"] and ring is None:
            add_error(
                "backup_encryption_key_unavailable",
                "A backup encryption key is required to verify this artifact",
            )
            report["encryption"]["error_code"] = "backup_encryption_key_unavailable"
    elif not encrypted_manifest:
        checks["encryption_key_available"] = True
        checks["encryption_authenticated"] = True
        checks["plaintext_checksum_matches"] = True
        report["encryption"] = {"required": False, "key_available": None}

    try:
        if checks["artifact_regular_file"] and checks["manifest_valid"] and pg_restore is not None:
            if encrypted_manifest:
                if archive_for_list is not None:
                    archive_ok, archive_error = _pg_restore_list(
                        archive_for_list,
                        pg_restore,
                        timeout_seconds=timeout_seconds,
                    )
                else:
                    archive_ok, archive_error = False, "archive_not_checked"
            else:
                archive_ok, archive_error = _pg_restore_list(
                    artifact.resolve(),
                    pg_restore,
                    timeout_seconds=timeout_seconds,
                )
            checks["archive_readable"] = archive_ok
            if not archive_ok and archive_error is not None:
                add_error(archive_error, "Backup artifact is not a readable PostgreSQL archive")
        elif not checks["archive_readable"]:
            add_error("archive_not_checked", "Backup archive readability could not be verified")
    finally:
        if decrypt_temp_dir is not None:
            shutil.rmtree(decrypt_temp_dir, ignore_errors=True)

    required_checks = (
        "artifact_exists",
        "artifact_regular_file",
        "artifact_not_symlink",
        "manifest_exists",
        "manifest_regular_file",
        "manifest_not_symlink",
        "manifest_valid",
        "manifest_format_supported",
        "artifact_name_matches",
        "artifact_size_matches",
        "sha256_matches",
        "encryption_metadata_valid",
        "encryption_key_available",
        "encryption_authenticated",
        "plaintext_checksum_matches",
        "archive_readable",
        "tooling_compatible",
    )
    report["valid"] = all(checks[name] for name in required_checks) and not errors
    return report


def _atomic_publish(temp_path: Path, final_path: Path) -> None:
    if final_path.is_symlink() or final_path.exists():
        raise BackupError("artifact_exists", "Refusing to overwrite an existing backup artifact")
    if os.name == "nt":
        try:
            os.rename(temp_path, final_path)
        except FileExistsError:
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            ) from None
    else:
        try:
            os.link(temp_path, final_path)
        except FileExistsError:
            raise BackupError(
                "artifact_exists", "Refusing to overwrite an existing backup artifact"
            ) from None
        except OSError:
            raise BackupError(
                "atomic_finalize_unavailable",
                "Filesystem does not support safe atomic artifact finalization",
            ) from None
        try:
            temp_path.unlink()
        except OSError:
            try:
                final_path.unlink()
            except OSError:
                pass
            raise BackupError(
                "atomic_finalize_unavailable",
                "Filesystem could not complete atomic artifact finalization",
            ) from None
    if os.name != "nt":
        try:
            directory_fd = os.open(str(final_path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass


def _prepare_output_directory(output_dir: str | Path) -> Path:
    directory = Path(output_dir)
    if directory.is_symlink():
        raise BackupError(
            "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
        )
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        raise BackupError(
            "backup_directory_unavailable", "Backup destination directory could not be created"
        ) from None
    if directory.is_symlink() or not directory.is_dir():
        raise BackupError(
            "backup_directory_unavailable", "Backup destination must be a real directory"
        )
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def _create_private_temp(directory: Path, prefix: str) -> Path:
    for _ in range(8):
        candidate = directory / f".{prefix}-{secrets.token_hex(8)}.partial"
        try:
            descriptor = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue
        except OSError:
            raise BackupError(
                "temp_file_unavailable", "Could not create a temporary backup file"
            ) from None
        os.close(descriptor)
        try:
            os.chmod(candidate, 0o600)
        except OSError:
            pass
        return candidate
    raise BackupError("temp_file_unavailable", "Could not allocate a unique temporary backup file")


def _copy_private_staging_file(source: Path, destination: Path) -> None:
    try:
        with source.open("rb") as input_handle, destination.open("wb") as output_handle:
            shutil.copyfileobj(input_handle, output_handle, length=1024 * 1024)
            output_handle.flush()
            os.fsync(output_handle.fileno())
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass
    except OSError:
        raise BackupError(
            "temp_file_unavailable", "Could not stage backup file in backup storage"
        ) from None


def _fsync_file(path: Path) -> None:
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _unlink_quietly(path: Path) -> None:
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
    except OSError:
        pass


def _resolve_backup_key_ring(
    explicit: BackupKeyRing | None,
    settings: BackupSettings,
    storage: BackupStorage,
) -> BackupKeyRing | None:
    if explicit is not None:
        return explicit
    ring = settings.key_ring
    required = settings.encryption_required or storage.backend_name != "local"
    if required and ring is None:
        raise BackupError(
            "backup_encryption_key_missing",
            "Backup encryption is required but no backup encryption key is configured",
        )
    return ring


def create_backup(
    *,
    source_env: str = "DATABASE_URL_UNPOOLED",
    output_dir: str | Path | None = None,
    timeout_seconds: float = 300.0,
    pg_dump_path: str | None = None,
    pg_restore_path: str | None = None,
    settings: BackupSettings | None = None,
    storage: BackupStorage | None = None,
    encryption_key_ring: BackupKeyRing | None = None,
) -> dict[str, Any]:
    """Create a verified PostgreSQL backup, optionally encrypting before storage upload."""
    if not _ENV_NAME_RE.fullmatch(source_env):
        raise BackupError("invalid_source_env_name", "Source environment variable name is invalid")
    if not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 3600:
        raise BackupError(
            "invalid_timeout", "Backup timeout must be greater than 0 and at most 3600 seconds"
        )
    source_url = os.getenv(source_env)
    if not source_url:
        raise BackupError(
            "missing_source_configuration",
            "The configured source database environment variable is not set",
        )
    endpoint = parse_postgres_endpoint(source_url)
    if is_neon_pooled_url(endpoint.normalized_url):
        raise BackupError(
            "pooler_source_not_supported",
            "Logical backups require a direct PostgreSQL endpoint, not a pooler endpoint",
        )
    inspect_timeout = max(1, min(10, int(timeout_seconds)))
    _ensure_transport_security(endpoint)
    effective_settings = settings or load_backup_settings()
    validate_backup_settings(effective_settings)
    if storage is None:
        if effective_settings.storage_backend == "local":
            destination = (
                Path(output_dir) if output_dir is not None else Path(effective_settings.backup_dir)
            )
            active_storage: BackupStorage = LocalBackupStorage(
                destination, atomic_publish=_atomic_publish
            )
        else:
            if output_dir is not None:
                raise BackupError(
                    "invalid_backup_configuration",
                    "Explicit output directory is only valid with local backup storage",
                )
            active_storage = S3CompatibleStorage(effective_settings)
    else:
        active_storage = storage
    key_ring = _resolve_backup_key_ring(encryption_key_ring, effective_settings, active_storage)

    inspection = inspect_database(endpoint, connect_timeout_seconds=inspect_timeout)
    pg_dump = _resolve_pg_tool("pg_dump", pg_dump_path)
    pg_restore = _resolve_pg_tool("pg_restore", pg_restore_path)
    if pg_dump.major < inspection.server_major:
        raise BackupError(
            "incompatible_pg_dump_version",
            "pg_dump is older than the PostgreSQL server and cannot safely create this backup",
            details={
                "pg_dump_version": pg_dump.version,
                "server_version": inspection.server_version,
            },
        )
    if pg_restore.major < pg_dump.major:
        raise BackupError(
            "incompatible_pg_restore_version",
            "pg_restore is older than pg_dump and cannot verify this backup archive",
            details={
                "pg_restore_version": pg_restore.version,
                "pg_dump_version": pg_dump.version,
            },
        )

    temp_staging_dir: str | None = None
    staging_dir: Path
    if isinstance(active_storage, LocalBackupStorage) and key_ring is None:
        staging_dir = active_storage.prepare()
    else:
        temp_staging_dir = tempfile.mkdtemp(prefix="ognivar-backup-stage-")
        staging_dir = Path(temp_staging_dir)

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    artifact_name = f"ognivar-backup-{timestamp}-{secrets.token_hex(6)}.dump"
    manifest_name = manifest_name_for(artifact_name)
    validate_object_name(artifact_name, manifest_allowed=False)
    validate_object_name(manifest_name)
    if active_storage.target_exists(artifact_name, manifest_name):
        raise BackupError("artifact_exists", "Generated backup name collided with an existing file")

    artifact_path = staging_dir / artifact_name
    temp_artifact = _create_private_temp(staging_dir, artifact_name)
    temp_encrypted: Path | None = None
    temp_manifest: Path | None = None
    local_publish_temps: list[Path] = []
    published_artifact = False
    published_manifest = False
    try:
        result = _run_tool(
            [
                pg_dump.path,
                "--format=custom",
                "--no-owner",
                "--no-acl",
                "--no-password",
                "--lock-wait-timeout=60000",
                f"--file={temp_artifact}",
            ],
            env=_endpoint_env(endpoint, application_name="ognivar-backup"),
            timeout_seconds=timeout_seconds,
            tool_name="pg_dump",
        )
        if result.timed_out:
            raise BackupError(
                "pg_dump_timeout",
                "pg_dump exceeded the configured timeout",
                details={"tool": "pg_dump", "timed_out": True},
            )
        if result.returncode != 0:
            raise BackupError(
                "pg_dump_failed",
                "pg_dump failed to create the backup archive",
                details={"tool": "pg_dump", "returncode": result.returncode},
            )
        try:
            os.chmod(temp_artifact, 0o600)
        except OSError:
            pass
        _fsync_file(temp_artifact)
        plaintext_size = temp_artifact.stat().st_size
        if plaintext_size <= 0:
            raise BackupError("empty_backup_artifact", "pg_dump produced an empty archive")
        plaintext_sha256 = _sha256_file(temp_artifact)
        archive_ok, archive_error = _pg_restore_list(
            temp_artifact,
            pg_restore,
            timeout_seconds=min(timeout_seconds, 120.0),
        )
        if not archive_ok:
            raise BackupError(
                "generated_artifact_verification_failed",
                "Generated backup archive failed PostgreSQL readability verification",
                details={"verification_error": archive_error or "archive_unreadable"},
            )

        staged_artifact_path = temp_artifact
        artifact_size = plaintext_size
        artifact_sha256 = plaintext_sha256
        manifest: dict[str, Any] = {
            "manifest_format_version": MANIFEST_FORMAT_VERSION,
            "tool_version": TOOL_VERSION,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "postgresql_server_version": inspection.server_version,
            "postgresql_server_major": inspection.server_major,
            "backup_client_version": pg_dump.version,
            "backup_client_major": pg_dump.major,
            "archive_format": "pg_dump_custom",
            "artifact_file_name": artifact_name,
            "artifact_byte_size": artifact_size,
            "artifact_sha256": artifact_sha256,
            "source_database_identity_sha256": inspection.identity_sha256,
            "application_revision": _application_revision(),
            "alembic_revision": inspection.alembic_revision,
            "verification_status": "verified",
        }
        if key_ring is not None:
            encrypted_suffix = secrets.token_hex(8)
            temp_encrypted = staging_dir / f".{artifact_name}.{encrypted_suffix}.encrypted"
            if temp_encrypted.exists() or temp_encrypted.is_symlink():
                raise BackupError(
                    "temp_file_unavailable",
                    "Encrypted staging artifact path collided with an existing file",
                )
            encrypted_manifest = encrypt_backup_file(temp_artifact, temp_encrypted, key_ring)
            staged_artifact_path = temp_encrypted
            artifact_size = encrypted_manifest["artifact_byte_size"]
            artifact_sha256 = encrypted_manifest["artifact_sha256"]
            manifest.update(
                {
                    "manifest_format_version": ENCRYPTED_MANIFEST_FORMAT_VERSION,
                    "artifact_byte_size": artifact_size,
                    "artifact_sha256": artifact_sha256,
                    "encryption_format": encrypted_manifest["encryption_format"],
                    "encryption_cipher": encrypted_manifest["encryption_cipher"],
                    "encryption_key_id": encrypted_manifest["encryption_key_id"],
                    "encrypted_plaintext_byte_size": encrypted_manifest[
                        "encrypted_plaintext_byte_size"
                    ],
                    "encrypted_plaintext_sha256": encrypted_manifest["encrypted_plaintext_sha256"],
                }
            )

        manifest_errors = _validate_manifest_dict(manifest)
        if manifest_errors:
            raise BackupError(
                "generated_manifest_invalid",
                "Generated backup manifest failed validation",
            )
        serialized_manifest = (
            json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        temp_manifest = _create_private_temp(staging_dir, manifest_name)
        with temp_manifest.open("wb") as handle:
            handle.write(serialized_manifest)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_manifest, 0o600)
        except OSError:
            pass
        publish_artifact_path = staged_artifact_path
        publish_manifest_path = temp_manifest
        if isinstance(active_storage, LocalBackupStorage) and key_ring is not None:
            local_staging_dir = active_storage.prepare()
            local_artifact_temp = _create_private_temp(local_staging_dir, artifact_name)
            local_publish_temps.append(local_artifact_temp)
            _copy_private_staging_file(staged_artifact_path, local_artifact_temp)
            publish_artifact_path = local_artifact_temp
            local_manifest_temp = _create_private_temp(local_staging_dir, manifest_name)
            local_publish_temps.append(local_manifest_temp)
            _copy_private_staging_file(temp_manifest, local_manifest_temp)
            publish_manifest_path = local_manifest_temp
        storage_verification = active_storage.publish_pair(
            publish_artifact_path,
            publish_manifest_path,
            artifact_name,
            manifest_name,
            expected_artifact_sha256=artifact_sha256,
            expected_artifact_byte_size=artifact_size,
        )
        published_artifact = True
        published_manifest = True
        try:
            local_path = active_storage.local_artifact_path(artifact_name)
            if local_path is not None:
                verification = verify_backup(
                    local_path,
                    pg_restore_path=pg_restore.path,
                    timeout_seconds=min(timeout_seconds, 120.0),
                    key_ring=key_ring,
                )
                verification_payload: dict[str, Any] = {
                    "valid": verification["valid"],
                    "checks": verification["checks"],
                    "storage": storage_verification,
                }
                if not verification["valid"]:
                    raise BackupError(
                        "generated_artifact_verification_failed",
                        "Generated backup artifact failed final verification",
                        details={"verification_errors": verification["errors"]},
                    )
            else:
                post_publish = active_storage.verify_published(
                    artifact_name,
                    manifest_name,
                    expected_artifact_sha256=artifact_sha256,
                    expected_artifact_byte_size=artifact_size,
                )
                if not post_publish.get("valid"):
                    raise BackupError(
                        "generated_artifact_verification_failed",
                        "Uploaded backup objects failed storage verification",
                    )
                verification_payload = {
                    "valid": True,
                    "checks": {
                        "artifact_uploaded": True,
                        "manifest_uploaded": True,
                        "artifact_size_matches": bool(post_publish.get("artifact_size_verified")),
                        "sha256_matches": bool(
                            post_publish.get("artifact_sha256_verified")
                            or post_publish.get("checksum_verified")
                        ),
                        "encryption_applied": key_ring is not None,
                    },
                    "storage": storage_verification,
                }
        except BaseException:
            if published_manifest:
                try:
                    active_storage.delete_object(manifest_name)
                except Exception:  # noqa: BLE001 - preserve original failure
                    pass
            if published_artifact:
                try:
                    active_storage.delete_object(artifact_name)
                except Exception:  # noqa: BLE001 - preserve original failure
                    pass
            raise
        return {
            "status": "created",
            "artifact_name": artifact_name,
            "manifest_name": manifest_name,
            "artifact_byte_size": artifact_size,
            "artifact_sha256": artifact_sha256,
            "created_at": manifest["created_at"],
            "postgresql_server_version": inspection.server_version,
            "backup_client_version": pg_dump.version,
            "alembic_revision": inspection.alembic_revision,
            "application_revision": manifest["application_revision"],
            "storage_backend": active_storage.backend_name,
            "encrypted": key_ring is not None,
            "encryption_key_id": (
                manifest.get("encryption_key_id") if key_ring is not None else None
            ),
            "verification": verification_payload,
            "integrity_only": True,
            "restore_rehearsed": False,
        }
    finally:
        _unlink_quietly(temp_artifact)
        if temp_encrypted is not None:
            _unlink_quietly(temp_encrypted)
        if temp_manifest is not None:
            _unlink_quietly(temp_manifest)
        for local_temp in local_publish_temps:
            _unlink_quietly(local_temp)
        if temp_staging_dir is not None:
            shutil.rmtree(temp_staging_dir, ignore_errors=True)
        # Stale local staging paths should never remain after a failed upload/publish.
        if isinstance(active_storage, LocalBackupStorage):
            if not published_artifact and artifact_path.exists():
                # Only remove artifact_path if it was not a pre-existing object; collision
                # checks occurred before staging and temp paths have distinct names.
                pass


def _target_url_from_env(target_env: str) -> str:
    if not isinstance(target_env, str) or not _ENV_NAME_RE.fullmatch(target_env):
        raise BackupError(
            "invalid_target_env_name",
            "Target environment variable name is invalid",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    upper_name = target_env.upper()
    if upper_name in _PROHIBITED_TARGET_ENV_ALIASES or _PRODUCTION_ENV_TOKEN_RE.search(upper_name):
        raise BackupError(
            "production_configuration_alias_rejected",
            "Restore target must not use a known production database configuration alias",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    value = os.getenv(target_env)
    if not value or not value.strip():
        raise BackupError(
            "missing_target_configuration",
            "The configured restore target environment variable is not set",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    return value


def _configured_application_endpoint_keys() -> set[tuple[str, int, str]]:
    keys: set[tuple[str, int, str]] = set()
    settings = get_settings()
    for candidate in (settings.database_url, settings.database_url_unpooled):
        if not candidate:
            continue
        try:
            endpoint = parse_postgres_endpoint(candidate)
        except BackupError:
            continue
        keys.add(_endpoint_identity_key(endpoint))
    return keys


def _prohibited_alias_endpoint_keys() -> set[tuple[str, int, str]]:
    keys: set[tuple[str, int, str]] = set()
    for alias in _PROHIBITED_TARGET_ENV_ALIASES:
        candidate = os.getenv(alias)
        if not candidate:
            continue
        try:
            endpoint = parse_postgres_endpoint(candidate)
        except BackupError:
            continue
        keys.add(_endpoint_identity_key(endpoint))
    return keys


def _authorize_target_endpoint(
    *,
    target_env: str,
    raw_url: str,
    mode: str | None,
    confirm_isolated_target: bool,
    allow_nonlocal_isolated: bool,
    allow_neon_isolated_branch: bool,
) -> PostgresEndpoint:
    if mode != "isolated-rehearsal":
        raise BackupError(
            "restore_mode_required",
            "Restore requires the explicit --mode isolated-rehearsal option",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if not confirm_isolated_target:
        raise BackupError(
            "isolated_target_confirmation_required",
            "Restore requires explicit --confirm-isolated-target acknowledgement",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    endpoint = parse_postgres_endpoint(raw_url)
    if endpoint.is_local is False and not allow_nonlocal_isolated:
        raise BackupError(
            "nonlocal_target_acknowledgement_required",
            "Restoring to a nonlocal target requires explicit --allow-nonlocal-isolated",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if endpoint.is_neon:
        if is_neon_pooled_url(endpoint.normalized_url):
            raise BackupError(
                "neon_pooler_target_rejected",
                "Restore requires Neon's direct endpoint, not the pooler endpoint",
                exit_code=EXIT_UNSAFE_TARGET,
            )
        if not allow_neon_isolated_branch:
            raise BackupError(
                "neon_production_target_rejected",
                "Neon targets are rejected by default; an isolated branch requires "
                "--allow-neon-isolated-branch",
                exit_code=EXIT_UNSAFE_TARGET,
            )
    _ensure_transport_security(endpoint, exit_code=EXIT_UNSAFE_TARGET)
    key = _endpoint_identity_key(endpoint)
    if endpoint.database.lower() in _SUSPICIOUS_PRODUCTION_DATABASE_NAMES:
        raise BackupError(
            "production_database_name_rejected",
            "Restore target database name looks like a production database",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if key in _configured_application_endpoint_keys():
        raise BackupError(
            "configured_application_database_rejected",
            "Restore target matches the configured application database",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if key in _prohibited_alias_endpoint_keys():
        raise BackupError(
            "production_database_alias_value_rejected",
            "Restore target matches a known production database configuration value",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    return endpoint


def _inspect_guarded_target(
    endpoint: PostgresEndpoint,
    *,
    manifest_source_identity_sha256: str | None,
    require_empty: bool,
) -> DatabaseInspection:
    try:
        inspection = inspect_database(
            endpoint,
            connect_timeout_seconds=10,
            include_emptiness=True,
        )
    except BackupError:
        raise BackupError(
            "target_identity_unavailable",
            "Target database identity could not be established; refusing to proceed",
            exit_code=EXIT_UNSAFE_TARGET,
        ) from None
    if (
        manifest_source_identity_sha256 is not None
        and inspection.identity_sha256 == manifest_source_identity_sha256
    ):
        raise BackupError(
            "source_target_identity_collision",
            "Restore target is the same database from which this backup was created",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if require_empty and not inspection.is_empty:
        raise BackupError(
            "target_database_not_empty",
            "Restore target database must be empty before restoration",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    return inspection


def _read_smoke_credential(env_name: str | None) -> str | None:
    if env_name is None:
        return None
    if not _ENV_NAME_RE.fullmatch(env_name):
        raise BackupError(
            "invalid_smoke_credential_env_name",
            "Smoke credential environment variable name is invalid",
        )
    value = os.getenv(env_name)
    if not value:
        raise BackupError(
            "missing_smoke_credential_configuration",
            "The configured smoke credential environment variable is not set",
        )
    return value


def restore_backup(
    *,
    artifact_path: str | Path | None,
    target_env: str | None,
    mode: str | None,
    confirm_isolated_target: bool = False,
    allow_nonlocal_isolated: bool = False,
    allow_neon_isolated_branch: bool = False,
    accept_schema_mismatch: bool = False,
    timeout_seconds: float = 300.0,
    pg_restore_path: str | None = None,
    smoke_api_key_env: str | None = None,
    smoke_session_token_env: str | None = None,
    key_ring: BackupKeyRing | None = None,
) -> dict[str, Any]:
    """Verify a backup and restore it into an explicitly confirmed isolated target."""
    started_at = time.monotonic()
    if not artifact_path:
        raise BackupError("missing_artifact_argument", "Restore requires --artifact")
    if not target_env:
        raise BackupError(
            "missing_target_configuration",
            "Restore requires --target-env naming an environment variable",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    if not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 3600:
        raise BackupError(
            "invalid_timeout", "Restore timeout must be greater than 0 and at most 3600 seconds"
        )
    raw_target_url = _target_url_from_env(target_env)
    endpoint = _authorize_target_endpoint(
        target_env=target_env,
        raw_url=raw_target_url,
        mode=mode,
        confirm_isolated_target=confirm_isolated_target,
        allow_nonlocal_isolated=allow_nonlocal_isolated,
        allow_neon_isolated_branch=allow_neon_isolated_branch,
    )
    api_key = _read_smoke_credential(smoke_api_key_env)
    session_token = _read_smoke_credential(smoke_session_token_env)

    artifact = Path(artifact_path)
    verification = verify_backup(
        artifact,
        pg_restore_path=pg_restore_path,
        timeout_seconds=min(timeout_seconds, 120.0),
        key_ring=key_ring,
    )
    if not verification["valid"]:
        raise BackupError(
            "artifact_verification_failed",
            "Backup artifact failed integrity verification before restore",
            exit_code=EXIT_VERIFY_FAILED,
            details={"verification_errors": verification["errors"]},
        )
    manifest, manifest_errors = _read_manifest_file(_manifest_path_for(artifact), artifact.name)
    if manifest is None or manifest_errors:
        raise BackupError(
            "artifact_verification_failed",
            "Backup manifest could not be validated before restore",
            exit_code=EXIT_VERIFY_FAILED,
        )
    try:
        current_head: str | None = current_alembic_head()
    except Exception:
        current_head = None
    manifest_revision = manifest["alembic_revision"]
    schema_matches = bool(current_head is not None and manifest_revision == current_head)
    if not schema_matches and not accept_schema_mismatch:
        raise BackupError(
            "schema_revision_mismatch",
            "Backup schema revision differs from the current application head; "
            "explicit --accept-schema-mismatch is required (restore never auto-migrates)",
            exit_code=EXIT_UNSAFE_TARGET,
            details={
                "manifest_alembic_revision": manifest_revision,
                "current_application_head": current_head,
            },
        )
    inspection = _inspect_guarded_target(
        endpoint,
        manifest_source_identity_sha256=manifest["source_database_identity_sha256"],
        require_empty=True,
    )
    pg_restore = _resolve_pg_tool(
        "pg_restore", pg_restore_path, timeout_seconds=min(timeout_seconds, 10.0)
    )
    if pg_restore.major < manifest["backup_client_major"]:
        raise BackupError(
            "incompatible_pg_restore_version",
            "pg_restore is older than the backup client that created this archive",
            details={"pg_restore_version": pg_restore.version},
        )
    if inspection.server_major < manifest["postgresql_server_major"]:
        raise BackupError(
            "target_server_version_incompatible",
            "Target PostgreSQL server is older than the backup source server",
            exit_code=EXIT_UNSAFE_TARGET,
        )

    current_raw_target_url = os.getenv(target_env)
    if current_raw_target_url != raw_target_url:
        raise BackupError(
            "target_changed_before_restore",
            "Restore target configuration changed before restoration",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    revalidation = _inspect_guarded_target(
        endpoint,
        manifest_source_identity_sha256=manifest["source_database_identity_sha256"],
        require_empty=True,
    )
    if (
        revalidation.identity_sha256 != inspection.identity_sha256
        or not revalidation.is_empty
        or revalidation.server_major != inspection.server_major
    ):
        raise BackupError(
            "target_changed_before_restore",
            "Restore target identity or emptiness changed before restoration",
            exit_code=EXIT_UNSAFE_TARGET,
        )

    encrypted_manifest = (
        manifest.get("manifest_format_version") == ENCRYPTED_MANIFEST_FORMAT_VERSION
    )
    decrypt_temp_dir: str | None = None
    archive_for_restore = artifact.resolve()
    if encrypted_manifest:
        effective_ring = key_ring
        if effective_ring is None:
            try:
                effective_ring = BackupKeyRing.from_environment()
            except BackupError as exc:
                raise BackupError(
                    exc.code,
                    exc.message,
                    exit_code=EXIT_VERIFY_FAILED,
                ) from None
        if (
            effective_ring is None
            or effective_ring.key_for_id(str(manifest.get("encryption_key_id"))) is None
        ):
            raise BackupError(
                "backup_encryption_key_unavailable",
                "A configured backup encryption key is required to restore this artifact",
                exit_code=EXIT_VERIFY_FAILED,
                details={"key_id": manifest.get("encryption_key_id")},
            )
        decrypt_temp_dir = tempfile.mkdtemp(prefix="ognivar-backup-restore-")
        archive_for_restore = Path(decrypt_temp_dir) / "restore.dump"
        try:
            decrypt_backup_file(artifact, archive_for_restore, effective_ring)
        except BackupError as exc:
            shutil.rmtree(decrypt_temp_dir, ignore_errors=True)
            raise BackupError(
                exc.code,
                exc.message,
                exit_code=EXIT_VERIFY_FAILED,
                details=exc.details,
            ) from None
    restore_started = time.monotonic()
    try:
        restore_result = _run_tool(
            [
                pg_restore.path,
                "--exit-on-error",
                "--single-transaction",
                "--no-owner",
                "--no-acl",
                "--no-password",
                f"--dbname={endpoint.database}",
                str(archive_for_restore),
            ],
            env=_endpoint_env(endpoint, application_name="ognivar-restore"),
            timeout_seconds=timeout_seconds,
            tool_name="pg_restore",
        )
        restore_duration = round(time.monotonic() - restore_started, 6)
        if restore_result.timed_out:
            raise BackupError(
                "pg_restore_timeout",
                "pg_restore exceeded the configured timeout",
                exit_code=EXIT_RESTORE_FAILED,
                details={
                    "tool": "pg_restore",
                    "timed_out": True,
                    "restore_duration_seconds": restore_duration,
                },
            )
        if restore_result.returncode != 0:
            raise BackupError(
                "pg_restore_failed",
                "pg_restore failed to restore the backup archive",
                exit_code=EXIT_RESTORE_FAILED,
                details={
                    "tool": "pg_restore",
                    "returncode": restore_result.returncode,
                    "restore_duration_seconds": restore_duration,
                },
            )

        engine = _build_database_engine(endpoint, connect_timeout_seconds=10)
        target_session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        try:
            smoke = validate_recovery_smoke(
                target_session_factory,
                expected_revision=manifest_revision,
                api_key=api_key,
                session_token=session_token,
            )
        finally:
            engine.dispose()
        total_elapsed = round(time.monotonic() - started_at, 6)
        if not smoke["valid"]:
            section_errors = {
                name: smoke[name]["errors"]
                for name in ("database", "mfa", "worker", "api")
                if not smoke[name]["valid"]
            }
            raise BackupError(
                "post_restore_validation_failed",
                "Restored database failed required recovery smoke validation",
                exit_code=EXIT_VALIDATION_FAILED,
                details={
                    "failed_sections": sorted(section_errors),
                    "errors": section_errors,
                    "restore_duration_seconds": restore_duration,
                    "total_elapsed_seconds": total_elapsed,
                },
            )
        return {
            "status": "restored",
            "artifact_name": artifact.name,
            "target_env": target_env,
            "target_safety": {
                "mode": mode,
                "isolated_target_confirmed": True,
                "local_target": endpoint.is_local,
                "nonlocal_target_acknowledged": bool(allow_nonlocal_isolated),
                "neon_isolated_branch_acknowledged": bool(allow_neon_isolated_branch),
                "empty_target_verified": True,
                "source_target_identity_collision_check": "passed",
                "revalidated_before_restore": True,
                "configured_application_database_check": "passed",
            },
            "schema_compatibility": {
                "manifest_alembic_revision": manifest_revision,
                "current_application_head": current_head,
                "matches_current_application_head": schema_matches,
                "accepted_mismatch": bool(not schema_matches and accept_schema_mismatch),
                "migrations_applied": False,
            },
            "encryption": {
                "encrypted": encrypted_manifest,
                "key_id": manifest.get("encryption_key_id") if encrypted_manifest else None,
            },
            "restore_duration_seconds": restore_duration,
            "total_elapsed_seconds": total_elapsed,
            "validation": smoke,
            "production_recovery_verified": False,
        }
    finally:
        if decrypt_temp_dir is not None:
            shutil.rmtree(decrypt_temp_dir, ignore_errors=True)


def run_smoke_validation(
    *,
    target_env: str | None,
    mode: str | None,
    confirm_isolated_target: bool = False,
    allow_nonlocal_isolated: bool = False,
    allow_neon_isolated_branch: bool = False,
    expected_revision: str | None = None,
    smoke_api_key_env: str | None = None,
    smoke_session_token_env: str | None = None,
) -> dict[str, Any]:
    if not target_env:
        raise BackupError(
            "missing_target_configuration",
            "Smoke validation requires --target-env naming an environment variable",
            exit_code=EXIT_UNSAFE_TARGET,
        )
    raw_url = _target_url_from_env(target_env)
    endpoint = _authorize_target_endpoint(
        target_env=target_env,
        raw_url=raw_url,
        mode=mode,
        confirm_isolated_target=confirm_isolated_target,
        allow_nonlocal_isolated=allow_nonlocal_isolated,
        allow_neon_isolated_branch=allow_neon_isolated_branch,
    )
    api_key = _read_smoke_credential(smoke_api_key_env)
    session_token = _read_smoke_credential(smoke_session_token_env)
    _inspect_guarded_target(
        endpoint,
        manifest_source_identity_sha256=None,
        require_empty=False,
    )
    engine = _build_database_engine(endpoint, connect_timeout_seconds=10)
    target_session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    try:
        if expected_revision is None:
            smoke = validate_recovery_smoke(
                target_session_factory,
                api_key=api_key,
                session_token=session_token,
            )
        else:
            smoke = validate_recovery_smoke(
                target_session_factory,
                expected_revision=expected_revision,
                api_key=api_key,
                session_token=session_token,
            )
    finally:
        engine.dispose()
    if not smoke["valid"]:
        raise BackupError(
            "post_restore_validation_failed",
            "Target database failed required recovery smoke validation",
            exit_code=EXIT_VALIDATION_FAILED,
            details={
                "failed_sections": [
                    name
                    for name in ("database", "mfa", "worker", "api")
                    if not smoke[name]["valid"]
                ],
                "errors": {
                    name: smoke[name]["errors"]
                    for name in ("database", "mfa", "worker", "api")
                    if not smoke[name]["valid"]
                },
            },
        )
    return {
        "status": "validated",
        "target_env": target_env,
        "validation": smoke,
        "production_recovery_verified": False,
    }


def _manifest_from_bytes(
    raw: bytes, artifact_name: str
) -> tuple[dict[str, Any] | None, list[tuple[str, str]]]:
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, [("invalid_manifest_json", "Backup manifest is not valid JSON")]
    errors = _validate_manifest_dict(manifest)
    if isinstance(manifest, dict) and manifest.get("artifact_file_name") != artifact_name:
        errors.append(
            ("manifest_artifact_mismatch", "Backup manifest does not describe this artifact")
        )
    if errors:
        return None, errors
    return manifest, []


def _append_retention_audit(path: Path, records: list[dict[str, Any]]) -> None:
    if not records:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.parent.is_symlink():
            raise OSError("state directory symlink")
        payload = "".join(
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
            for record in records
        ).encode("utf-8")
        flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        descriptor = os.open(path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "ab") as handle:
                descriptor = -1
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if descriptor != -1:
                os.close(descriptor)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except OSError:
        raise BackupError(
            "retention_audit_failed",
            "Backup retention deletion audit record could not be written",
        ) from None


def _retention_key_ring(
    explicit: BackupKeyRing | None, settings: BackupSettings | None
) -> BackupKeyRing | None:
    if explicit is not None:
        return explicit
    if settings is not None:
        try:
            return settings.key_ring
        except BackupError:
            return None
    try:
        return BackupKeyRing.from_environment()
    except BackupError:
        return None


def run_retention(
    *,
    backup_dir: str | Path | None = None,
    apply: bool = False,
    keep_newest: int = 3,
    min_age_hours: float = 24.0,
    now: datetime | None = None,
    settings: BackupSettings | None = None,
    storage: BackupStorage | None = None,
    key_ring: BackupKeyRing | None = None,
) -> dict[str, Any]:
    """Report or apply conservative retention for OGNIVAR-generated backup pairs."""
    if not isinstance(keep_newest, int) or isinstance(keep_newest, bool) or keep_newest < 1:
        raise BackupError(
            "invalid_retention_policy", "keep_newest must be at least 1 to protect newest backup"
        )
    if (
        not isinstance(min_age_hours, (int, float))
        or isinstance(min_age_hours, bool)
        or not math.isfinite(min_age_hours)
        or min_age_hours < 0
    ):
        raise BackupError("invalid_retention_policy", "min_age_hours must be zero or greater")

    effective_settings = settings
    if storage is None:
        if effective_settings is not None:
            active_storage: BackupStorage = build_backup_storage(effective_settings)
        else:
            directory = Path(backup_dir if backup_dir is not None else "./backups")
            active_storage = LocalBackupStorage(directory)
    else:
        active_storage = storage
    if backup_dir is not None and isinstance(active_storage, LocalBackupStorage):
        if Path(backup_dir) != active_storage.directory:
            active_storage = LocalBackupStorage(Path(backup_dir))
    if isinstance(active_storage, LocalBackupStorage):
        directory = active_storage.directory
        if directory.is_symlink():
            raise BackupError(
                "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
            )
        if not directory.exists() or not directory.is_dir():
            raise BackupError(
                "backup_directory_unavailable",
                "Backup directory does not exist or is not a directory",
            )
        target_label = str(directory.resolve())
    else:
        if effective_settings is not None and effective_settings.storage_backend == "s3":
            prefix = effective_settings.s3_prefix.strip("/")
            target_label = (
                f"s3://{effective_settings.s3_bucket}/{prefix}"
                if prefix
                else f"s3://{effective_settings.s3_bucket}"
            )
        else:
            target_label = f"backend:{active_storage.backend_name}"
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    else:
        current_time = current_time.astimezone(UTC)
    effective_ring = _retention_key_ring(key_ring, effective_settings)
    report: dict[str, Any] = {
        "mode": "apply" if apply else "dry_run",
        "applied": False,
        "dry_run": not apply,
        "backup_directory": target_label,
        "storage_backend": active_storage.backend_name,
        "keep_newest": keep_newest,
        "min_age_hours": min_age_hours,
        "valid_backups": 0,
        "retained": [],
        "protected": [],
        "expired": [],
        "candidates": [],
        "deleted_artifacts": [],
        "deleted_manifests": [],
        "deletion_records": [],
        "audit_log_written": False,
        "preserved_recent": 0,
        "preserved_by_count": 0,
        "preserved_invalid": 0,
        "preserved_key_unavailable": 0,
        "preserved_unrelated": 0,
        "preserved_symlinks": 0,
        "errors": [],
    }
    try:
        entries: list[StorageEntry] = active_storage.list_entries()
    except BackupError:
        raise
    artifact_entries: dict[str, StorageEntry] = {}
    manifest_entries: dict[str, StorageEntry] = {}
    for entry in entries:
        if entry.is_symlink:
            report["preserved_symlinks"] += 1
            continue
        if not entry.is_regular_file:
            report["preserved_unrelated"] += 1
            continue
        if _ARTIFACT_RE.fullmatch(entry.name):
            artifact_entries[entry.name] = entry
        elif _MANIFEST_RE.fullmatch(entry.name):
            manifest_entries[entry.name] = entry
        else:
            report["preserved_unrelated"] += 1

    valid_records: list[dict[str, Any]] = []
    for artifact_name in sorted(artifact_entries):
        manifest_name = f"{artifact_name}.manifest.json"
        manifest_entry = manifest_entries.get(manifest_name)
        if manifest_entry is None:
            report["preserved_invalid"] += 1
            continue
        if manifest_entry.byte_size is not None and manifest_entry.byte_size > 65536:
            report["preserved_invalid"] += 1
            continue
        try:
            manifest_raw = active_storage.read_manifest_bytes(manifest_name)
        except BackupError as exc:
            if exc.code in _FATAL_BACKUP_STORAGE_CODES:
                raise
            report["preserved_invalid"] += 1
            continue
        manifest, manifest_errors = _manifest_from_bytes(manifest_raw, artifact_name)
        if manifest is None or manifest_errors:
            report["preserved_invalid"] += 1
            continue
        try:
            metadata = active_storage.artifact_metadata(artifact_name)
        except BackupError as exc:
            if exc.code in _FATAL_BACKUP_STORAGE_CODES:
                raise
            report["preserved_invalid"] += 1
            continue
        if (
            metadata["byte_size"] != manifest["artifact_byte_size"]
            or metadata["sha256"] != manifest["artifact_sha256"]
        ):
            report["preserved_invalid"] += 1
            continue
        encrypted = manifest["manifest_format_version"] == ENCRYPTED_MANIFEST_FORMAT_VERSION
        if encrypted:
            local_path = active_storage.local_artifact_path(artifact_name)
            if local_path is not None:
                try:
                    header_metadata = inspect_encrypted_header(local_path)
                except BackupError:
                    report["preserved_invalid"] += 1
                    continue
                if (
                    header_metadata["format"] != manifest.get("encryption_format")
                    or header_metadata["cipher"] != manifest.get("encryption_cipher")
                    or header_metadata["key_id"] != manifest.get("encryption_key_id")
                    or header_metadata["plaintext_size"]
                    != manifest.get("encrypted_plaintext_byte_size")
                    or header_metadata["plaintext_sha256"]
                    != manifest.get("encrypted_plaintext_sha256")
                ):
                    report["preserved_invalid"] += 1
                    continue
            key_id = manifest.get("encryption_key_id")
            key_available = bool(
                effective_ring is not None
                and isinstance(key_id, str)
                and effective_ring.key_for_id(key_id) is not None
            )
            if not key_available:
                report["preserved_invalid"] += 1
                report["preserved_key_unavailable"] += 1
                continue
        try:
            created_at = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
        except ValueError:
            report["preserved_invalid"] += 1
            continue
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        age_hours = (current_time - created_at).total_seconds() / 3600.0
        valid_records.append(
            {
                "artifact_name": artifact_name,
                "manifest_name": manifest_name,
                "created_at": created_at,
                "age_hours": age_hours,
                "artifact_sha256": manifest["artifact_sha256"],
                "artifact_byte_size": manifest["artifact_byte_size"],
                "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
                "encrypted": encrypted,
            }
        )
    valid_records.sort(key=lambda item: (item["created_at"], item["artifact_name"]), reverse=True)
    report["valid_backups"] = len(valid_records)
    expired_records: list[dict[str, Any]] = []
    for index, record in enumerate(valid_records):
        if index == 0:
            report["preserved_by_count"] += 1
            report["retained"].append(record["artifact_name"])
            report["protected"].append(
                {"artifact_name": record["artifact_name"], "reason": "newest_valid_backup"}
            )
            continue
        if index < keep_newest:
            report["preserved_by_count"] += 1
            report["retained"].append(record["artifact_name"])
            report["protected"].append(
                {"artifact_name": record["artifact_name"], "reason": "keep_newest_policy"}
            )
            continue
        if record["age_hours"] < 0 or record["age_hours"] < min_age_hours:
            report["preserved_recent"] += 1
            report["retained"].append(record["artifact_name"])
            report["protected"].append(
                {"artifact_name": record["artifact_name"], "reason": "minimum_age_policy"}
            )
            continue
        report["candidates"].append(record["artifact_name"])
        report["expired"].append(record["artifact_name"])
        expired_records.append(record)

    audit_path: Path | None = None
    if effective_settings is not None:
        if effective_settings.state_dir:
            state_dir = Path(effective_settings.state_dir)
        elif isinstance(active_storage, LocalBackupStorage):
            state_dir = active_storage.directory / ".ognivar-backup-state"
        else:
            state_dir = Path(effective_settings.effective_state_dir)
        audit_path = state_dir / "retention-audit.jsonl"

    if apply:
        for record in expired_records:
            artifact_name = record["artifact_name"]
            manifest_name = record["manifest_name"]
            try:
                still_valid = active_storage.verify_published(
                    artifact_name,
                    manifest_name,
                    expected_artifact_sha256=record["artifact_sha256"],
                    expected_artifact_byte_size=record["artifact_byte_size"],
                )
                current_manifest_raw = active_storage.read_manifest_bytes(manifest_name)
                current_manifest, current_manifest_errors = _manifest_from_bytes(
                    current_manifest_raw, artifact_name
                )
                current_metadata = active_storage.artifact_metadata(artifact_name)
            except BackupError as exc:
                report["errors"].append(
                    {
                        "code": exc.code,
                        "message": "Backup could not be revalidated before deletion",
                        "artifact_name": artifact_name,
                    }
                )
                report["retained"].append(artifact_name)
                report["protected"].append(
                    {"artifact_name": artifact_name, "reason": "revalidation_unavailable"}
                )
                if exc.code in _FATAL_BACKUP_STORAGE_CODES:
                    break
                continue
            except Exception as exc:  # noqa: BLE001
                report["errors"].append(
                    {
                        "code": "revalidation_unexpected_error",
                        "message": "Backup could not be revalidated before deletion",
                        "artifact_name": artifact_name,
                        "error_type": type(exc).__name__,
                    }
                )
                report["retained"].append(artifact_name)
                report["protected"].append(
                    {"artifact_name": artifact_name, "reason": "revalidation_unavailable"}
                )
                continue
            manifest_unchanged = (
                current_manifest is not None
                and not current_manifest_errors
                and hashlib.sha256(current_manifest_raw).hexdigest() == record["manifest_sha256"]
            )
            artifact_unchanged = (
                current_metadata["byte_size"] == record["artifact_byte_size"]
                and current_metadata["sha256"] == record["artifact_sha256"]
            )
            if not still_valid.get("valid") or not manifest_unchanged or not artifact_unchanged:
                report["errors"].append(
                    {
                        "code": "retention_object_changed",
                        "message": "Backup changed before deletion and was preserved",
                        "artifact_name": artifact_name,
                    }
                )
                report["retained"].append(artifact_name)
                report["protected"].append(
                    {"artifact_name": artifact_name, "reason": "changed_before_delete"}
                )
                continue
            deletion_record: dict[str, Any] = {
                "artifact_name": artifact_name,
                "manifest_name": manifest_name,
                "created_at": record["created_at"].isoformat(),
                "deleted_at": datetime.now(UTC).isoformat(),
                "artifact_sha256": record["artifact_sha256"],
                "artifact_byte_size": record["artifact_byte_size"],
                "storage_backend": active_storage.backend_name,
                "reason": "expired_by_retention_policy",
                "outcome": "pending",
            }
            try:
                active_storage.delete_object(artifact_name)
                report["deleted_artifacts"].append(artifact_name)
            except BackupError as exc:
                deletion_record["outcome"] = "failed"
                deletion_record["error_code"] = exc.code
                report["errors"].append(
                    {
                        "code": exc.code,
                        "message": "Could not delete backup artifact",
                        "artifact_name": artifact_name,
                    }
                )
                report["deletion_records"].append(deletion_record)
                if exc.code == "backup_storage_unavailable":
                    break
                continue
            try:
                active_storage.delete_object(manifest_name)
                report["deleted_manifests"].append(manifest_name)
                deletion_record["outcome"] = "deleted"
            except BackupError as exc:
                deletion_record["outcome"] = "partial"
                deletion_record["error_code"] = exc.code
                report["errors"].append(
                    {
                        "code": exc.code,
                        "message": "Could not delete backup manifest",
                        "artifact_name": artifact_name,
                    }
                )
                if exc.code == "backup_storage_unavailable":
                    report["deletion_records"].append(deletion_record)
                    break
            report["deletion_records"].append(deletion_record)
        if report["deletion_records"] and audit_path is not None:
            try:
                _append_retention_audit(audit_path, report["deletion_records"])
                report["audit_log_written"] = True
            except BackupError as exc:
                report["errors"].append({"code": exc.code, "message": exc.message})

    report["applied"] = bool(apply and report["deleted_artifacts"])
    if report["errors"]:
        raise BackupError(
            "retention_failed",
            "Backup retention completed with deletion errors",
            details=report,
        )
    return report


def _select_latest_eligible_backup(
    storage: BackupStorage, settings: BackupSettings, key_ring: BackupKeyRing | None
) -> str:
    entries = storage.list_entries()
    artifact_names: set[str] = set()
    manifest_names: set[str] = set()
    for entry in entries:
        if not entry.is_regular_file or entry.is_symlink:
            continue
        if _ARTIFACT_RE.fullmatch(entry.name):
            artifact_names.add(entry.name)
        elif _MANIFEST_RE.fullmatch(entry.name):
            manifest_names.add(entry.name)
    candidates: list[tuple[datetime, str]] = []
    effective_ring = key_ring
    if effective_ring is None:
        try:
            effective_ring = settings.key_ring
        except BackupError:
            effective_ring = None
    fatal_storage_codes = _FATAL_BACKUP_STORAGE_CODES
    for artifact_name in artifact_names:
        manifest_name = manifest_name_for(artifact_name)
        if manifest_name not in manifest_names:
            continue
        try:
            raw = storage.read_manifest_bytes(manifest_name)
        except BackupError as exc:
            if exc.code in fatal_storage_codes:
                raise
            continue
        manifest, errors = _manifest_from_bytes(raw, artifact_name)
        if manifest is None or errors:
            continue
        try:
            metadata = storage.artifact_metadata(artifact_name)
        except BackupError as exc:
            if exc.code in fatal_storage_codes:
                raise
            continue
        if (
            metadata["byte_size"] != manifest["artifact_byte_size"]
            or metadata["sha256"] != manifest["artifact_sha256"]
        ):
            continue
        if manifest["manifest_format_version"] == ENCRYPTED_MANIFEST_FORMAT_VERSION:
            key_id = manifest.get("encryption_key_id")
            if (
                effective_ring is None
                or not isinstance(key_id, str)
                or effective_ring.key_for_id(key_id) is None
            ):
                continue
        try:
            created_at = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
        except ValueError:
            continue
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        else:
            created_at = created_at.astimezone(UTC)
        candidates.append((created_at, artifact_name))
    if not candidates:
        raise BackupError(
            "no_eligible_backup",
            "No eligible verified backup was found in backup storage",
        )
    candidates.sort(reverse=True)
    return candidates[0][1]


def _write_report_file(report_path: str | Path, report: dict[str, Any]) -> None:
    target = Path(report_path)
    if target.is_symlink():
        raise BackupError(
            "rehearsal_report_write_failed", "Rehearsal report path must not be a symlink"
        )
    parent = target.parent
    if parent.is_symlink() or not parent.exists() or not parent.is_dir():
        raise BackupError(
            "rehearsal_report_write_failed",
            "Rehearsal report directory does not exist or is invalid",
        )
    payload = (
        json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("utf-8")
    temp = _create_private_temp(parent, target.name)
    try:
        with temp.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp, 0o600)
        except OSError:
            pass
        if target.exists() and target.is_dir():
            raise BackupError(
                "rehearsal_report_write_failed", "Rehearsal report path is a directory"
            )
        os.replace(temp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except BackupError:
        _unlink_quietly(temp)
        raise
    except OSError:
        _unlink_quietly(temp)
        raise BackupError(
            "rehearsal_report_write_failed", "Rehearsal report could not be written"
        ) from None


def rehearse_backup(
    *,
    artifact_path: str | Path | None = None,
    artifact_name: str | None = None,
    select_latest: bool = False,
    report_path: str | Path | None = None,
    target_env: str | None = None,
    mode: str | None = None,
    confirm_isolated_target: bool = False,
    allow_nonlocal_isolated: bool = False,
    allow_neon_isolated_branch: bool = False,
    accept_schema_mismatch: bool = False,
    timeout_seconds: float = 300.0,
    pg_restore_path: str | None = None,
    smoke_api_key_env: str | None = None,
    smoke_session_token_env: str | None = None,
    settings: BackupSettings | None = None,
    storage: BackupStorage | None = None,
    key_ring: BackupKeyRing | None = None,
) -> dict[str, Any]:
    """Run a guarded isolated recovery rehearsal and return a machine-readable readiness report."""
    started_at = time.monotonic()
    effective_settings = settings
    active_storage = storage
    temp_root: str | None = None
    selected_artifact: Path | None = None
    selected_name: str | None = artifact_name
    if artifact_path is not None:
        selected_artifact = Path(artifact_path)
        selected_name = selected_artifact.name
    report: dict[str, Any] = {
        "status": "failed",
        "final_status": "rehearsal_failed",
        "rehearsal_classification": "isolated_rehearsal_not_production_recovery",
        "production_recovery_performed": False,
        "production_recovery_verified": False,
        "target_scope": None,
        "backup_identifier": selected_name,
        "backup_creation_timestamp": None,
        "verification_result": {"valid": False, "checks": {}, "errors": []},
        "encryption_verification_result": {"required": None, "valid": False},
        "restore_result": {"status": "not_attempted"},
        "database_consistency_result": {"status": "not_attempted"},
        "app_recovery_checks": {"status": "not_attempted"},
        "total_recovery_duration_seconds": 0.0,
        "errors": [],
        "exit_code": EXIT_ERROR,
    }
    try:
        if effective_settings is not None:
            validate_backup_settings(effective_settings)
        effective_ring = _retention_key_ring(key_ring, effective_settings)
        if selected_artifact is None:
            if effective_settings is None and active_storage is None:
                effective_settings = load_backup_settings()
                validate_backup_settings(effective_settings)
                effective_ring = _retention_key_ring(key_ring, effective_settings)
            if active_storage is None:
                assert effective_settings is not None
                active_storage = build_backup_storage(effective_settings)
            if artifact_name is None:
                if not select_latest:
                    raise BackupError(
                        "missing_artifact_argument",
                        "Rehearsal requires an artifact, artifact name, or latest selection",
                    )
                assert effective_settings is not None
                artifact_name = _select_latest_eligible_backup(
                    active_storage, effective_settings, effective_ring
                )
                selected_name = artifact_name
                report["backup_identifier"] = artifact_name
            validate_object_name(artifact_name, manifest_allowed=False)
            manifest_name = manifest_name_for(artifact_name)
            local_path = active_storage.local_artifact_path(artifact_name)
            if local_path is not None and local_path.is_file():
                selected_artifact = local_path
            else:
                temp_root = tempfile.mkdtemp(prefix="ognivar-backup-rehearsal-")
                materialized = Path(temp_root)
                active_storage.download_manifest(manifest_name, materialized / manifest_name)
                active_storage.download_artifact(artifact_name, materialized / artifact_name)
                selected_artifact = materialized / artifact_name
            if selected_name is None:
                selected_name = artifact_name
        if selected_name is None:
            selected_name = selected_artifact.name
            report["backup_identifier"] = selected_name
        if effective_ring is None and key_ring is None:
            effective_ring = _retention_key_ring(None, effective_settings)
        manifest_path = _manifest_path_for(selected_artifact)
        manifest_preview, _preview_errors = _read_manifest_file(
            manifest_path, selected_artifact.name
        )
        if manifest_preview is not None:
            report["backup_creation_timestamp"] = manifest_preview.get("created_at")

        verification = verify_backup(
            selected_artifact,
            pg_restore_path=pg_restore_path,
            timeout_seconds=min(timeout_seconds, 120.0),
            key_ring=effective_ring,
        )
        report["verification_result"] = {
            "valid": verification["valid"],
            "checks": verification["checks"],
            "errors": verification["errors"],
            "metadata": verification.get("metadata"),
        }
        verification_metadata = verification.get("metadata") or {}
        if verification_metadata.get("created_at"):
            report["backup_creation_timestamp"] = verification_metadata["created_at"]
        encryption_info = verification.get("encryption") or {}
        encryption_valid = bool(
            verification["valid"]
            and verification["checks"].get("encryption_metadata_valid", False)
            and verification["checks"].get("encryption_key_available", False)
            and verification["checks"].get("encryption_authenticated", False)
            and verification["checks"].get("plaintext_checksum_matches", False)
        )
        if not encryption_info.get("required", False):
            encryption_valid = True
        report["encryption_verification_result"] = {
            "required": bool(encryption_info.get("required", False)),
            "valid": encryption_valid,
            "key_id": encryption_info.get("key_id"),
            "key_available": encryption_info.get("key_available"),
            "authenticated": encryption_info.get("authenticated"),
            "plaintext_checksum_matches": encryption_info.get("plaintext_checksum_matches"),
            "error_code": encryption_info.get("error_code"),
        }
        if not verification["valid"] or not encryption_valid:
            report["restore_result"] = {
                "status": "not_attempted",
                "reason": "verification_failed",
            }
            report["errors"].append(
                {
                    "code": "verification_failed",
                    "message": "Backup verification failed; isolated restore was not attempted",
                }
            )
            report["exit_code"] = EXIT_VERIFY_FAILED
            return report
        try:
            restore = restore_backup(
                artifact_path=selected_artifact,
                target_env=target_env,
                mode=mode,
                confirm_isolated_target=confirm_isolated_target,
                allow_nonlocal_isolated=allow_nonlocal_isolated,
                allow_neon_isolated_branch=allow_neon_isolated_branch,
                accept_schema_mismatch=accept_schema_mismatch,
                timeout_seconds=timeout_seconds,
                pg_restore_path=pg_restore_path,
                smoke_api_key_env=smoke_api_key_env,
                smoke_session_token_env=smoke_session_token_env,
                key_ring=effective_ring,
            )
        except BackupError as exc:
            report["restore_result"] = {
                "status": "failed",
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": exc.details,
                },
            }
            report["errors"].append({"code": exc.code, "message": exc.message})
            report["exit_code"] = exc.exit_code
            return report
        validation = restore["validation"]
        database_result = dict(validation["database"])
        database_result["status"] = "passed" if validation["database"]["valid"] else "failed"
        report["database_consistency_result"] = database_result
        app_checks = {
            "valid": all(validation[name]["valid"] for name in ("mfa", "worker", "api"))
            and validation["valid"],
            "sections": {name: validation[name] for name in ("mfa", "worker", "api")},
        }
        report["app_recovery_checks"] = app_checks
        report["restore_result"] = {
            "status": "restored",
            "target_env": restore["target_env"],
            "target_safety": restore["target_safety"],
            "schema_compatibility": restore["schema_compatibility"],
            "encryption": restore["encryption"],
            "restore_duration_seconds": restore["restore_duration_seconds"],
            "total_elapsed_seconds": restore["total_elapsed_seconds"],
            "validation_valid": validation["valid"],
        }
        local_target = bool(restore["target_safety"].get("local_target"))
        report["target_scope"] = (
            "local_isolated_target" if local_target else "nonlocal_isolated_target"
        )
        report["status"] = "passed" if report["app_recovery_checks"]["valid"] else "failed"
        report["final_status"] = (
            "rehearsal_passed" if report["status"] == "passed" else "rehearsal_failed"
        )
        if report["status"] == "passed":
            report["exit_code"] = EXIT_OK
        else:
            report["errors"].append(
                {
                    "code": "app_recovery_checks_failed",
                    "message": "App recovery checks did not all pass",
                }
            )
            report["exit_code"] = EXIT_VALIDATION_FAILED
        return report
    except BackupError as exc:
        report["errors"].append({"code": exc.code, "message": exc.message})
        report["exit_code"] = exc.exit_code
        return report
    finally:
        report["total_recovery_duration_seconds"] = round(time.monotonic() - started_at, 6)
        if temp_root is not None:
            shutil.rmtree(temp_root, ignore_errors=True)
        if report_path is not None:
            _write_report_file(report_path, report)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.backup",
        description=(
            "OGNIVAR Monitor operator backup, verification, restore, rehearsal, "
            "and retention tooling."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser(
        "create", help="create a verified PostgreSQL custom-format logical backup"
    )
    create_parser.add_argument(
        "--source-env",
        default=None,
        help=(
            "environment variable containing the source PostgreSQL URL "
            "(default: OGNIVAR_BACKUP_SOURCE_ENV from backup configuration)"
        ),
    )
    create_parser.add_argument(
        "--output-dir",
        default=None,
        help=(
            "operator-approved local backup destination directory "
            "(default: OGNIVAR_BACKUP_DIR from backup configuration or ./backups)"
        ),
    )
    create_parser.add_argument("--timeout-seconds", type=float, default=None)
    create_parser.add_argument("--pg-dump", default=None)
    create_parser.add_argument("--pg-restore", default=None)

    verify_parser = subparsers.add_parser(
        "verify", help="verify backup artifact integrity, encryption, and PostgreSQL readability"
    )
    verify_source = verify_parser.add_mutually_exclusive_group(required=True)
    verify_source.add_argument("--artifact", default=None)
    verify_source.add_argument(
        "--artifact-name",
        default=None,
        help="backup object name resolved through configured backup storage",
    )
    verify_parser.add_argument("--timeout-seconds", type=float, default=60.0)
    verify_parser.add_argument("--pg-restore", default=None)

    restore_parser = subparsers.add_parser(
        "restore", help="restore a verified backup into an explicitly isolated target database"
    )
    restore_source = restore_parser.add_mutually_exclusive_group(required=False)
    restore_source.add_argument("--artifact", default=None)
    restore_source.add_argument(
        "--artifact-name",
        default=None,
        help="backup object name resolved through configured backup storage",
    )
    restore_parser.add_argument("--target-env", default=None)
    restore_parser.add_argument("--mode", default=None)
    restore_parser.add_argument("--confirm-isolated-target", action="store_true")
    restore_parser.add_argument("--allow-nonlocal-isolated", action="store_true")
    restore_parser.add_argument("--allow-neon-isolated-branch", action="store_true")
    restore_parser.add_argument("--accept-schema-mismatch", action="store_true")
    restore_parser.add_argument("--timeout-seconds", type=float, default=300.0)
    restore_parser.add_argument("--pg-restore", default=None)
    restore_parser.add_argument("--smoke-api-key-env", default=None)
    restore_parser.add_argument("--smoke-session-token-env", default=None)

    rehearse_parser = subparsers.add_parser(
        "rehearse",
        help=(
            "run a guarded isolated recovery rehearsal and emit a readiness report "
            "(never performs production recovery)"
        ),
    )
    rehearse_source = rehearse_parser.add_mutually_exclusive_group(required=False)
    rehearse_source.add_argument("--artifact", default=None)
    rehearse_source.add_argument(
        "--artifact-name",
        default=None,
        help="backup object name resolved through configured backup storage",
    )
    rehearse_parser.add_argument(
        "--latest",
        action="store_true",
        help="select the newest eligible verified backup from configured storage",
    )
    rehearse_parser.add_argument("--report-file", default=None)
    rehearse_parser.add_argument("--target-env", default=None)
    rehearse_parser.add_argument("--mode", default=None)
    rehearse_parser.add_argument("--confirm-isolated-target", action="store_true")
    rehearse_parser.add_argument("--allow-nonlocal-isolated", action="store_true")
    rehearse_parser.add_argument("--allow-neon-isolated-branch", action="store_true")
    rehearse_parser.add_argument("--accept-schema-mismatch", action="store_true")
    rehearse_parser.add_argument("--timeout-seconds", type=float, default=300.0)
    rehearse_parser.add_argument("--pg-restore", default=None)
    rehearse_parser.add_argument("--smoke-api-key-env", default=None)
    rehearse_parser.add_argument("--smoke-session-token-env", default=None)

    smoke_parser = subparsers.add_parser(
        "smoke", help="run recovery smoke validation against an isolated restored database"
    )
    smoke_parser.add_argument("--target-env", default=None)
    smoke_parser.add_argument("--mode", default=None)
    smoke_parser.add_argument("--confirm-isolated-target", action="store_true")
    smoke_parser.add_argument("--allow-nonlocal-isolated", action="store_true")
    smoke_parser.add_argument("--allow-neon-isolated-branch", action="store_true")
    smoke_parser.add_argument("--expected-revision", default=None)
    smoke_parser.add_argument("--smoke-api-key-env", default=None)
    smoke_parser.add_argument("--smoke-session-token-env", default=None)

    retention_parser = subparsers.add_parser(
        "retention", help="report or apply conservative backup retention (dry-run default)"
    )
    retention_parser.add_argument("--backup-dir", default=None)
    retention_mode = retention_parser.add_mutually_exclusive_group(required=False)
    retention_mode.add_argument("--apply", action="store_true", default=None)
    retention_mode.add_argument("--dry-run", action="store_true", default=None)
    retention_parser.add_argument("--keep-newest", type=int, default=None)
    retention_parser.add_argument("--min-age-hours", type=float, default=None)
    return parser


def _emit(payload: dict[str, Any], stream: Any | None = None) -> None:
    target = stream or sys.stdout
    target.write(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    )


def _run_command(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.command == "create":
        settings = load_backup_settings()
        return EXIT_OK, create_backup(
            source_env=args.source_env or settings.source_env,
            output_dir=args.output_dir,
            timeout_seconds=(
                args.timeout_seconds
                if args.timeout_seconds is not None
                else settings.create_timeout_seconds
            ),
            pg_dump_path=args.pg_dump,
            pg_restore_path=args.pg_restore,
            settings=settings,
        )
    if args.command == "verify":
        settings = load_backup_settings()
        temp_root: str | None = None
        try:
            artifact = Path(args.artifact) if args.artifact else None
            if artifact is None:
                storage = build_backup_storage(settings)
                artifact_name = validate_object_name(args.artifact_name, manifest_allowed=False)
                local_path = storage.local_artifact_path(artifact_name)
                if local_path is not None:
                    artifact = local_path
                else:
                    temp_root = tempfile.mkdtemp(prefix="ognivar-backup-verify-")
                    materialized = Path(temp_root)
                    manifest_name = manifest_name_for(artifact_name)
                    storage.download_manifest(manifest_name, materialized / manifest_name)
                    storage.download_artifact(artifact_name, materialized / artifact_name)
                    artifact = materialized / artifact_name
            report = verify_backup(
                artifact,
                pg_restore_path=args.pg_restore,
                timeout_seconds=args.timeout_seconds,
                key_ring=settings.key_ring,
            )
            return (EXIT_OK if report["valid"] else EXIT_VERIFY_FAILED), report
        finally:
            if temp_root is not None:
                shutil.rmtree(temp_root, ignore_errors=True)
    if args.command == "restore":
        settings = load_backup_settings()
        temp_root: str | None = None
        try:
            if args.artifact:
                artifact_path: str | Path | None = Path(args.artifact)
            elif args.artifact_name:
                storage = build_backup_storage(settings)
                artifact_name = validate_object_name(args.artifact_name, manifest_allowed=False)
                local_path = storage.local_artifact_path(artifact_name)
                if local_path is not None:
                    artifact_path = local_path
                else:
                    temp_root = tempfile.mkdtemp(prefix="ognivar-backup-restore-")
                    materialized = Path(temp_root)
                    manifest_name = manifest_name_for(artifact_name)
                    storage.download_manifest(manifest_name, materialized / manifest_name)
                    storage.download_artifact(artifact_name, materialized / artifact_name)
                    artifact_path = materialized / artifact_name
            else:
                artifact_path = None
            return EXIT_OK, restore_backup(
                artifact_path=artifact_path,
                target_env=args.target_env,
                mode=args.mode,
                confirm_isolated_target=args.confirm_isolated_target,
                allow_nonlocal_isolated=args.allow_nonlocal_isolated,
                allow_neon_isolated_branch=args.allow_neon_isolated_branch,
                accept_schema_mismatch=args.accept_schema_mismatch,
                timeout_seconds=args.timeout_seconds,
                pg_restore_path=args.pg_restore,
                smoke_api_key_env=args.smoke_api_key_env,
                smoke_session_token_env=args.smoke_session_token_env,
                key_ring=settings.key_ring,
            )
        finally:
            if temp_root is not None:
                shutil.rmtree(temp_root, ignore_errors=True)
    if args.command == "rehearse":
        settings = load_backup_settings()
        report = rehearse_backup(
            artifact_path=args.artifact,
            artifact_name=args.artifact_name,
            select_latest=bool(
                args.latest or (args.artifact is None and args.artifact_name is None)
            ),
            report_path=args.report_file,
            target_env=args.target_env,
            mode=args.mode,
            confirm_isolated_target=args.confirm_isolated_target,
            allow_nonlocal_isolated=args.allow_nonlocal_isolated,
            allow_neon_isolated_branch=args.allow_neon_isolated_branch,
            accept_schema_mismatch=args.accept_schema_mismatch,
            timeout_seconds=args.timeout_seconds,
            pg_restore_path=args.pg_restore,
            smoke_api_key_env=args.smoke_api_key_env,
            smoke_session_token_env=args.smoke_session_token_env,
            settings=settings,
            key_ring=settings.key_ring,
        )
        return int(report.get("exit_code", EXIT_VALIDATION_FAILED)), report
    if args.command == "smoke":
        return EXIT_OK, run_smoke_validation(
            target_env=args.target_env,
            mode=args.mode,
            confirm_isolated_target=args.confirm_isolated_target,
            allow_nonlocal_isolated=args.allow_nonlocal_isolated,
            allow_neon_isolated_branch=args.allow_neon_isolated_branch,
            expected_revision=args.expected_revision,
            smoke_api_key_env=args.smoke_api_key_env,
            smoke_session_token_env=args.smoke_session_token_env,
        )
    if args.command == "retention":
        settings = load_backup_settings()
        if args.dry_run:
            apply = False
        elif args.apply:
            apply = True
        else:
            apply = settings.retention_apply
        if args.backup_dir and settings.storage_backend != "local":
            raise BackupError(
                "invalid_backup_configuration",
                "Explicit backup directory is only valid with local backup storage",
            )
        return EXIT_OK, run_retention(
            backup_dir=args.backup_dir,
            apply=apply,
            keep_newest=(
                args.keep_newest if args.keep_newest is not None else settings.retention_keep_newest
            ),
            min_age_hours=(
                args.min_age_hours
                if args.min_age_hours is not None
                else settings.retention_min_age_hours
            ),
            settings=settings,
        )
    raise BackupError("unknown_command", "Unknown backup command")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    previous_sigterm = None
    if os.name != "nt":

        def _handle_sigterm(_signum: int, _frame: Any) -> None:
            raise KeyboardInterrupt

        try:
            previous_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        except (ValueError, OSError):
            previous_sigterm = None
    output_stream = sys.stdout
    try:
        with contextlib.redirect_stdout(sys.stderr):
            exit_code, payload = _run_command(args)
        _emit(payload, output_stream)
        return exit_code
    except BackupError as exc:
        sys.stderr.write(
            json.dumps(exc.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        )
        return exc.exit_code
    except KeyboardInterrupt:
        error = BackupError(
            "interrupted",
            "Operation interrupted; incomplete temporary artifacts were cleaned up",
            exit_code=EXIT_INTERRUPTED,
        )
        sys.stderr.write(
            json.dumps(error.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        )
        return EXIT_INTERRUPTED
    except Exception as exc:  # noqa: BLE001 - never emit raw exception text that may contain secrets
        error = BackupError(
            "unexpected_error",
            "Backup operation failed unexpectedly",
            details={"error_type": type(exc).__name__},
        )
        sys.stderr.write(
            json.dumps(error.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            + "\n"
        )
        return EXIT_ERROR
    finally:
        if previous_sigterm is not None and os.name != "nt":
            try:
                signal.signal(signal.SIGTERM, previous_sigterm)
            except (ValueError, OSError):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
