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

from app.config import get_settings, is_neon_pooled_url, normalize_database_url
from app.recovery_validation import current_alembic_head, validate_recovery_smoke

TOOL_VERSION = "7.7.0"
MANIFEST_FORMAT_VERSION = 1
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VERIFY_FAILED = 2
EXIT_UNSAFE_TARGET = 3
EXIT_RESTORE_FAILED = 4
EXIT_VALIDATION_FAILED = 5
EXIT_INTERRUPTED = 130

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_ARTIFACT_RE = re.compile(r"^ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump$")
_MANIFEST_RE = re.compile(r"^(ognivar-backup-\d{8}T\d{6}Z-[0-9a-f]{12}\.dump)\.manifest\.json$")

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


class BackupError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        exit_code: int = EXIT_ERROR,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ToolExecutionError(BackupError):
    pass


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
    missing = sorted(_MANIFEST_KEYS - set(manifest))
    extra = sorted(set(manifest) - _MANIFEST_KEYS)
    if missing:
        errors.append(("manifest_missing_fields", "Backup manifest is missing required fields"))
    if extra:
        errors.append(("manifest_unknown_fields", "Backup manifest contains unsupported fields"))
    if manifest.get("manifest_format_version") != MANIFEST_FORMAT_VERSION:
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
) -> dict[str, Any]:
    """Verify artifact presence, manifest integrity, checksum, and archive readability."""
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
            checks["manifest_format_supported"] = (
                manifest.get("manifest_format_version") == MANIFEST_FORMAT_VERSION
            )
            checks["artifact_name_matches"] = manifest.get("artifact_file_name") == artifact.name
            report["metadata"] = {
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

    if checks["artifact_regular_file"] and checks["manifest_valid"] and pg_restore is not None:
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


def create_backup(
    *,
    source_env: str = "DATABASE_URL_UNPOOLED",
    output_dir: str | Path = "./backups",
    timeout_seconds: float = 300.0,
    pg_dump_path: str | None = None,
    pg_restore_path: str | None = None,
) -> dict[str, Any]:
    """Create a verified custom-format PostgreSQL logical backup in the destination directory."""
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
    directory = _prepare_output_directory(output_dir)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    artifact_name = f"ognivar-backup-{timestamp}-{secrets.token_hex(6)}.dump"
    artifact_path = directory / artifact_name
    manifest_path = _manifest_path_for(artifact_path)
    if (
        artifact_path.exists()
        or artifact_path.is_symlink()
        or manifest_path.exists()
        or manifest_path.is_symlink()
    ):
        raise BackupError("artifact_exists", "Generated backup name collided with an existing file")
    temp_artifact = _create_private_temp(directory, artifact_name)
    temp_manifest: Path | None = None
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
        artifact_size = temp_artifact.stat().st_size
        if artifact_size <= 0:
            raise BackupError("empty_backup_artifact", "pg_dump produced an empty archive")
        artifact_sha256 = _sha256_file(temp_artifact)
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
        manifest = {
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
        manifest_errors = _validate_manifest_dict(manifest)
        if manifest_errors:
            raise BackupError(
                "generated_manifest_invalid",
                "Generated backup manifest failed validation",
            )
        serialized_manifest = (
            json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        ).encode("utf-8")
        temp_manifest = _create_private_temp(directory, manifest_path.name)
        with temp_manifest.open("wb") as handle:
            handle.write(serialized_manifest)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_manifest, 0o600)
        except OSError:
            pass
        try:
            _atomic_publish(temp_artifact, artifact_path)
            published_artifact = True
            _atomic_publish(temp_manifest, manifest_path)
            published_manifest = True
            verification = verify_backup(
                artifact_path,
                pg_restore_path=pg_restore.path,
                timeout_seconds=min(timeout_seconds, 120.0),
            )
            if not verification["valid"]:
                raise BackupError(
                    "generated_artifact_verification_failed",
                    "Generated backup artifact failed final verification",
                    details={"verification_errors": verification["errors"]},
                )
            return {
                "status": "created",
                "artifact_name": artifact_name,
                "manifest_name": manifest_path.name,
                "artifact_byte_size": artifact_size,
                "artifact_sha256": artifact_sha256,
                "created_at": manifest["created_at"],
                "postgresql_server_version": inspection.server_version,
                "backup_client_version": pg_dump.version,
                "alembic_revision": inspection.alembic_revision,
                "application_revision": manifest["application_revision"],
                "verification": {
                    "valid": verification["valid"],
                    "checks": verification["checks"],
                },
                "integrity_only": True,
                "restore_rehearsed": False,
            }
        except BaseException:
            if published_manifest:
                _unlink_quietly(manifest_path)
            if published_artifact:
                _unlink_quietly(artifact_path)
            raise
    finally:
        _unlink_quietly(temp_artifact)
        if temp_manifest is not None:
            _unlink_quietly(temp_manifest)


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

    restore_started = time.monotonic()
    restore_result = _run_tool(
        [
            pg_restore.path,
            "--exit-on-error",
            "--single-transaction",
            "--no-owner",
            "--no-acl",
            "--no-password",
            f"--dbname={endpoint.database}",
            str(artifact.resolve()),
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
        "restore_duration_seconds": restore_duration,
        "total_elapsed_seconds": total_elapsed,
        "validation": smoke,
        "production_recovery_verified": False,
    }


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


def run_retention(
    *,
    backup_dir: str | Path = "./backups",
    apply: bool = False,
    keep_newest: int = 3,
    min_age_hours: float = 24.0,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Report or apply conservative local retention for OGNIVAR-generated backup pairs."""
    if not isinstance(keep_newest, int) or isinstance(keep_newest, bool) or keep_newest < 1:
        raise BackupError(
            "invalid_retention_policy", "keep_newest must be at least 1 to protect newest backup"
        )
    if not math.isfinite(min_age_hours) or min_age_hours < 0:
        raise BackupError("invalid_retention_policy", "min_age_hours must be zero or greater")
    directory = Path(backup_dir)
    if directory.is_symlink():
        raise BackupError(
            "backup_directory_symlink_rejected", "Backup directory must not be a symlink"
        )
    if not directory.exists() or not directory.is_dir():
        raise BackupError(
            "backup_directory_unavailable", "Backup directory does not exist or is not a directory"
        )
    root = directory.resolve()
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=UTC)
    else:
        current_time = current_time.astimezone(UTC)
    report: dict[str, Any] = {
        "mode": "apply" if apply else "dry_run",
        "applied": False,
        "dry_run": not apply,
        "backup_directory": str(root),
        "keep_newest": keep_newest,
        "min_age_hours": min_age_hours,
        "valid_backups": 0,
        "candidates": [],
        "deleted_artifacts": [],
        "deleted_manifests": [],
        "preserved_recent": 0,
        "preserved_by_count": 0,
        "preserved_invalid": 0,
        "preserved_unrelated": 0,
        "preserved_symlinks": 0,
        "errors": [],
    }
    artifact_entries: dict[str, Path] = {}
    manifest_entries: dict[str, Path] = {}
    try:
        entries = list(os.scandir(root))
    except OSError:
        raise BackupError(
            "backup_directory_unavailable", "Backup directory could not be read"
        ) from None
    for entry in entries:
        if entry.is_symlink():
            report["preserved_symlinks"] += 1
            continue
        if not entry.is_file():
            report["preserved_unrelated"] += 1
            continue
        if _ARTIFACT_RE.fullmatch(entry.name):
            artifact_entries[entry.name] = root / entry.name
        elif _MANIFEST_RE.fullmatch(entry.name):
            manifest_entries[entry.name] = root / entry.name
        else:
            report["preserved_unrelated"] += 1

    valid_records: list[dict[str, Any]] = []
    for artifact_name, artifact_path in sorted(artifact_entries.items()):
        manifest_name = f"{artifact_name}.manifest.json"
        manifest_path = root / manifest_name
        if manifest_path.is_symlink() or not manifest_path.is_file():
            report["preserved_invalid"] += 1
            continue
        manifest, manifest_errors = _read_manifest_file(manifest_path, artifact_name)
        if manifest is None or manifest_errors:
            report["preserved_invalid"] += 1
            continue
        try:
            if artifact_path.is_symlink() or not artifact_path.is_file():
                report["preserved_invalid"] += 1
                continue
            actual_size = artifact_path.stat().st_size
            actual_hash = _sha256_file(artifact_path)
        except OSError:
            report["preserved_invalid"] += 1
            continue
        if (
            actual_size != manifest["artifact_byte_size"]
            or actual_hash != manifest["artifact_sha256"]
        ):
            report["preserved_invalid"] += 1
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
                "artifact_path": artifact_path,
                "manifest_path": manifest_path,
                "created_at": created_at,
                "age_hours": age_hours,
            }
        )
    valid_records.sort(key=lambda item: (item["created_at"], item["artifact_name"]), reverse=True)
    report["valid_backups"] = len(valid_records)
    for index, record in enumerate(valid_records):
        if index == 0 or index < keep_newest:
            report["preserved_by_count"] += 1
            continue
        if record["age_hours"] < 0 or record["age_hours"] < min_age_hours:
            report["preserved_recent"] += 1
            continue
        report["candidates"].append(record["artifact_name"])
        if not apply:
            continue
        artifact_path = record["artifact_path"]
        manifest_path = record["manifest_path"]
        if (
            artifact_path.is_symlink()
            or manifest_path.is_symlink()
            or artifact_path.resolve().parent != root
            or manifest_path.resolve().parent != root
        ):
            report["preserved_symlinks"] += 1
            report["errors"].append(
                {"code": "retention_path_rejected", "message": "Retention refused an unsafe path"}
            )
            continue
        try:
            artifact_path.unlink()
            report["deleted_artifacts"].append(record["artifact_name"])
        except OSError:
            report["errors"].append(
                {"code": "retention_delete_failed", "message": "Could not delete backup artifact"}
            )
            continue
        try:
            manifest_path.unlink()
            report["deleted_manifests"].append(record["manifest_name"])
        except OSError:
            report["errors"].append(
                {"code": "retention_delete_failed", "message": "Could not delete backup manifest"}
            )
    report["applied"] = bool(apply and report["deleted_artifacts"])
    if report["errors"]:
        raise BackupError(
            "retention_failed",
            "Backup retention completed with deletion errors",
            details=report,
        )
    return report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.backup",
        description=(
            "OGNIVAR Monitor operator backup, verification, restore, and retention tooling."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser(
        "create", help="create a verified PostgreSQL custom-format logical backup"
    )
    create_parser.add_argument(
        "--source-env",
        default="DATABASE_URL_UNPOOLED",
        help=(
            "environment variable containing the source PostgreSQL URL "
            "(default: DATABASE_URL_UNPOOLED)"
        ),
    )
    create_parser.add_argument(
        "--output-dir",
        default="./backups",
        help="operator-approved backup destination directory (default: ./backups)",
    )
    create_parser.add_argument("--timeout-seconds", type=float, default=300.0)
    create_parser.add_argument("--pg-dump", default=None)
    create_parser.add_argument("--pg-restore", default=None)

    verify_parser = subparsers.add_parser(
        "verify", help="verify backup artifact integrity and PostgreSQL archive readability"
    )
    verify_parser.add_argument("--artifact", required=True)
    verify_parser.add_argument("--timeout-seconds", type=float, default=60.0)
    verify_parser.add_argument("--pg-restore", default=None)

    restore_parser = subparsers.add_parser(
        "restore", help="restore a verified backup into an explicitly isolated target database"
    )
    restore_parser.add_argument("--artifact", default=None)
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
        "retention", help="report or apply conservative local backup retention (dry-run default)"
    )
    retention_parser.add_argument("--backup-dir", default="./backups")
    retention_parser.add_argument("--apply", action="store_true")
    retention_parser.add_argument("--keep-newest", type=int, default=3)
    retention_parser.add_argument("--min-age-hours", type=float, default=24.0)
    return parser


def _emit(payload: dict[str, Any], stream: Any | None = None) -> None:
    target = stream or sys.stdout
    target.write(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    )


def _run_command(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.command == "create":
        return EXIT_OK, create_backup(
            source_env=args.source_env,
            output_dir=args.output_dir,
            timeout_seconds=args.timeout_seconds,
            pg_dump_path=args.pg_dump,
            pg_restore_path=args.pg_restore,
        )
    if args.command == "verify":
        report = verify_backup(
            args.artifact,
            pg_restore_path=args.pg_restore,
            timeout_seconds=args.timeout_seconds,
        )
        return (EXIT_OK if report["valid"] else EXIT_VERIFY_FAILED), report
    if args.command == "restore":
        return EXIT_OK, restore_backup(
            artifact_path=args.artifact,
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
        )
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
        return EXIT_OK, run_retention(
            backup_dir=args.backup_dir,
            apply=args.apply,
            keep_newest=args.keep_newest,
            min_age_hours=args.min_age_hours,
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
