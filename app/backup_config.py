"""Validated configuration for production backup infrastructure."""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from app.backup_common import BackupError
from app.backup_crypto import BackupKeyRing

BACKUP_BACKENDS = frozenset({"local", "s3"})
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_PREFIX_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


@dataclass(frozen=True)
class BackupSettings:
    storage_backend: str = "local"
    backup_dir: str = "./backups"
    s3_endpoint: str = ""
    s3_bucket: str = ""
    s3_region: str = "us-east-1"
    s3_prefix: str = "ognivar"
    s3_access_key: str = field(default="", repr=False)
    s3_secret_key: str = field(default="", repr=False)
    s3_session_token: str = field(default="", repr=False)
    s3_timeout_seconds: float = 60.0
    encryption_required: bool = False
    encryption_key: str = field(default="", repr=False)
    encryption_key_previous: str = field(default="", repr=False)
    schedule_enabled: bool = False
    schedule_interval_seconds: int = 86400
    source_env: str = "DATABASE_URL_UNPOOLED"
    create_timeout_seconds: float = 300.0
    retention_keep_newest: int = 3
    retention_min_age_hours: float = 24.0
    retention_apply: bool = False
    state_dir: str = ""
    alert_cooldown_seconds: int = 3600

    @property
    def key_ring(self) -> BackupKeyRing | None:
        return BackupKeyRing.from_values(self.encryption_key, self.encryption_key_previous)

    @property
    def effective_state_dir(self) -> Path:
        if self.state_dir:
            return Path(self.state_dir)
        if self.storage_backend == "local":
            return Path(self.backup_dir) / ".ognivar-backup-state"
        return Path("./backup-state")

    @property
    def state_file(self) -> Path:
        return self.effective_state_dir / "state.json"

    @property
    def run_ledger_file(self) -> Path:
        return self.effective_state_dir / "runs.jsonl"

    @property
    def retention_audit_file(self) -> Path:
        return self.effective_state_dir / "retention-audit.jsonl"

    @property
    def lock_file(self) -> Path:
        return self.effective_state_dir / "scheduler.lock"

    def without_secrets(self) -> dict[str, object]:
        return {
            "storage_backend": self.storage_backend,
            "backup_dir": self.backup_dir if self.storage_backend == "local" else None,
            "s3_configured": self.storage_backend == "s3",
            "encryption_configured": bool(self.encryption_key),
            "encryption_required": self.encryption_required,
            "schedule_enabled": self.schedule_enabled,
            "schedule_interval_seconds": self.schedule_interval_seconds,
            "retention_keep_newest": self.retention_keep_newest,
            "retention_min_age_hours": self.retention_min_age_hours,
            "retention_apply": self.retention_apply,
        }


def _strict_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise BackupError("invalid_backup_configuration", f"{name} must be a boolean value")


def _strict_float(
    name: str,
    default: float,
    *,
    minimum: float = 0.0,
    maximum: float | None = None,
    exclusive_minimum: bool = False,
) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError:
        raise BackupError("invalid_backup_configuration", f"{name} must be a number") from None
    if not math.isfinite(value):
        raise BackupError("invalid_backup_configuration", f"{name} must be finite")
    if exclusive_minimum and value <= minimum:
        raise BackupError("invalid_backup_configuration", f"{name} must be greater than {minimum}")
    if not exclusive_minimum and value < minimum:
        raise BackupError("invalid_backup_configuration", f"{name} must be at least {minimum}")
    if maximum is not None and value > maximum:
        raise BackupError("invalid_backup_configuration", f"{name} must be at most {maximum}")
    return value


def _strict_int(
    name: str,
    default: int,
    *,
    minimum: int,
    maximum: int,
) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise BackupError("invalid_backup_configuration", f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise BackupError(
            "invalid_backup_configuration",
            f"{name} must be between {minimum} and {maximum}",
        )
    return value


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_local_directory(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise BackupError("invalid_backup_configuration", "OGNIVAR_BACKUP_DIR must not be empty")
    if any(character in raw_value for character in ("\x00", "\n", "\r")):
        raise BackupError(
            "invalid_backup_configuration", "OGNIVAR_BACKUP_DIR contains invalid characters"
        )
    return raw_value.strip()


def _validate_s3_endpoint(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value:
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_ENDPOINT is required for the s3 storage backend",
        )
    if any(character.isspace() for character in raw_value):
        raise BackupError(
            "invalid_backup_configuration", "OGNIVAR_BACKUP_S3_ENDPOINT must not contain whitespace"
        )
    parsed = urlsplit(raw_value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_ENDPOINT must be an absolute HTTPS URL",
        )
    if parsed.username is not None or parsed.password is not None:
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_ENDPOINT must not contain credentials",
        )
    if parsed.query or parsed.fragment:
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_ENDPOINT must not contain a query or fragment",
        )
    try:
        port = parsed.port
    except ValueError:
        raise BackupError(
            "invalid_backup_configuration", "OGNIVAR_BACKUP_S3_ENDPOINT has an invalid port"
        ) from None
    if port is not None and port < 1:
        raise BackupError(
            "invalid_backup_configuration", "OGNIVAR_BACKUP_S3_ENDPOINT has an invalid port"
        )
    return raw_value.rstrip("/")


def _validate_s3_bucket(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value or not _BUCKET_RE.fullmatch(raw_value):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_BUCKET must be a valid S3-compatible bucket name",
        )
    if ".." in raw_value:
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_BUCKET must not contain consecutive dots",
        )
    return raw_value


def _validate_s3_region(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value or not _REGION_RE.fullmatch(raw_value):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_REGION must be a valid region identifier",
        )
    return raw_value


def _validate_s3_prefix(raw_value: str) -> str:
    if not isinstance(raw_value, str):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_PREFIX must be a string",
        )
    normalized = raw_value.strip().strip("/")
    if not normalized:
        return ""
    segments = normalized.split("/")
    for segment in segments:
        if segment in {".", ".."} or not _PREFIX_SEGMENT_RE.fullmatch(segment):
            raise BackupError(
                "invalid_backup_configuration",
                "OGNIVAR_BACKUP_S3_PREFIX contains an unsafe path segment",
            )
    return "/".join(segments)


def _validate_source_env(raw_value: str) -> str:
    if not isinstance(raw_value, str) or not raw_value or not _ENV_NAME_RE.fullmatch(raw_value):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_SOURCE_ENV must be an environment variable name",
        )
    return raw_value


def validate_backup_settings(settings: BackupSettings) -> BackupSettings:
    if not isinstance(settings.storage_backend, str) or settings.storage_backend not in (
        BACKUP_BACKENDS
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_STORAGE_BACKEND must be one of: local, s3",
        )
    _validate_local_directory(settings.backup_dir)
    _validate_source_env(settings.source_env)
    if settings.storage_backend == "s3":
        _validate_s3_endpoint(settings.s3_endpoint)
        _validate_s3_bucket(settings.s3_bucket)
        _validate_s3_region(settings.s3_region)
        _validate_s3_prefix(settings.s3_prefix)
        credential_values = (
            settings.s3_access_key,
            settings.s3_secret_key,
            settings.s3_session_token,
        )
        if not isinstance(settings.s3_access_key, str) or not isinstance(
            settings.s3_secret_key, str
        ):
            raise BackupError(
                "invalid_backup_configuration",
                "S3 access key and secret key are required for the s3 storage backend",
            )
        if not settings.s3_access_key or not settings.s3_secret_key:
            raise BackupError(
                "invalid_backup_configuration",
                "S3 access key and secret key are required for the s3 storage backend",
            )
        if any(
            not isinstance(value, str)
            or any(character in value for character in ("\x00", "\n", "\r"))
            for value in credential_values
        ):
            raise BackupError(
                "invalid_backup_configuration",
                "S3 credentials contain invalid characters",
            )
        if not isinstance(settings.encryption_key, str) or not settings.encryption_key:
            raise BackupError(
                "backup_encryption_required_for_object_storage",
                "Backup encryption is required before uploading to object storage",
            )
    key_ring = settings.key_ring
    if settings.encryption_required and key_ring is None:
        raise BackupError(
            "backup_encryption_key_missing",
            "OGNIVAR_BACKUP_ENCRYPTION_KEY is required when backup encryption is required",
        )
    if not _is_integer(settings.schedule_interval_seconds) or not (
        1 <= settings.schedule_interval_seconds <= 604800
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "Backup schedule interval must be between 1 and 604800 seconds",
        )
    if not _is_integer(settings.retention_keep_newest) or not (
        1 <= settings.retention_keep_newest <= 1000
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "Backup retention keep_newest must be between 1 and 1000",
        )
    if (
        not _is_number(settings.retention_min_age_hours)
        or not math.isfinite(settings.retention_min_age_hours)
        or not 0 <= settings.retention_min_age_hours <= 87600
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "Backup retention min_age_hours must be between 0 and 87600",
        )
    if (
        not _is_number(settings.s3_timeout_seconds)
        or not math.isfinite(settings.s3_timeout_seconds)
        or not 0 < settings.s3_timeout_seconds <= 600
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS must be greater than 0 and at most 600",
        )
    if (
        not _is_number(settings.create_timeout_seconds)
        or not math.isfinite(settings.create_timeout_seconds)
        or not 0 < settings.create_timeout_seconds <= 3600
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "OGNIVAR_BACKUP_TIMEOUT_SECONDS must be greater than 0 and at most 3600",
        )
    if not _is_integer(settings.alert_cooldown_seconds) or not (
        0 <= settings.alert_cooldown_seconds <= 86400
    ):
        raise BackupError(
            "invalid_backup_configuration",
            "Backup alert cooldown must be between 0 and 86400 seconds",
        )
    if not isinstance(settings.state_dir, str) or any(
        character in settings.state_dir for character in ("\x00", "\n", "\r")
    ):
        raise BackupError(
            "invalid_backup_configuration", "OGNIVAR_BACKUP_STATE_DIR contains invalid characters"
        )
    return settings


def load_backup_settings() -> BackupSettings:
    """Load and validate backup configuration, failing closed without echoing secrets."""
    settings = BackupSettings(
        storage_backend=os.getenv("OGNIVAR_BACKUP_STORAGE_BACKEND", "local").strip().lower(),
        backup_dir=os.getenv("OGNIVAR_BACKUP_DIR", "./backups"),
        s3_endpoint=os.getenv("OGNIVAR_BACKUP_S3_ENDPOINT", ""),
        s3_bucket=os.getenv("OGNIVAR_BACKUP_S3_BUCKET", ""),
        s3_region=os.getenv("OGNIVAR_BACKUP_S3_REGION", "us-east-1"),
        s3_prefix=os.getenv("OGNIVAR_BACKUP_S3_PREFIX", "ognivar"),
        s3_access_key=os.getenv("OGNIVAR_BACKUP_S3_ACCESS_KEY", ""),
        s3_secret_key=os.getenv("OGNIVAR_BACKUP_S3_SECRET_KEY", ""),
        s3_session_token=os.getenv("OGNIVAR_BACKUP_S3_SESSION_TOKEN", ""),
        s3_timeout_seconds=_strict_float(
            "OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS",
            60.0,
            minimum=0.0,
            maximum=600.0,
            exclusive_minimum=True,
        ),
        encryption_required=_strict_bool("OGNIVAR_BACKUP_ENCRYPTION_REQUIRED", False),
        encryption_key=os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY", ""),
        encryption_key_previous=os.getenv("OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS", ""),
        schedule_enabled=_strict_bool("OGNIVAR_BACKUP_SCHEDULE_ENABLED", False),
        schedule_interval_seconds=_strict_int(
            "OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES", 1440, minimum=1, maximum=10080
        )
        * 60,
        source_env=_validate_source_env(
            os.getenv("OGNIVAR_BACKUP_SOURCE_ENV", "DATABASE_URL_UNPOOLED")
        ),
        create_timeout_seconds=_strict_float(
            "OGNIVAR_BACKUP_TIMEOUT_SECONDS",
            300.0,
            minimum=0.0,
            maximum=3600.0,
            exclusive_minimum=True,
        ),
        retention_keep_newest=_strict_int(
            "OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST", 3, minimum=1, maximum=1000
        ),
        retention_min_age_hours=_strict_float(
            "OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS", 24.0, minimum=0.0, maximum=87600.0
        ),
        retention_apply=_strict_bool("OGNIVAR_BACKUP_RETENTION_APPLY", False),
        state_dir=os.getenv("OGNIVAR_BACKUP_STATE_DIR", ""),
        alert_cooldown_seconds=_strict_int(
            "OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS", 3600, minimum=0, maximum=86400
        ),
    )
    return validate_backup_settings(settings)
