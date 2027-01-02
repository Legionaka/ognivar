import ipaddress
import math
import os
import ssl
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

from app.release import APP_VERSION, load_release_metadata


def _default_ca_bundle_path() -> str:
    """Return Python's readable CA bundle path, or Psycopg's system fallback."""
    cafile = ssl.get_default_verify_paths().cafile
    if cafile and os.path.isfile(cafile) and os.access(cafile, os.R_OK):
        return cafile
    return "system"


def normalize_database_url(value: str) -> str:
    """Normalize PostgreSQL URLs for Psycopg 3 and harden Neon TLS settings."""
    url = make_url(value)
    if url.drivername in {"postgres", "postgresql"}:
        url = url.set(drivername="postgresql+psycopg")

    hostname = (url.host or "").lower()
    if hostname.endswith(".neon.tech"):
        query = {
            **url.query,
            "sslmode": "verify-full",
            "sslrootcert": _default_ca_bundle_path(),
            "channel_binding": "require",
        }
        url = url.set(query=query)

    return url.render_as_string(hide_password=False)


def is_neon_pooled_url(value: str) -> bool:
    """Return whether a connection URL targets Neon's PgBouncer endpoint."""
    hostname = (make_url(value).host or "").lower()
    return hostname.endswith(".neon.tech") and "-pooler." in hostname


def require_direct_migration_url(value: str) -> str:
    """Reject Neon pooler URLs for Alembic schema migrations."""
    if is_neon_pooled_url(value):
        raise ValueError("DATABASE_URL_UNPOOLED must use Neon's direct hostname without '-pooler'.")
    return value


@dataclass(frozen=True)
class Settings:
    app_name: str = "OGNIVAR Monitor API"
    app_env: str = "development"
    database_url: str = "sqlite:///./ognivar_monitor.db"
    database_url_unpooled: str = "sqlite:///./ognivar_monitor.db"
    database_pool_size: int = 5
    database_max_overflow: int = 0
    database_pool_timeout_seconds: float = 30.0
    database_pool_recycle_seconds: int = 1800
    database_connect_timeout_seconds: int = 10
    ognivar_bootstrap_key: str = ""
    bootstrap_enabled: bool = True
    ognivar_demo_enabled: bool = False
    ognivar_browser_setup_enabled: bool = False
    ognivar_cors_allow_origins: str = ""
    ognivar_frontend_dist_dir: str = "/app/frontend/dist"
    ognivar_rate_limit_hash_key: str = ""
    check_timeout_seconds: float = 8.0
    worker_poll_seconds: float = 2.0
    worker_lease_seconds: int = 90
    max_check_batch: int = 50
    ognivar_webhook_signing_key: str = ""
    ognivar_github_integration_key: str = ""
    webhook_timeout_seconds: float = 8.0
    ognivar_email_api_key: str = ""
    ognivar_email_from: str = ""
    email_timeout_seconds: float = 8.0
    ognivar_public_action_base_url: str = ""
    ognivar_identity_token_key: str = ""
    email_verification_token_minutes: int = 30
    password_reset_token_minutes: int = 30
    ognivar_mfa_encryption_key: str = ""
    ognivar_mfa_encryption_key_previous: str = ""
    mfa_challenge_minutes: int = 5
    mfa_challenge_retention_hours: int = 24
    mfa_pending_enrollment_retention_hours: int = 24
    mfa_maintenance_batch_size: int = 500
    telemetry_retention_days: int = 90
    trusted_proxy_hosts: str = "127.0.0.1,::1"
    metrics_enabled: bool = True
    metrics_allowed_hosts: str = "127.0.0.1,::1"
    metrics_token: str = ""
    worker_metrics_host: str = "127.0.0.1"
    worker_metrics_port: int = 0
    log_level: str = "INFO"
    shutdown_grace_seconds: int = 30
    readiness_timeout_seconds: int = 5
    schema_compatibility_check: bool = False
    app_version: str = APP_VERSION
    app_revision: str = "unavailable"
    build_timestamp: str = "unavailable"
    release_id: str = "unavailable"


def _env_bool(name: str, default: bool) -> bool:
    """Parse a strict environment boolean without silently accepting typos."""
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value")


def _positive_float(name: str, default: float, *, maximum: float) -> float:
    try:
        value = float(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(value) or not 0 < value <= maximum:
        raise ValueError(f"{name} must be greater than 0 and at most {maximum}")
    return value


def _bounded_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _telemetry_retention_days() -> int:
    return _bounded_int("TELEMETRY_RETENTION_DAYS", 90, minimum=7, maximum=365)


def _ip_network_list(name: str, default: str) -> str:
    raw_value = os.getenv(name, default)
    hosts = [item.strip() for item in raw_value.split(",") if item.strip()]
    if not hosts:
        raise ValueError(f"{name} must contain at least one IP or CIDR")
    if "*" in hosts:
        raise ValueError(f"{name} must not contain '*'")
    for host in hosts:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise ValueError(f"{name} entries must be valid IP addresses or CIDRs") from exc
        if network.prefixlen == 0:
            raise ValueError(f"{name} must not trust an entire address family")
    return ",".join(dict.fromkeys(hosts))


def _trusted_proxy_hosts() -> str:
    return _ip_network_list("OGNIVAR_TRUSTED_PROXY_HOSTS", "127.0.0.1,::1")


def _metrics_allowed_hosts() -> str:
    return _ip_network_list("OGNIVAR_METRICS_ALLOWED_HOSTS", "127.0.0.1,::1")


def _worker_metrics_host(*, metrics_token: str) -> str:
    raw_value = os.getenv("OGNIVAR_WORKER_METRICS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    try:
        address = ipaddress.ip_address(raw_value)
    except ValueError as exc:
        raise ValueError("OGNIVAR_WORKER_METRICS_HOST must be a valid IP address") from exc
    if address.is_unspecified and not metrics_token:
        raise ValueError(
            "OGNIVAR_WORKER_METRICS_HOST must not be an unspecified wildcard address "
            "unless OGNIVAR_METRICS_TOKEN is configured"
        )
    return str(address)


def _public_action_base_url(app_env: str) -> str:
    raw_value = os.getenv("OGNIVAR_PUBLIC_ACTION_BASE_URL", "").strip()
    if not raw_value:
        return ""
    if any(character.isspace() for character in raw_value):
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must not contain whitespace")
    parsed = urlsplit(raw_value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must be an absolute HTTP(S) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must not contain a query or fragment")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must contain a valid port") from exc
    if port is not None and port < 1:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must contain a valid port")
    if app_env.lower() in {"production", "prod"} and parsed.scheme != "https":
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL must use HTTPS in production")
    normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    if len(normalized) > 500:
        raise ValueError("OGNIVAR_PUBLIC_ACTION_BASE_URL is too long")
    return normalized


def _identity_token_key() -> str:
    return (
        os.getenv("OGNIVAR_IDENTITY_TOKEN_KEY")
        or os.getenv("OGNIVAR_RATE_LIMIT_HASH_KEY")
        or os.getenv("OGNIVAR_BOOTSTRAP_KEY", "")
    )


def _mfa_encryption_key(name: str) -> str:
    value = os.getenv(name, "")
    if not value:
        return ""
    if len(value) < 32:
        raise ValueError(f"{name} must be at least 32 characters long")
    if any(character.isspace() for character in value):
        raise ValueError(f"{name} must not contain whitespace")
    return value


def _normalized_database_setting(name: str, raw_value: str) -> str:
    try:
        return normalize_database_url(raw_value)
    except Exception:
        raise ValueError(f"{name} must be a valid database URL") from None


@lru_cache
def get_settings() -> Settings:
    """Load and validate process settings once, failing fast on unsafe values."""
    raw_database_url = os.getenv("DATABASE_URL") or "sqlite:///./ognivar_monitor.db"
    raw_database_url_unpooled = os.getenv("DATABASE_URL_UNPOOLED") or raw_database_url

    app_env = os.getenv("APP_ENV", "development")
    metrics_token = os.getenv("OGNIVAR_METRICS_TOKEN", "")
    log_level = os.getenv("OGNIVAR_LOG_LEVEL", "INFO").strip().upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValueError("OGNIVAR_LOG_LEVEL must be DEBUG, INFO, WARNING, ERROR, or CRITICAL")
    release = load_release_metadata()
    schema_check_default = app_env.lower() in {"production", "prod"}
    frontend_dist_dir = os.getenv("OGNIVAR_FRONTEND_DIST_DIR")
    if not frontend_dist_dir:
        frontend_dist_dir = "/app/frontend/dist"
        repository_dist_dir = Path(__file__).resolve().parents[1] / "frontend" / "dist"
        if not Path(frontend_dist_dir).is_dir() and repository_dist_dir.is_dir():
            frontend_dist_dir = str(repository_dist_dir)
    return Settings(
        app_name=os.getenv("APP_NAME", "OGNIVAR Monitor API"),
        app_env=app_env,
        database_url=_normalized_database_setting("DATABASE_URL", raw_database_url),
        database_url_unpooled=(
            _normalized_database_setting("DATABASE_URL_UNPOOLED", raw_database_url_unpooled)
            if raw_database_url_unpooled != raw_database_url
            else _normalized_database_setting("DATABASE_URL", raw_database_url)
        ),
        database_pool_size=_bounded_int("DATABASE_POOL_SIZE", 5, minimum=1, maximum=50),
        database_max_overflow=_bounded_int("DATABASE_MAX_OVERFLOW", 0, minimum=0, maximum=50),
        database_pool_timeout_seconds=_positive_float(
            "DATABASE_POOL_TIMEOUT_SECONDS", 30.0, maximum=120.0
        ),
        database_pool_recycle_seconds=_bounded_int(
            "DATABASE_POOL_RECYCLE_SECONDS", 1800, minimum=1, maximum=86400
        ),
        database_connect_timeout_seconds=_bounded_int(
            "DATABASE_CONNECT_TIMEOUT_SECONDS", 10, minimum=1, maximum=60
        ),
        ognivar_bootstrap_key=os.getenv("OGNIVAR_BOOTSTRAP_KEY", ""),
        bootstrap_enabled=_env_bool(
            "OGNIVAR_BOOTSTRAP_ENABLED", app_env.lower() not in {"production", "prod"}
        ),
        ognivar_demo_enabled=_env_bool("OGNIVAR_DEMO_ENABLED", False),
        ognivar_browser_setup_enabled=_env_bool("OGNIVAR_BROWSER_SETUP_ENABLED", False),
        ognivar_cors_allow_origins=os.getenv("OGNIVAR_CORS_ALLOW_ORIGINS", ""),
        ognivar_frontend_dist_dir=frontend_dist_dir,
        ognivar_rate_limit_hash_key=(
            os.getenv("OGNIVAR_RATE_LIMIT_HASH_KEY") or os.getenv("OGNIVAR_BOOTSTRAP_KEY", "")
        ),
        check_timeout_seconds=_positive_float("CHECK_TIMEOUT_SECONDS", 8.0, maximum=60.0),
        worker_poll_seconds=_positive_float("WORKER_POLL_SECONDS", 2.0, maximum=300.0),
        worker_lease_seconds=_bounded_int("WORKER_LEASE_SECONDS", 90, minimum=10, maximum=3600),
        max_check_batch=_bounded_int("MAX_CHECK_BATCH", 50, minimum=1, maximum=500),
        ognivar_webhook_signing_key=os.getenv("OGNIVAR_WEBHOOK_SIGNING_KEY", ""),
        ognivar_github_integration_key=os.getenv("OGNIVAR_GITHUB_INTEGRATION_KEY", ""),
        webhook_timeout_seconds=_positive_float("WEBHOOK_TIMEOUT_SECONDS", 8.0, maximum=60.0),
        ognivar_email_api_key=os.getenv("OGNIVAR_EMAIL_API_KEY", ""),
        ognivar_email_from=os.getenv("OGNIVAR_EMAIL_FROM", ""),
        email_timeout_seconds=_positive_float("EMAIL_TIMEOUT_SECONDS", 8.0, maximum=60.0),
        ognivar_public_action_base_url=_public_action_base_url(app_env),
        ognivar_identity_token_key=_identity_token_key(),
        email_verification_token_minutes=_bounded_int(
            "OGNIVAR_EMAIL_VERIFICATION_TOKEN_MINUTES", 30, minimum=5, maximum=1440
        ),
        password_reset_token_minutes=_bounded_int(
            "OGNIVAR_PASSWORD_RESET_TOKEN_MINUTES", 30, minimum=5, maximum=1440
        ),
        ognivar_mfa_encryption_key=_mfa_encryption_key("OGNIVAR_MFA_ENCRYPTION_KEY"),
        ognivar_mfa_encryption_key_previous=_mfa_encryption_key(
            "OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS"
        ),
        mfa_challenge_minutes=_bounded_int(
            "OGNIVAR_MFA_CHALLENGE_MINUTES", 5, minimum=1, maximum=30
        ),
        mfa_challenge_retention_hours=_bounded_int(
            "OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS", 24, minimum=1, maximum=720
        ),
        mfa_pending_enrollment_retention_hours=_bounded_int(
            "OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS", 24, minimum=1, maximum=720
        ),
        mfa_maintenance_batch_size=_bounded_int(
            "OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE", 500, minimum=1, maximum=5000
        ),
        telemetry_retention_days=_telemetry_retention_days(),
        trusted_proxy_hosts=_trusted_proxy_hosts(),
        metrics_enabled=_env_bool("OGNIVAR_METRICS_ENABLED", True),
        metrics_allowed_hosts=_metrics_allowed_hosts(),
        metrics_token=metrics_token,
        worker_metrics_host=_worker_metrics_host(metrics_token=metrics_token),
        worker_metrics_port=_bounded_int(
            "OGNIVAR_WORKER_METRICS_PORT", 0, minimum=0, maximum=65535
        ),
        log_level=log_level,
        shutdown_grace_seconds=_bounded_int(
            "OGNIVAR_SHUTDOWN_GRACE_SECONDS", 30, minimum=1, maximum=300
        ),
        readiness_timeout_seconds=_bounded_int(
            "OGNIVAR_READINESS_TIMEOUT_SECONDS", 5, minimum=1, maximum=30
        ),
        schema_compatibility_check=_env_bool(
            "OGNIVAR_SCHEMA_COMPATIBILITY_CHECK", schema_check_default
        ),
        app_version=release.app_version,
        app_revision=release.git_revision,
        build_timestamp=release.build_timestamp,
        release_id=release.release_id,
    )
