import os
import ssl
from dataclasses import dataclass
from functools import lru_cache

from sqlalchemy.engine import make_url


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
    ognivar_bootstrap_key: str = ""
    bootstrap_enabled: bool = True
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
    telemetry_retention_days: int = 90
    trusted_proxy_hosts: str = "127.0.0.1,::1"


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


def _telemetry_retention_days() -> int:
    value = int(os.getenv("TELEMETRY_RETENTION_DAYS", "90"))
    if not 7 <= value <= 365:
        raise ValueError("TELEMETRY_RETENTION_DAYS must be between 7 and 365")
    return value


@lru_cache
def get_settings() -> Settings:
    """Load settings from the environment once per process."""
    raw_database_url = os.getenv("DATABASE_URL") or "sqlite:///./ognivar_monitor.db"
    raw_database_url_unpooled = os.getenv("DATABASE_URL_UNPOOLED") or raw_database_url

    app_env = os.getenv("APP_ENV", "development")
    return Settings(
        app_name=os.getenv("APP_NAME", "OGNIVAR Monitor API"),
        app_env=app_env,
        database_url=normalize_database_url(raw_database_url),
        database_url_unpooled=normalize_database_url(raw_database_url_unpooled),
        ognivar_bootstrap_key=os.getenv("OGNIVAR_BOOTSTRAP_KEY", ""),
        bootstrap_enabled=_env_bool(
            "OGNIVAR_BOOTSTRAP_ENABLED", app_env.lower() not in {"production", "prod"}
        ),
        ognivar_rate_limit_hash_key=(
            os.getenv("OGNIVAR_RATE_LIMIT_HASH_KEY") or os.getenv("OGNIVAR_BOOTSTRAP_KEY", "")
        ),
        check_timeout_seconds=float(os.getenv("CHECK_TIMEOUT_SECONDS", "8")),
        worker_poll_seconds=float(os.getenv("WORKER_POLL_SECONDS", "2")),
        worker_lease_seconds=int(os.getenv("WORKER_LEASE_SECONDS", "90")),
        max_check_batch=int(os.getenv("MAX_CHECK_BATCH", "50")),
        ognivar_webhook_signing_key=os.getenv("OGNIVAR_WEBHOOK_SIGNING_KEY", ""),
        ognivar_github_integration_key=os.getenv("OGNIVAR_GITHUB_INTEGRATION_KEY", ""),
        webhook_timeout_seconds=float(os.getenv("WEBHOOK_TIMEOUT_SECONDS", "8")),
        ognivar_email_api_key=os.getenv("OGNIVAR_EMAIL_API_KEY", ""),
        ognivar_email_from=os.getenv("OGNIVAR_EMAIL_FROM", ""),
        email_timeout_seconds=float(os.getenv("EMAIL_TIMEOUT_SECONDS", "8")),
        telemetry_retention_days=_telemetry_retention_days(),
        trusted_proxy_hosts=os.getenv("OGNIVAR_TRUSTED_PROXY_HOSTS", "127.0.0.1,::1"),
    )
