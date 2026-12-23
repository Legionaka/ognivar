import os
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Settings:
    app_name: str = "OGNIVAR Monitor API"
    app_env: str = "development"
    database_url: str = "sqlite:///./ognivar_monitor.db"
    ognivar_bootstrap_key: str = ""
    check_timeout_seconds: float = 8.0
    worker_poll_seconds: float = 2.0
    worker_lease_seconds: int = 90
    max_check_batch: int = 50
    ognivar_webhook_signing_key: str = ""
    ognivar_github_integration_key: str = ""
    webhook_timeout_seconds: float = 8.0


@lru_cache
def get_settings() -> Settings:
    """Load settings from the environment once per process."""
    return Settings(
        app_name=os.getenv("APP_NAME", "OGNIVAR Monitor API"),
        app_env=os.getenv("APP_ENV", "development"),
        database_url=os.getenv("DATABASE_URL", "sqlite:///./ognivar_monitor.db"),
        ognivar_bootstrap_key=os.getenv("OGNIVAR_BOOTSTRAP_KEY", ""),
        check_timeout_seconds=float(os.getenv("CHECK_TIMEOUT_SECONDS", "8")),
        worker_poll_seconds=float(os.getenv("WORKER_POLL_SECONDS", "2")),
        worker_lease_seconds=int(os.getenv("WORKER_LEASE_SECONDS", "90")),
        max_check_batch=int(os.getenv("MAX_CHECK_BATCH", "50")),
        ognivar_webhook_signing_key=os.getenv("OGNIVAR_WEBHOOK_SIGNING_KEY", ""),
        ognivar_github_integration_key=os.getenv("OGNIVAR_GITHUB_INTEGRATION_KEY", ""),
        webhook_timeout_seconds=float(os.getenv("WEBHOOK_TIMEOUT_SECONDS", "8")),
    )
