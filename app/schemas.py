import ipaddress
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ServiceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    url: str = Field(min_length=8, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    monitor_interval_seconds: int = Field(default=60, ge=30, le=3600)
    timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Service name cannot be blank")
        return cleaned

    @field_validator("url")
    @classmethod
    def validate_target_url(cls, value: str) -> str:
        parsed = urlsplit(value.strip())
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL must be an absolute HTTP or HTTPS address")
        if parsed.username or parsed.password:
            raise ValueError("URLs containing credentials are not allowed")
        host = parsed.hostname.lower().rstrip(".")
        is_local_hostname = host in {"localhost", "localhost.localdomain"}
        if is_local_hostname or host.endswith((".localhost", ".local")):
            raise ValueError("Local network targets are not allowed")
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and not address.is_global:
            raise ValueError("Private or non-routable IP targets are not allowed")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("URL contains an invalid port") from exc
        return value.strip()


class ServiceUpdate(BaseModel):
    monitor_enabled: bool


class ServiceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    url: str
    description: str | None
    monitor_interval_seconds: int
    timeout_seconds: float
    monitor_enabled: bool
    current_status: Literal["unknown", "up", "down"]
    last_checked_at: datetime | None
    last_latency_ms: float | None
    next_check_at: datetime
    created_at: datetime


class CheckOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_id: str
    status: Literal["up", "down"]
    status_code: int | None
    latency_ms: float | None
    error_message: str | None
    created_at: datetime


class JobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_id: str
    status: Literal["queued", "running", "completed", "failed"]
    attempt_count: int
    run_after: datetime
    last_error: str | None
    created_at: datetime
    completed_at: datetime | None
