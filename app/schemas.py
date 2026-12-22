from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.ssrf import parse_monitor_url

APIKeyScope = Literal["monitor:read", "monitor:write", "keys:manage"]


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(
        min_length=2,
        max_length=63,
        pattern=r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$",
    )

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Organization name cannot be blank")
        return cleaned


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    slug: str
    created_at: datetime


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: list[APIKeyScope] | None = None

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("API key name cannot be blank")
        return cleaned

    @field_validator("scopes")
    @classmethod
    def unique_scopes(cls, value: list[APIKeyScope] | None) -> list[APIKeyScope] | None:
        if value is not None and (not value or len(value) != len(set(value))):
            raise ValueError("Scopes must be non-empty and unique")
        return value


class APIKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    key_prefix: str
    scopes: list[APIKeyScope]
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class APIKeyIssuedOut(BaseModel):
    id: str
    name: str
    key_prefix: str
    scopes: list[APIKeyScope]
    key: str
    created_at: datetime


class OrganizationProvisionedOut(BaseModel):
    organization: OrganizationOut
    api_key: APIKeyIssuedOut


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
        parse_monitor_url(value)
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
