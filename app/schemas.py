import math
import re
from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StrictStr,
    field_validator,
    model_validator,
)

from app.ssrf import parse_monitor_url, parse_webhook_url

APIKeyScope = Literal[
    "monitor:read",
    "monitor:write",
    "keys:manage",
    "notifications:read",
    "notifications:manage",
    "deployments:read",
    "deployments:manage",
    "telemetry:read",
    "telemetry:write",
    "slos:read",
    "slos:write",
    "oncall:read",
    "oncall:manage",
]
OrganizationRole = Literal["owner", "admin", "member", "viewer"]
SLOIndicatorType = Literal["availability", "latency"]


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


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: EmailStr
    display_name: str
    avatar_data_url: str | None = None
    is_demo: bool = False
    email_verified: bool
    email_verified_at: datetime | None
    created_at: datetime


class BootstrapOwnerCreate(BaseModel):
    organization_slug: str = Field(min_length=2, max_length=63)
    email: EmailStr
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=32)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Display name cannot be blank")
        return cleaned


class LoginRequest(BaseModel):
    organization_slug: str = Field(min_length=2, max_length=63)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class IdentityActionOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detail: str


class EmailVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EmailVerificationConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=256)


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class PasswordResetConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=256)
    password: str = Field(min_length=12, max_length=128)


class AuthSessionOut(BaseModel):
    token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_at: datetime
    user: UserOut
    organization: OrganizationOut
    role: OrganizationRole


class CurrentIdentityOut(BaseModel):
    user: UserOut
    organization: OrganizationOut
    role: OrganizationRole
    session_expires_at: datetime


class InvitationCreate(BaseModel):
    email: EmailStr
    role: OrganizationRole

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class InvitationIssuedOut(BaseModel):
    id: str
    email: EmailStr
    role: OrganizationRole
    token: str
    expires_at: datetime


class InvitationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: EmailStr
    role: OrganizationRole
    created_at: datetime
    expires_at: datetime


class InvitationAccept(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    password: str = Field(min_length=12, max_length=128)
    display_name: str | None = Field(default=None, min_length=2, max_length=120)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=32)

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Display name cannot be blank")
        return cleaned


class MFAChallengeOut(BaseModel):
    mfa_required: Literal[True] = True
    challenge_token: str
    expires_at: datetime
    methods: list[Literal["totp", "recovery_code"]] = Field(
        default_factory=lambda: ["totp", "recovery_code"]
    )


class MFAVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_token: str = Field(min_length=20, max_length=256)
    code: str = Field(min_length=6, max_length=32)


class MFACodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


class MFAEnrollmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)


class MFAEnrollmentOut(BaseModel):
    secret: str
    otpauth_uri: str
    algorithm: Literal["SHA1"] = "SHA1"
    digits: Literal[6] = 6
    period_seconds: Literal[30] = 30


class MFARecoveryCodesOut(BaseModel):
    mfa_enabled: Literal[True] = True
    enabled_at: datetime
    recovery_codes: list[str]
    remaining_recovery_codes: int


class MFAStatusOut(BaseModel):
    enabled: bool
    enabled_at: datetime | None
    pending_enrollment: bool
    recovery_codes_remaining: int


class MFARecoveryCodeRegenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


class MFADisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=32)


class MembershipRoleUpdate(BaseModel):
    role: OrganizationRole


class MembershipOut(BaseModel):
    id: str
    user: UserOut
    role: OrganizationRole
    created_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    actor_user_id: str | None
    actor_api_key_id: str | None
    action: str
    target_type: str
    target_id: str | None
    details: dict
    created_at: datetime


class ServiceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    url: str = Field(min_length=8, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    monitor_interval_seconds: int = Field(default=60, ge=30, le=3600)
    timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    failure_threshold: int = Field(default=2, ge=1, le=10)
    recovery_threshold: int = Field(default=2, ge=1, le=10)
    flapping_detection_enabled: bool = True
    flapping_window_seconds: int = Field(default=600, ge=60, le=3600)
    flapping_transition_threshold: int = Field(default=4, ge=2, le=20)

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
    model_config = ConfigDict(extra="forbid")

    monitor_enabled: bool | None = None
    failure_threshold: int | None = Field(default=None, ge=1, le=10)
    recovery_threshold: int | None = Field(default=None, ge=1, le=10)
    flapping_detection_enabled: bool | None = None
    flapping_window_seconds: int | None = Field(default=None, ge=60, le=3600)
    flapping_transition_threshold: int | None = Field(default=None, ge=2, le=20)

    @model_validator(mode="after")
    def require_update_fields(self):
        if not self.model_fields_set:
            raise ValueError("At least one service setting must be provided")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("Service settings cannot be null")
        return self


class ServiceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    url: str
    description: str | None
    monitor_interval_seconds: int
    timeout_seconds: float
    monitor_enabled: bool
    failure_threshold: int
    recovery_threshold: int
    consecutive_failure_count: int
    consecutive_success_count: int
    flapping_detection_enabled: bool
    flapping_window_seconds: int
    flapping_transition_threshold: int
    is_flapping: bool
    flapping_since: datetime | None
    current_status: Literal["unknown", "up", "down"]
    last_checked_at: datetime | None
    last_latency_ms: float | None
    next_check_at: datetime
    created_at: datetime


class ServiceLevelObjectiveCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr = Field(min_length=1, max_length=120)
    description: StrictStr | None = Field(default=None, max_length=2000)
    indicator_type: SLOIndicatorType
    target_percentage: Decimal = Field(
        gt=Decimal("0"), lt=Decimal("100"), max_digits=7, decimal_places=5
    )
    window_days: Literal[7, 30, 90]
    latency_threshold_ms: int | None = Field(default=None, gt=0, strict=True)
    is_enabled: bool = Field(default=True, strict=True)

    @field_validator("target_percentage", mode="before")
    @classmethod
    def parse_target_percentage(cls, value: object) -> Decimal:
        if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
            raise ValueError("Target percentage must be a JSON number")
        return Decimal(str(value))

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("SLO name cannot be blank")
        return cleaned

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_indicator_threshold(self):
        if self.indicator_type == "availability" and self.latency_threshold_ms is not None:
            raise ValueError("Availability objectives cannot specify a latency threshold")
        if self.indicator_type == "latency" and self.latency_threshold_ms is None:
            raise ValueError("Latency objectives require a positive latency threshold")
        return self


class ServiceLevelObjectiveUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr | None = Field(default=None, min_length=1, max_length=120)
    description: StrictStr | None = Field(default=None, max_length=2000)
    indicator_type: SLOIndicatorType | None = None
    target_percentage: Decimal | None = Field(
        default=None, gt=Decimal("0"), lt=Decimal("100"), max_digits=7, decimal_places=5
    )
    window_days: Literal[7, 30, 90] | None = None
    latency_threshold_ms: int | None = Field(default=None, gt=0, strict=True)
    is_enabled: bool | None = Field(default=None, strict=True)

    @field_validator("target_percentage", mode="before")
    @classmethod
    def parse_target_percentage(cls, value: object) -> Decimal | None:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
            raise ValueError("Target percentage must be a JSON number")
        return Decimal(str(value))

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("SLO name cannot be blank")
        return cleaned

    @field_validator("description")
    @classmethod
    def clean_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_indicator_threshold(self):
        if not self.model_fields_set:
            raise ValueError("An SLO update must include at least one field")
        non_nullable_fields = {
            "name",
            "indicator_type",
            "target_percentage",
            "window_days",
            "is_enabled",
        }
        if any(
            field in self.model_fields_set and getattr(self, field) is None
            for field in non_nullable_fields
        ):
            raise ValueError("Non-nullable SLO fields cannot be cleared")
        if (
            "latency_threshold_ms" in self.model_fields_set
            and "indicator_type" not in self.model_fields_set
        ):
            raise ValueError("Changing the latency threshold requires an explicit indicator type")
        if self.indicator_type is not None:
            if "latency_threshold_ms" not in self.model_fields_set:
                raise ValueError("Setting an indicator requires an explicit latency threshold")
            if self.indicator_type == "availability" and self.latency_threshold_ms is not None:
                raise ValueError("Availability objectives cannot specify a latency threshold")
            if self.indicator_type == "latency" and self.latency_threshold_ms is None:
                raise ValueError("Latency objectives require a positive latency threshold")
        elif "latency_threshold_ms" in self.model_fields_set and self.latency_threshold_ms is None:
            raise ValueError("Only availability objectives may clear the latency threshold")
        return self


class ServiceLevelObjectiveOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid", strict=True)

    id: str
    service_id: str
    name: str
    description: str | None
    indicator_type: SLOIndicatorType
    target_percentage: Decimal
    window_days: Literal[7, 30, 90]
    latency_threshold_ms: int | None
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


SLOAlertSeverity = Literal["warning", "critical"]


def _parse_burn_rate_threshold(value: object) -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError("Burn-rate thresholds must be JSON numbers")
    return Decimal(str(value))


class SLOAlertPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr = Field(min_length=1, max_length=120)
    severity: SLOAlertSeverity
    short_window_seconds: int = Field(gt=0, le=7_776_000, strict=True)
    long_window_seconds: int = Field(gt=0, le=7_776_000, strict=True)
    short_burn_rate_threshold: Decimal = Field(gt=Decimal("0"), max_digits=9, decimal_places=4)
    long_burn_rate_threshold: Decimal = Field(gt=Decimal("0"), max_digits=9, decimal_places=4)
    is_enabled: bool = Field(default=True, strict=True)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Alert policy name cannot be blank")
        return cleaned

    @field_validator("short_burn_rate_threshold", "long_burn_rate_threshold", mode="before")
    @classmethod
    def parse_threshold(cls, value: object) -> Decimal:
        return _parse_burn_rate_threshold(value)

    @model_validator(mode="after")
    def validate_windows(self):
        if self.short_window_seconds >= self.long_window_seconds:
            raise ValueError("The short window must be shorter than the long window")
        return self


class SLOAlertPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr | None = Field(default=None, min_length=1, max_length=120)
    severity: SLOAlertSeverity | None = None
    short_window_seconds: int | None = Field(default=None, gt=0, le=7_776_000, strict=True)
    long_window_seconds: int | None = Field(default=None, gt=0, le=7_776_000, strict=True)
    short_burn_rate_threshold: Decimal | None = Field(
        default=None, gt=Decimal("0"), max_digits=9, decimal_places=4
    )
    long_burn_rate_threshold: Decimal | None = Field(
        default=None, gt=Decimal("0"), max_digits=9, decimal_places=4
    )
    is_enabled: bool | None = Field(default=None, strict=True)

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Alert policy name cannot be blank")
        return cleaned

    @field_validator("short_burn_rate_threshold", "long_burn_rate_threshold", mode="before")
    @classmethod
    def parse_threshold(cls, value: object) -> Decimal | None:
        if value is None:
            return None
        return _parse_burn_rate_threshold(value)

    @model_validator(mode="after")
    def validate_update(self):
        if not self.model_fields_set:
            raise ValueError("An alert policy update must include at least one field")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("Alert policy fields cannot be cleared")
        if (
            self.short_window_seconds is not None
            and self.long_window_seconds is not None
            and self.short_window_seconds >= self.long_window_seconds
        ):
            raise ValueError("The short window must be shorter than the long window")
        return self


class SLOAlertPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid", strict=True)

    id: str
    service_id: str
    slo_id: str
    name: str
    severity: SLOAlertSeverity
    short_window_seconds: int
    long_window_seconds: int
    short_burn_rate_threshold: Decimal
    long_burn_rate_threshold: Decimal
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


SLOAlertStateStatus = Literal["normal", "firing"]
SLOAlertEventType = Literal["firing", "resolved"]


class SLOAlertStateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid", strict=True)

    id: str
    policy_id: str
    status: SLOAlertStateStatus
    short_burn_rate: Decimal | None
    long_burn_rate: Decimal | None
    short_total_checks: int
    long_total_checks: int
    last_evaluated_at: datetime
    next_evaluation_at: datetime
    fired_at: datetime | None
    resolved_at: datetime | None
    transition_count: int
    created_at: datetime
    updated_at: datetime


class SLOAlertEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="forbid", strict=True)

    id: str
    transition_number: int
    event_type: SLOAlertEventType
    details: dict
    created_at: datetime


class SLOAlertEventPageOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    items: list[SLOAlertEventOut]
    total: int
    limit: int
    offset: int


TelemetryMetricType = Literal["gauge", "counter"]
TELEMETRY_NAME_PATTERN = r"^[A-Za-z][A-Za-z0-9_.-]*$"
TELEMETRY_ATTRIBUTE_KEY_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


class TelemetryPointCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128, pattern=TELEMETRY_NAME_PATTERN)
    metric_type: TelemetryMetricType = Field(alias="type")
    unit: str | None = Field(default=None, max_length=32)
    value: float
    observed_at: datetime
    attributes: dict[StrictStr, StrictStr] = Field(default_factory=dict)

    @field_validator("unit")
    @classmethod
    def clean_unit(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Metric unit cannot be blank")
        return cleaned

    @field_validator("value", mode="before")
    @classmethod
    def validate_finite_value(cls, value: object) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Telemetry values must be numeric")
        try:
            numeric_value = float(value)
        except (OverflowError, ValueError) as exc:
            raise ValueError("Telemetry values must be finite numbers") from exc
        if not math.isfinite(numeric_value):
            raise ValueError("Telemetry values must be finite numbers")
        return numeric_value

    @field_validator("observed_at")
    @classmethod
    def normalize_observed_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Observation timestamp must include a timezone")
        return value.astimezone(UTC)

    @field_validator("attributes")
    @classmethod
    def validate_attributes(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 10:
            raise ValueError("A telemetry series may contain at most 10 attributes")
        for key, item in value.items():
            if not TELEMETRY_ATTRIBUTE_KEY_PATTERN.fullmatch(key):
                raise ValueError(f"Invalid telemetry attribute key: {key}")
            if len(item) > 128:
                raise ValueError("Telemetry attribute values cannot exceed 128 characters")
        return value

    @model_validator(mode="after")
    def validate_counter(self):
        if self.metric_type == "counter" and self.value < 0:
            raise ValueError("Cumulative counter values must be non-negative")
        return self


class TelemetryBatchCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    points: list[TelemetryPointCreate] = Field(min_length=1, max_length=500)


class TelemetryIngestOut(BaseModel):
    accepted: int
    duplicates: int
    metrics_created: int
    series_created: int
    received_at: datetime


class TelemetryMetricOut(BaseModel):
    id: str
    name: str
    type: TelemetryMetricType
    unit: str | None
    created_at: datetime
    updated_at: datetime
    series_count: int
    first_sample_at: datetime | None
    last_sample_at: datetime | None


class TelemetryPointOut(BaseModel):
    id: str
    metric_id: str
    series_id: str
    metric_name: str
    type: TelemetryMetricType
    unit: str | None
    attributes: dict[str, str]
    observed_at: datetime
    value: float
    received_at: datetime


class TelemetryPointsOut(BaseModel):
    points: list[TelemetryPointOut]
    next_cursor: str | None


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


class IncidentEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_check_id: str | None
    actor_user_id: str | None
    event_type: Literal[
        "opened",
        "acknowledged",
        "resolved",
        "deployment_correlated",
        "escalation_started",
        "escalated",
        "escalation_cancelled",
        "escalation_completed",
    ]
    message: str
    details: dict
    created_at: datetime


class CorrelatedDeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    github_deployment_id: str
    repository: str
    sha: str | None
    ref: str | None
    environment: str | None
    state: Literal["queued", "pending", "in_progress", "success", "failure", "error", "inactive"]
    target_url: str | None
    environment_url: str | None
    github_created_at: datetime | None
    github_updated_at: datetime | None


class IncidentDeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    correlation_type: Literal["preceding", "during"]
    correlated_at: datetime
    deployment: CorrelatedDeploymentOut


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_id: str
    status: Literal["open", "acknowledged", "resolved"]
    failure_count: int
    started_at: datetime
    last_failure_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by_user_id: str | None
    resolved_at: datetime | None
    last_check_id: str | None
    resolution_check_id: str | None
    created_at: datetime
    updated_at: datetime


class DeploymentIncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    correlation_type: Literal["preceding", "during"]
    correlated_at: datetime
    incident: IncidentOut


class IncidentEscalationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    policy_id: str
    status: Literal["active", "completed", "cancelled"]
    current_step_number: int
    next_escalation_at: datetime | None
    last_escalated_at: datetime | None
    completed_at: datetime | None
    cancelled_at: datetime | None
    cancellation_reason: str | None
    created_at: datetime
    updated_at: datetime


class IncidentDetailOut(IncidentOut):
    events: list[IncidentEventOut]
    deployments: list[IncidentDeploymentOut]
    escalation: IncidentEscalationOut | None = None


PostmortemStatus = Literal["draft", "published"]
PostmortemActionStatus = Literal["open", "in_progress", "completed", "cancelled"]
POSTMORTEM_TEXT_LIMIT = 20_000


class PostmortemCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=160)
    summary: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    impact: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    root_cause: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    contributing_factors: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    detection: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    resolution: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    lessons_learned: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Postmortem title cannot be blank")
        return cleaned


class PostmortemUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=160)
    summary: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    impact: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    root_cause: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    contributing_factors: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    detection: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    resolution: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)
    lessons_learned: str | None = Field(default=None, max_length=POSTMORTEM_TEXT_LIMIT)

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Postmortem title cannot be blank")
        return cleaned


class PostmortemActionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=10_000)
    assignee_user_id: str | None = None
    due_at: datetime | None = None

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Corrective action title cannot be blank")
        return cleaned

    @field_validator("due_at")
    @classmethod
    def normalize_due_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Due date must include a timezone")
        return value.astimezone(UTC)


class PostmortemActionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=10_000)
    assignee_user_id: str | None = None
    due_at: datetime | None = None
    status: PostmortemActionStatus | None = None

    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Corrective action title cannot be blank")
        return cleaned

    @field_validator("due_at")
    @classmethod
    def normalize_due_at(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Due date must include a timezone")
        return value.astimezone(UTC)


class PostmortemIncidentOut(BaseModel):
    id: str
    service_id: str
    status: Literal["open", "acknowledged", "resolved"]
    started_at: datetime
    resolved_at: datetime | None


class PostmortemActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    postmortem_id: str
    title: str
    description: str | None
    assignee_user_id: str | None
    due_at: datetime | None
    status: PostmortemActionStatus
    completed_at: datetime | None
    completed_by_user_id: str | None
    created_by_user_id: str | None
    updated_by_user_id: str | None
    created_at: datetime
    updated_at: datetime


class PostmortemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    organization_id: str
    incident_id: str
    title: str
    summary: str | None
    impact: str | None
    root_cause: str | None
    contributing_factors: str | None
    detection: str | None
    resolution: str | None
    lessons_learned: str | None
    status: PostmortemStatus
    created_by_user_id: str | None
    updated_by_user_id: str | None
    published_by_user_id: str | None
    published_at: datetime | None
    created_at: datetime
    updated_at: datetime


class PostmortemDetailOut(PostmortemOut):
    incident: PostmortemIncidentOut
    actions: list[PostmortemActionOut]


WebhookEventType = Literal[
    "incident.opened",
    "incident.acknowledged",
    "incident.resolved",
    "incident.escalated",
    "slo.alert.firing",
    "slo.alert.resolved",
]


class WebhookEndpointCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    url: str = Field(min_length=12, max_length=2048)
    event_types: list[WebhookEventType] = Field(
        default_factory=lambda: [
            "incident.opened",
            "incident.acknowledged",
            "incident.resolved",
            "incident.escalated",
        ],
        min_length=1,
    )

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Webhook name cannot be blank")
        return cleaned

    @field_validator("url")
    @classmethod
    def validate_webhook_target(cls, value: str) -> str:
        parse_webhook_url(value)
        return value.strip()

    @field_validator("event_types")
    @classmethod
    def unique_event_types(cls, value: list[WebhookEventType]) -> list[WebhookEventType]:
        if not value or len(value) != len(set(value)):
            raise ValueError("Webhook event types must be non-empty and unique")
        return value


class WebhookEndpointUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    event_types: list[WebhookEventType] | None = Field(default=None, min_length=1)
    enabled: bool | None = None

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Webhook name cannot be blank")
        return cleaned

    @field_validator("event_types")
    @classmethod
    def unique_event_types(
        cls, value: list[WebhookEventType] | None
    ) -> list[WebhookEventType] | None:
        if value is not None and (not value or len(value) != len(set(value))):
            raise ValueError("Webhook event types must be non-empty and unique")
        return value


class WebhookEndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    url: str
    event_types: list[WebhookEventType]
    enabled: bool
    created_at: datetime
    updated_at: datetime


class WebhookEndpointIssuedOut(WebhookEndpointOut):
    signing_secret: str


class NotificationDeliveryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    endpoint_id: str
    incident_id: str | None
    slo_alert_event_id: str | None
    event_type: WebhookEventType
    idempotency_key: str
    status: Literal["queued", "delivering", "delivered", "dead", "cancelled"]
    attempt_count: int
    manual_retry_count: int
    available_at: datetime
    locked_at: datetime | None
    delivered_at: datetime | None
    response_status_code: int | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class NotificationDeliveryPageOut(BaseModel):
    items: list[NotificationDeliveryOut]
    total: int
    limit: int
    offset: int


class NotificationDeliveryDetailOut(NotificationDeliveryOut):
    payload: dict


class NotificationDeliverySummaryOut(BaseModel):
    queued: int
    delivering: int
    delivered: int
    dead: int
    cancelled: int
    total: int
    oldest_queued_at: datetime | None
    oldest_delivering_since: datetime | None


class SLODeliveryAnalyticsOut(BaseModel):
    total: int
    queued: int
    delivering: int
    delivered: int
    dead: int
    cancelled: int
    terminal: int
    success_rate_percent: float | None
    retried_deliveries: int
    extra_attempts: int
    manual_retries: int


class OnCallScheduleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: StrictStr = Field(min_length=2, max_length=120)
    rotation_interval_seconds: int = Field(default=604800, ge=3600, le=2678400, strict=True)
    rotation_starts_at: datetime | None = None
    member_user_ids: list[StrictStr] = Field(min_length=1, max_length=25)

    @field_validator("name")
    @classmethod
    def clean_on_call_schedule_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("On-call schedule name cannot be blank")
        return cleaned

    @field_validator("member_user_ids")
    @classmethod
    def unique_on_call_members(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("On-call schedule members must be unique")
        return value


class OnCallScheduleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: StrictStr | None = Field(default=None, min_length=2, max_length=120)
    rotation_interval_seconds: int | None = Field(default=None, ge=3600, le=2678400, strict=True)
    rotation_starts_at: datetime | None = None
    enabled: bool | None = Field(default=None, strict=True)
    member_user_ids: list[StrictStr] | None = Field(default=None, min_length=1, max_length=25)

    @field_validator("name")
    @classmethod
    def clean_on_call_schedule_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("On-call schedule name cannot be blank")
        return cleaned

    @field_validator("member_user_ids")
    @classmethod
    def unique_on_call_members(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and len(value) != len(set(value)):
            raise ValueError("On-call schedule members must be unique")
        return value

    @model_validator(mode="after")
    def validate_update(self):
        if not self.model_fields_set:
            raise ValueError("An on-call schedule update must include at least one field")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("On-call schedule fields cannot be cleared")
        return self


class OnCallScheduleMemberOut(BaseModel):
    user_id: str
    display_name: str
    position: int


class OnCallCurrentUserOut(BaseModel):
    user_id: str
    display_name: str
    position: int
    rotation_started_at: datetime
    rotation_ends_at: datetime


class OnCallScheduleOut(BaseModel):
    id: str
    name: str
    rotation_interval_seconds: int
    rotation_starts_at: datetime
    enabled: bool
    members: list[OnCallScheduleMemberOut]
    current_on_call: OnCallCurrentUserOut | None
    created_at: datetime
    updated_at: datetime


class IncidentEscalationStepCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schedule_id: StrictStr = Field(min_length=1, max_length=36)
    delay_seconds: int = Field(default=0, ge=0, le=604800, strict=True)


class IncidentEscalationStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    schedule_id: str
    step_number: int
    delay_seconds: int


class IncidentEscalationPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr = Field(min_length=2, max_length=120)
    enabled: bool = True
    steps: list[IncidentEscalationStepCreate] = Field(min_length=1, max_length=10)

    @field_validator("name")
    @classmethod
    def clean_escalation_policy_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Escalation policy name cannot be blank")
        return cleaned


class IncidentEscalationPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: StrictStr | None = Field(default=None, min_length=2, max_length=120)
    enabled: bool | None = None
    steps: list[IncidentEscalationStepCreate] | None = Field(
        default=None, min_length=1, max_length=10
    )

    @field_validator("name")
    @classmethod
    def clean_escalation_policy_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Escalation policy name cannot be blank")
        return cleaned

    @model_validator(mode="after")
    def validate_update(self):
        if not self.model_fields_set:
            raise ValueError("An escalation policy update must include at least one field")
        for field in self.model_fields_set:
            if getattr(self, field) is None:
                raise ValueError("Escalation policy fields cannot be cleared")
        return self


class IncidentEscalationPolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_id: str
    name: str
    enabled: bool
    steps: list[IncidentEscalationStepOut]
    created_at: datetime
    updated_at: datetime


class GitHubIntegrationCreate(BaseModel):
    service_id: str = Field(min_length=1, max_length=36)
    repository: str = Field(min_length=3, max_length=255)

    @field_validator("repository")
    @classmethod
    def validate_repository(cls, value: str) -> str:
        from app.github import normalize_repository

        return normalize_repository(value)


class GitHubIntegrationUpdate(BaseModel):
    enabled: bool


class GitHubIntegrationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    service_id: str
    repository: str
    enabled: bool
    webhook_path: str
    created_at: datetime
    updated_at: datetime


class GitHubIntegrationIssuedOut(GitHubIntegrationOut):
    webhook_secret: str


class GitHubDeploymentEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    github_delivery_id: str
    event_type: Literal["deployment", "deployment_status"]
    state: str
    description: str | None
    target_url: str | None
    environment_url: str | None
    received_at: datetime


class GitHubDeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    integration_id: str
    service_id: str
    github_deployment_id: str
    repository: str
    sha: str | None
    ref: str | None
    environment: str | None
    task: str | None
    description: str | None
    creator: str | None
    state: Literal["queued", "pending", "in_progress", "success", "failure", "error", "inactive"]
    target_url: str | None
    environment_url: str | None
    status_description: str | None
    github_created_at: datetime | None
    github_updated_at: datetime | None
    created_at: datetime
    updated_at: datetime


class GitHubDeploymentDetailOut(GitHubDeploymentOut):
    events: list[GitHubDeploymentEventOut]
    incidents: list[DeploymentIncidentOut] = Field(validation_alias="incident_links")


class GitHubWebhookAcceptedOut(BaseModel):
    accepted: bool
    duplicate: bool
    ignored: bool


class SLIResultOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    objective_id: str
    indicator_type: SLOIndicatorType
    window_start: datetime
    window_end: datetime
    total_checks: int = Field(ge=0)
    good_checks: int = Field(ge=0)
    sli_percentage: Decimal | None
    target_percentage: Decimal
    status: Literal["calculated", "insufficient_data"]
    meets_target: bool | None


class ErrorBudgetResultOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    objective_id: str
    indicator_type: SLOIndicatorType
    window_start: datetime
    window_end: datetime
    total_checks: int = Field(ge=0)
    good_checks: int = Field(ge=0)
    bad_checks: int = Field(ge=0)
    sli_percentage: Decimal | None
    target_percentage: Decimal
    allowed_bad_checks: Decimal | None
    consumed_bad_checks: int = Field(ge=0)
    remaining_bad_checks: Decimal | None
    budget_remaining_percentage: Decimal | None
    status: Literal["calculated", "insufficient_data"]


class BurnRateWindowOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    window_seconds: int = Field(gt=0)
    window_start: datetime
    window_end: datetime
    total_checks: int = Field(ge=0)
    good_checks: int = Field(ge=0)
    bad_checks: int = Field(ge=0)
    error_rate_percentage: Decimal | None
    allowed_error_rate_percentage: Decimal
    burn_rate: Decimal | None
    status: Literal["calculated", "insufficient_data", "zero_budget"]


class BurnRateResultOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    objective_id: str
    indicator_type: SLOIndicatorType
    target_percentage: Decimal
    evaluated_at: datetime
    windows: list[BurnRateWindowOut]


class ReliabilityServiceSummaryOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    total: int
    enabled: int
    disabled: int
    up: int
    down: int
    unknown: int


class ReliabilityIncidentSummaryOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    open: int
    acknowledged: int
    active_total: int
    resolved_last_7_days: int


class ReliabilitySLOSummaryOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    total: int
    enabled: int
    disabled: int
    meeting_target: int
    breaching_target: int
    insufficient_data: int


class ReliabilitySLOAlertSummaryOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    firing: int
    warning: int
    critical: int


class ReliabilityActiveIncidentOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str
    service_id: str
    service_name: str
    status: Literal["open", "acknowledged"]
    failure_count: int
    started_at: datetime
    last_failure_at: datetime
    acknowledged_at: datetime | None


class ReliabilityOverviewOut(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    generated_at: datetime
    services: ReliabilityServiceSummaryOut
    incidents: ReliabilityIncidentSummaryOut
    slos: ReliabilitySLOSummaryOut
    slo_alerts: ReliabilitySLOAlertSummaryOut
    active_incidents: list[ReliabilityActiveIncidentOut]
