import uuid
from datetime import UTC, datetime
from decimal import Decimal

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class RateLimitBucket(Base):
    __tablename__ = "rate_limit_buckets"
    __table_args__ = (Index("ix_rate_limit_buckets_window_started", "window_started_at"),)

    bucket_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    request_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(63), nullable=False, unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    services: Mapped[list["Service"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )
    api_keys: Mapped[list["APIKey"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )
    service_level_objectives: Mapped[list["ServiceLevelObjective"]] = relationship(
        back_populates="organization",
        cascade="all, delete-orphan",
        foreign_keys="ServiceLevelObjective.organization_id",
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[str] = mapped_column(String(254), nullable=False, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    avatar_data_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    email_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @property
    def email_verified(self) -> bool:
        return self.email_verified_at is not None


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_membership_organization_user"),
        CheckConstraint(
            "role IN ('owner', 'admin', 'member', 'viewer')",
            name="ck_membership_role",
        ),
        Index("ix_memberships_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class UserSession(Base):
    __tablename__ = "user_sessions"
    __table_args__ = (
        Index("ix_user_sessions_user_organization", "user_id", "organization_id"),
        Index("ix_user_sessions_expires", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OrganizationInvitation(Base):
    __tablename__ = "organization_invitations"
    __table_args__ = (
        CheckConstraint(
            "role IN ('owner', 'admin', 'member', 'viewer')",
            name="ck_invitation_role",
        ),
        Index(
            "ix_invitations_organization_email",
            "organization_id",
            "email",
            "expires_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    invited_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"
    __table_args__ = (
        Index("ux_email_verification_tokens_token_hash", "token_hash", unique=True),
        Index("ix_email_verification_tokens_user_expires", "user_id", "expires_at"),
        Index("ix_email_verification_tokens_expires", "expires_at"),
        Index(
            "uq_email_verification_tokens_outstanding_user",
            "user_id",
            unique=True,
            postgresql_where=text("consumed_at IS NULL AND revoked_at IS NULL"),
            sqlite_where=text("consumed_at IS NULL AND revoked_at IS NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    __table_args__ = (
        Index("ux_password_reset_tokens_token_hash", "token_hash", unique=True),
        Index("ix_password_reset_tokens_user_expires", "user_id", "expires_at"),
        Index("ix_password_reset_tokens_expires", "expires_at"),
        Index(
            "uq_password_reset_tokens_outstanding_user",
            "user_id",
            unique=True,
            postgresql_where=text("consumed_at IS NULL AND revoked_at IS NULL"),
            sqlite_where=text("consumed_at IS NULL AND revoked_at IS NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    email: Mapped[str] = mapped_column(String(254), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IdentityEmailDelivery(Base):
    __tablename__ = "identity_email_deliveries"
    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "idempotency_key",
            name="uq_identity_email_deliveries_user_idempotency",
        ),
        CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_identity_email_deliveries_status",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_identity_email_deliveries_attempt_count",
        ),
        CheckConstraint(
            "event_type IN ('email_verification', 'password_reset')",
            name="ck_identity_email_deliveries_event_type",
        ),
        Index(
            "ix_identity_email_deliveries_claim",
            "status",
            "available_at",
            "created_at",
        ),
        Index(
            "ix_identity_email_deliveries_user_created",
            "user_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    token_id: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(180), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    response_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class MFACredential(Base):
    __tablename__ = "mfa_credentials"
    __table_args__ = (
        Index("ux_mfa_credentials_user", "user_id", unique=True),
        Index(
            "ix_mfa_credentials_pending_updated",
            "updated_at",
            "id",
            sqlite_where=text("confirmed_at IS NULL"),
            postgresql_where=text("confirmed_at IS NULL"),
        ),
        CheckConstraint(
            "last_used_totp_counter IS NULL OR last_used_totp_counter >= 0",
            name="ck_mfa_credentials_totp_counter_nonnegative",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    secret_ciphertext: Mapped[str] = mapped_column(String(1024), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_totp_counter: Mapped[int | None] = mapped_column(Integer, nullable=True)

    recovery_codes: Mapped[list["MFARecoveryCode"]] = relationship(
        back_populates="credential", cascade="all, delete-orphan"
    )


class MFARecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"
    __table_args__ = (
        Index("ux_mfa_recovery_codes_code_hash", "code_hash", unique=True),
        Index("ix_mfa_recovery_codes_credential_consumed", "credential_id", "consumed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    credential_id: Mapped[str] = mapped_column(
        ForeignKey("mfa_credentials.id", ondelete="CASCADE"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    credential: Mapped[MFACredential] = relationship(back_populates="recovery_codes")


class MFALoginChallenge(Base):
    __tablename__ = "mfa_login_challenges"
    __table_args__ = (
        Index("ux_mfa_login_challenges_token_hash", "token_hash", unique=True),
        Index("ix_mfa_login_challenges_user_expires", "user_id", "expires_at"),
        Index("ix_mfa_login_challenges_expires", "expires_at"),
        CheckConstraint(
            "attempt_count >= 0", name="ck_mfa_login_challenges_attempt_count_nonnegative"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_organization_created", "organization_id", "created_at"),
        Index("ix_audit_events_actor_user", "actor_user_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_api_key_id: Mapped[str | None] = mapped_column(
        ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(80), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class APIKey(Base):
    __tablename__ = "api_keys"
    __table_args__ = (Index("ix_api_keys_organization_created", "organization_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(12), nullable=False, unique=True)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization] = relationship(back_populates="api_keys")


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (
        CheckConstraint(
            "failure_threshold BETWEEN 1 AND 10",
            name="ck_services_failure_threshold_range",
        ),
        CheckConstraint(
            "recovery_threshold BETWEEN 1 AND 10",
            name="ck_services_recovery_threshold_range",
        ),
        CheckConstraint(
            "consecutive_failure_count >= 0 AND consecutive_success_count >= 0",
            name="ck_services_streak_counts_nonnegative",
        ),
        CheckConstraint(
            "consecutive_failure_count = 0 OR consecutive_success_count = 0",
            name="ck_services_streaks_mutually_exclusive",
        ),
        CheckConstraint(
            "flapping_window_seconds BETWEEN 60 AND 3600",
            name="ck_services_flapping_window_range",
        ),
        CheckConstraint(
            "flapping_transition_threshold BETWEEN 2 AND 20",
            name="ck_services_flapping_transition_range",
        ),
        CheckConstraint(
            "(is_flapping AND flapping_since IS NOT NULL) OR "
            "(NOT is_flapping AND flapping_since IS NULL)",
            name="ck_services_flapping_state_consistent",
        ),
        Index(
            "uq_services_organization_service",
            "organization_id",
            "id",
            unique=True,
        ),
        Index("ix_services_monitor_due", "monitor_enabled", "next_check_at"),
        Index("ix_services_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    monitor_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    timeout_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=8.0)
    monitor_enabled: Mapped[bool] = mapped_column(default=True, nullable=False)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    recovery_threshold: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    consecutive_failure_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    consecutive_success_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flapping_detection_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    flapping_window_seconds: Mapped[int] = mapped_column(Integer, default=600, nullable=False)
    flapping_transition_threshold: Mapped[int] = mapped_column(Integer, default=4, nullable=False)
    is_flapping: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    flapping_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    current_status: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    next_check_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    organization: Mapped[Organization] = relationship(back_populates="services")
    checks: Mapped[list["ServiceCheck"]] = relationship(
        back_populates="service", cascade="all, delete-orphan"
    )
    jobs: Mapped[list["CheckJob"]] = relationship(
        back_populates="service", cascade="all, delete-orphan"
    )
    service_level_objectives: Mapped[list["ServiceLevelObjective"]] = relationship(
        back_populates="service",
        cascade="all, delete-orphan",
        foreign_keys="ServiceLevelObjective.service_id",
    )


class ServiceLevelObjective(Base):
    __tablename__ = "service_level_objectives"
    __table_args__ = (
        CheckConstraint(
            "indicator_type IN ('availability', 'latency')",
            name="ck_service_level_objectives_indicator_type",
        ),
        CheckConstraint(
            "target_percentage > 0 AND target_percentage < 100",
            name="ck_service_level_objectives_target_percentage",
        ),
        CheckConstraint(
            "window_days IN (7, 30, 90)",
            name="ck_service_level_objectives_window_days",
        ),
        CheckConstraint(
            "(indicator_type = 'availability' AND latency_threshold_ms IS NULL) OR "
            "(indicator_type = 'latency' AND latency_threshold_ms IS NOT NULL "
            "AND latency_threshold_ms > 0)",
            name="ck_service_level_objectives_latency_threshold",
        ),
        UniqueConstraint(
            "organization_id",
            "service_id",
            "name",
            name="uq_service_level_objectives_organization_service_name",
        ),
        Index(
            "uq_slos_id_organization_service",
            "id",
            "organization_id",
            "service_id",
            unique=True,
        ),
        ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            ondelete="CASCADE",
            name="fk_service_level_objectives_service_tenant",
        ),
        Index(
            "ix_slos_organization_service_enabled",
            "organization_id",
            "service_id",
            "is_enabled",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[str] = mapped_column(String(36), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False)
    target_percentage: Mapped[Decimal] = mapped_column(Numeric(7, 5), nullable=False)
    window_days: Mapped[int] = mapped_column(Integer, nullable=False)
    latency_threshold_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    organization: Mapped[Organization] = relationship(
        back_populates="service_level_objectives", foreign_keys=[organization_id]
    )
    service: Mapped[Service] = relationship(
        back_populates="service_level_objectives", foreign_keys=[service_id]
    )
    alert_policies: Mapped[list["SLOAlertPolicy"]] = relationship(
        back_populates="slo",
        cascade="all, delete-orphan",
    )


class SLOAlertPolicy(Base):
    __tablename__ = "slo_alert_policies"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('warning', 'critical')",
            name="ck_slo_alert_policies_severity",
        ),
        CheckConstraint(
            "short_window_seconds > 0",
            name="ck_slo_alert_policies_short_window_positive",
        ),
        CheckConstraint(
            "long_window_seconds > short_window_seconds AND long_window_seconds <= 7776000",
            name="ck_slo_alert_policies_window_order",
        ),
        CheckConstraint(
            "short_burn_rate_threshold > 0",
            name="ck_slo_alert_policies_short_threshold_positive",
        ),
        CheckConstraint(
            "long_burn_rate_threshold > 0",
            name="ck_slo_alert_policies_long_threshold_positive",
        ),
        ForeignKeyConstraint(
            ["slo_id", "organization_id", "service_id"],
            [
                "service_level_objectives.id",
                "service_level_objectives.organization_id",
                "service_level_objectives.service_id",
            ],
            ondelete="CASCADE",
            name="fk_slo_alert_policies_slo_tenant_service",
        ),
        UniqueConstraint(
            "organization_id",
            "slo_id",
            "name",
            name="uq_slo_alert_policies_organization_slo_name",
        ),
        Index(
            "ix_slo_alert_policies_organization_service_enabled",
            "organization_id",
            "service_id",
            "slo_id",
            "is_enabled",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    service_id: Mapped[str] = mapped_column(String(36), nullable=False)
    slo_id: Mapped[str] = mapped_column(String(36), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    short_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    long_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    short_burn_rate_threshold: Mapped[Decimal] = mapped_column(Numeric(9, 4), nullable=False)
    long_burn_rate_threshold: Mapped[Decimal] = mapped_column(Numeric(9, 4), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    slo: Mapped[ServiceLevelObjective] = relationship(back_populates="alert_policies")
    alert_state: Mapped["SLOAlertState | None"] = relationship(
        back_populates="policy",
        cascade="all, delete-orphan",
        uselist=False,
    )


class SLOAlertState(Base):
    __tablename__ = "slo_alert_states"
    __table_args__ = (
        CheckConstraint(
            "status IN ('normal', 'firing')",
            name="ck_slo_alert_states_status",
        ),
        CheckConstraint(
            "short_total_checks >= 0 AND long_total_checks >= 0",
            name="ck_slo_alert_states_check_counts",
        ),
        CheckConstraint(
            "transition_count >= 0",
            name="ck_slo_alert_states_transition_count",
        ),
        UniqueConstraint("policy_id", name="uq_slo_alert_states_policy"),
        Index("ix_slo_alert_states_due", "next_evaluation_at", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    policy_id: Mapped[str] = mapped_column(
        ForeignKey("slo_alert_policies.id", ondelete="CASCADE"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="normal")
    short_burn_rate: Mapped[Decimal | None] = mapped_column(Numeric(14, 5), nullable=True)
    long_burn_rate: Mapped[Decimal | None] = mapped_column(Numeric(14, 5), nullable=True)
    short_total_checks: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    long_total_checks: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    last_evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    next_evaluation_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    transition_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    policy: Mapped[SLOAlertPolicy] = relationship(back_populates="alert_state")
    events: Mapped[list["SLOAlertEvent"]] = relationship(
        back_populates="alert_state",
        cascade="all, delete-orphan",
        order_by="SLOAlertEvent.transition_number",
    )


class SLOAlertEvent(Base):
    __tablename__ = "slo_alert_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('firing', 'resolved')",
            name="ck_slo_alert_events_type",
        ),
        CheckConstraint(
            "transition_number > 0",
            name="ck_slo_alert_events_transition_number",
        ),
        UniqueConstraint(
            "alert_state_id",
            "transition_number",
            name="uq_slo_alert_events_state_transition",
        ),
        Index("ix_slo_alert_events_state_created", "alert_state_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_state_id: Mapped[str] = mapped_column(
        ForeignKey("slo_alert_states.id", ondelete="CASCADE"),
        nullable=False,
    )
    transition_number: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(16), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    alert_state: Mapped[SLOAlertState] = relationship(back_populates="events")


class ServiceCheck(Base):
    __tablename__ = "service_checks"
    __table_args__ = (Index("ix_service_checks_service_created", "service_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    service: Mapped[Service] = relationship(back_populates="checks")


class PublicStatusPage(Base):
    __tablename__ = "public_status_pages"
    __table_args__ = (
        CheckConstraint(
            "length(slug) >= 2 AND length(slug) <= 63",
            name="ck_public_status_pages_slug_length",
        ),
        Index("ix_public_status_pages_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    slug: Mapped[str] = mapped_column(String(63), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    logo_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    service_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class TelemetryMetric(Base):
    __tablename__ = "telemetry_metrics"
    __table_args__ = (
        CheckConstraint(
            "metric_type IN ('gauge', 'counter')",
            name="ck_telemetry_metrics_type",
        ),
        UniqueConstraint(
            "organization_id",
            "service_id",
            "name",
            name="uq_telemetry_metrics_organization_service_name",
        ),
        Index(
            "ix_telemetry_metrics_service_created",
            "organization_id",
            "service_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    metric_type: Mapped[str] = mapped_column(String(16), nullable=False)
    unit: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class TelemetrySeries(Base):
    __tablename__ = "telemetry_series"
    __table_args__ = (
        UniqueConstraint(
            "metric_id",
            "attributes_hash",
            name="uq_telemetry_series_metric_attributes",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    metric_id: Mapped[str] = mapped_column(
        ForeignKey("telemetry_metrics.id", ondelete="CASCADE"), nullable=False
    )
    attributes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    attributes_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class TelemetryPoint(Base):
    __tablename__ = "telemetry_points"
    __table_args__ = (
        UniqueConstraint(
            "series_id",
            "observed_at",
            name="uq_telemetry_points_series_observed",
        ),
        Index("ix_telemetry_points_observed", "observed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    series_id: Mapped[str] = mapped_column(
        ForeignKey("telemetry_series.id", ondelete="CASCADE"), nullable=False
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class CheckJob(Base):
    __tablename__ = "check_jobs"
    __table_args__ = (Index("ix_check_jobs_claim", "status", "run_after", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), default="queued", nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    run_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    service: Mapped[Service] = relationship(back_populates="jobs")


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_incidents_status",
        ),
        CheckConstraint("failure_count >= 1", name="ck_incidents_failure_count"),
        Index("uq_incidents_id_organization", "id", "organization_id", unique=True),
        Index(
            "ix_incidents_organization_status_started",
            "organization_id",
            "status",
            "started_at",
        ),
        Index(
            "uq_incidents_active_service",
            "service_id",
            unique=True,
            postgresql_where=text("status IN ('open', 'acknowledged')"),
            sqlite_where=text("status IN ('open', 'acknowledged')"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_failure_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    acknowledged_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_check_id: Mapped[str | None] = mapped_column(
        ForeignKey("service_checks.id", ondelete="SET NULL"), nullable=True
    )
    resolution_check_id: Mapped[str | None] = mapped_column(
        ForeignKey("service_checks.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    events: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEvent.created_at",
    )
    deployments: Mapped[list["IncidentDeployment"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        foreign_keys="IncidentDeployment.incident_id",
        order_by="IncidentDeployment.correlated_at",
    )
    escalation: Mapped["IncidentEscalation | None"] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        uselist=False,
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('opened', 'acknowledged', 'resolved', 'deployment_correlated', "
            "'escalation_started', 'escalated', 'escalation_cancelled', 'escalation_completed')",
            name="ck_incident_events_type",
        ),
        Index("ix_incident_events_incident_created", "incident_id", "created_at"),
        Index("ix_incident_events_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    service_check_id: Mapped[str | None] = mapped_column(
        ForeignKey("service_checks.id", ondelete="SET NULL"), nullable=True
    )
    actor_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(24), nullable=False)
    message: Mapped[str] = mapped_column(String(255), nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    incident: Mapped[Incident] = relationship(back_populates="events")


class IncidentPostmortem(Base):
    __tablename__ = "incident_postmortems"
    __table_args__ = (
        CheckConstraint(
            "status IN ('draft', 'published')",
            name="ck_incident_postmortems_status",
        ),
        UniqueConstraint("incident_id", name="uq_incident_postmortems_incident"),
        Index(
            "ix_incident_postmortems_organization_status_created",
            "organization_id",
            "status",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    contributing_factors: Mapped[str | None] = mapped_column(Text, nullable=True)
    detection: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolution: Mapped[str | None] = mapped_column(Text, nullable=True)
    lessons_learned: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    created_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    published_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class PostmortemAction(Base):
    __tablename__ = "postmortem_actions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'in_progress', 'completed', 'cancelled')",
            name="ck_postmortem_actions_status",
        ),
        Index(
            "ix_postmortem_actions_organization_postmortem_status",
            "organization_id",
            "postmortem_id",
            "status",
        ),
        Index(
            "ix_postmortem_actions_organization_due",
            "organization_id",
            "due_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    postmortem_id: Mapped[str] = mapped_column(
        ForeignKey("incident_postmortems.id", ondelete="CASCADE"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    assignee_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_by_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class WebhookEndpoint(Base):
    __tablename__ = "webhook_endpoints"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_webhook_endpoints_organization_name"),
        Index("ix_webhook_endpoints_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    event_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_notification_deliveries_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_notification_deliveries_attempt_count"),
        CheckConstraint(
            "(incident_id IS NOT NULL AND slo_alert_event_id IS NULL) OR "
            "(incident_id IS NULL AND slo_alert_event_id IS NOT NULL)",
            name="ck_notification_deliveries_exactly_one_subject",
        ),
        UniqueConstraint(
            "endpoint_id",
            "idempotency_key",
            name="uq_notification_deliveries_endpoint_idempotency",
        ),
        Index("ix_notification_deliveries_claim", "status", "available_at", "created_at"),
        Index(
            "ix_notification_deliveries_organization_created",
            "organization_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("webhook_endpoints.id", ondelete="CASCADE"), nullable=False
    )
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    slo_alert_event_id: Mapped[str | None] = mapped_column(
        ForeignKey("slo_alert_events.id", ondelete="CASCADE"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(180), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    manual_retry_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    response_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class GitHubIntegration(Base):
    __tablename__ = "github_integrations"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "service_id",
            "repository",
            name="uq_github_integrations_org_service_repository",
        ),
        Index("ix_github_integrations_organization_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    deployments: Mapped[list["GitHubDeployment"]] = relationship(
        back_populates="integration", cascade="all, delete-orphan"
    )

    @property
    def webhook_path(self) -> str:
        return f"/api/v1/github-integrations/{self.id}/webhook"


class GitHubDeployment(Base):
    __tablename__ = "github_deployments"
    __table_args__ = (
        CheckConstraint(
            "state IN ('queued', 'pending', 'in_progress', 'success', 'failure', "
            "'error', 'inactive')",
            name="ck_github_deployments_state",
        ),
        UniqueConstraint(
            "integration_id",
            "github_deployment_id",
            name="uq_github_deployments_integration_deployment",
        ),
        Index(
            "uq_github_deployments_id_organization",
            "id",
            "organization_id",
            unique=True,
        ),
        Index("ix_github_deployments_organization_created", "organization_id", "created_at"),
        Index("ix_github_deployments_service_created", "service_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[str] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False
    )
    integration_id: Mapped[str] = mapped_column(
        ForeignKey("github_integrations.id", ondelete="CASCADE"), nullable=False
    )
    github_deployment_id: Mapped[str] = mapped_column(String(64), nullable=False)
    repository: Mapped[str] = mapped_column(String(255), nullable=False)
    sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    environment: Mapped[str | None] = mapped_column(String(120), nullable=True)
    task: Mapped[str | None] = mapped_column(String(120), nullable=True)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    creator: Mapped[str | None] = mapped_column(String(120), nullable=True)
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    target_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    environment_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    status_description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    github_created_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    github_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    integration: Mapped[GitHubIntegration] = relationship(back_populates="deployments")
    events: Mapped[list["GitHubDeploymentEvent"]] = relationship(
        back_populates="deployment",
        cascade="all, delete-orphan",
        order_by="GitHubDeploymentEvent.received_at",
    )
    incident_links: Mapped[list["IncidentDeployment"]] = relationship(
        back_populates="deployment",
        cascade="all, delete-orphan",
        foreign_keys="IncidentDeployment.deployment_id",
        order_by="IncidentDeployment.correlated_at",
    )


class GitHubDeploymentEvent(Base):
    __tablename__ = "github_deployment_events"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('deployment', 'deployment_status')",
            name="ck_github_deployment_events_type",
        ),
        UniqueConstraint(
            "integration_id",
            "github_delivery_id",
            name="uq_github_deployment_events_integration_delivery",
        ),
        Index(
            "ix_github_deployment_events_deployment_received",
            "deployment_id",
            "received_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    integration_id: Mapped[str] = mapped_column(
        ForeignKey("github_integrations.id", ondelete="CASCADE"), nullable=False
    )
    deployment_id: Mapped[str] = mapped_column(
        ForeignKey("github_deployments.id", ondelete="CASCADE"), nullable=False
    )
    github_delivery_id: Mapped[str] = mapped_column(String(120), nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    target_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    environment_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    deployment: Mapped[GitHubDeployment] = relationship(back_populates="events")


class IncidentDeployment(Base):
    """Tenant-safe association between an incident and a temporally related deployment."""

    __tablename__ = "incident_deployments"
    __table_args__ = (
        CheckConstraint(
            "correlation_type IN ('preceding', 'during')",
            name="ck_incident_deployments_correlation_type",
        ),
        ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_deployments_incident_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["deployment_id", "organization_id"],
            ["github_deployments.id", "github_deployments.organization_id"],
            name="fk_incident_deployments_deployment_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "incident_id",
            "deployment_id",
            name="uq_incident_deployments_incident_deployment",
        ),
        Index("ix_incident_deployments_organization_incident", "organization_id", "incident_id"),
        Index(
            "ix_incident_deployments_organization_deployment",
            "organization_id",
            "deployment_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False)
    deployment_id: Mapped[str] = mapped_column(String(36), nullable=False)
    correlation_type: Mapped[str] = mapped_column(String(16), nullable=False)
    correlated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    incident: Mapped[Incident] = relationship(
        back_populates="deployments", foreign_keys=[incident_id]
    )
    deployment: Mapped[GitHubDeployment] = relationship(
        back_populates="incident_links", foreign_keys=[deployment_id]
    )


class OnCallSchedule(Base):
    __tablename__ = "on_call_schedules"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "name",
            name="uq_on_call_schedules_organization_name",
        ),
        Index("uq_on_call_schedules_organization_id", "organization_id", "id", unique=True),
        Index("ix_on_call_schedules_organization_enabled", "organization_id", "enabled"),
        CheckConstraint(
            "rotation_interval_seconds BETWEEN 3600 AND 2678400",
            name="ck_on_call_schedules_rotation_interval",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    rotation_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=604800)
    rotation_starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    members: Mapped[list["OnCallScheduleMember"]] = relationship(
        back_populates="schedule",
        cascade="all, delete-orphan",
        order_by="OnCallScheduleMember.position",
    )


class OnCallScheduleMember(Base):
    __tablename__ = "on_call_schedule_members"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "schedule_id"],
            ["on_call_schedules.organization_id", "on_call_schedules.id"],
            name="fk_on_call_schedule_members_schedule_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_on_call_schedule_members_membership_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "schedule_id", "user_id", name="uq_on_call_schedule_members_schedule_user"
        ),
        UniqueConstraint(
            "schedule_id", "position", name="uq_on_call_schedule_members_schedule_position"
        ),
        CheckConstraint("position >= 0", name="ck_on_call_schedule_members_position"),
        Index(
            "ix_on_call_schedule_members_organization_schedule",
            "organization_id",
            "schedule_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    schedule_id: Mapped[str] = mapped_column(String(36), nullable=False)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    schedule: Mapped[OnCallSchedule] = relationship(
        back_populates="members", foreign_keys=[organization_id, schedule_id]
    )


class IncidentEscalationPolicy(Base):
    __tablename__ = "incident_escalation_policies"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            name="fk_incident_escalation_policies_service_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "organization_id", "service_id", name="uq_incident_escalation_policies_service"
        ),
        Index(
            "uq_incident_escalation_policies_organization_id",
            "organization_id",
            "id",
            unique=True,
        ),
        Index(
            "ix_incident_escalation_policies_organization_enabled",
            "organization_id",
            "enabled",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    service_id: Mapped[str] = mapped_column(String(36), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    steps: Mapped[list["IncidentEscalationStep"]] = relationship(
        back_populates="policy",
        cascade="all, delete-orphan",
        order_by="IncidentEscalationStep.step_number",
    )


class IncidentEscalationStep(Base):
    __tablename__ = "incident_escalation_steps"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            [
                "incident_escalation_policies.organization_id",
                "incident_escalation_policies.id",
            ],
            name="fk_incident_escalation_steps_policy_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "schedule_id"],
            ["on_call_schedules.organization_id", "on_call_schedules.id"],
            name="fk_incident_escalation_steps_schedule_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "policy_id", "step_number", name="uq_incident_escalation_steps_policy_number"
        ),
        CheckConstraint("step_number BETWEEN 1 AND 10", name="ck_incident_escalation_steps_number"),
        CheckConstraint(
            "delay_seconds BETWEEN 0 AND 604800",
            name="ck_incident_escalation_steps_delay",
        ),
        Index(
            "ix_incident_escalation_steps_organization_policy",
            "organization_id",
            "policy_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    schedule_id: Mapped[str] = mapped_column(String(36), nullable=False)
    step_number: Mapped[int] = mapped_column(Integer, nullable=False)
    delay_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    policy: Mapped[IncidentEscalationPolicy] = relationship(back_populates="steps")


class IncidentEscalation(Base):
    __tablename__ = "incident_escalations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_escalations_incident_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            [
                "incident_escalation_policies.organization_id",
                "incident_escalation_policies.id",
            ],
            name="fk_incident_escalations_policy_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint("incident_id", name="uq_incident_escalations_incident"),
        CheckConstraint(
            "status IN ('active', 'completed', 'cancelled')",
            name="ck_incident_escalations_status",
        ),
        CheckConstraint(
            "current_step_number BETWEEN 1 AND 10",
            name="ck_incident_escalations_current_step",
        ),
        CheckConstraint(
            "(status = 'active' AND next_escalation_at IS NOT NULL "
            "AND completed_at IS NULL AND cancelled_at IS NULL) OR "
            "(status = 'completed' AND next_escalation_at IS NULL "
            "AND completed_at IS NOT NULL AND cancelled_at IS NULL) OR "
            "(status = 'cancelled' AND next_escalation_at IS NULL "
            "AND cancelled_at IS NOT NULL AND completed_at IS NULL)",
            name="ck_incident_escalations_state_timestamps",
        ),
        Index("ix_incident_escalations_due", "status", "next_escalation_at"),
        Index(
            "ix_incident_escalations_organization_status",
            "organization_id",
            "status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="active")
    current_step_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    next_escalation_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_escalated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancellation_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    incident: Mapped[Incident] = relationship(back_populates="escalation")


class EmailNotificationPreference(Base):
    __tablename__ = "email_notification_preferences"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_email_notification_preferences_membership_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "organization_id",
            "user_id",
            name="uq_email_notification_preferences_membership",
        ),
        Index("ix_email_notification_preferences_organization", "organization_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_notifications_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    slo_alert_notifications_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class EmailNotificationDelivery(Base):
    __tablename__ = "email_notification_deliveries"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "recipient_user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_email_notification_deliveries_membership_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "organization_id",
            "recipient_user_id",
            "idempotency_key",
            name="uq_email_notification_deliveries_recipient_idempotency",
        ),
        CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_email_notification_deliveries_status",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_email_notification_deliveries_attempt_count",
        ),
        CheckConstraint(
            "event_type IN ('incident.opened', 'incident.acknowledged', "
            "'incident.resolved', 'incident.escalated', 'slo.alert.firing', "
            "'slo.alert.resolved')",
            name="ck_email_notification_deliveries_event_type",
        ),
        Index(
            "ix_email_notification_deliveries_claim",
            "status",
            "available_at",
            "created_at",
        ),
        Index(
            "ix_email_notification_deliveries_organization_created",
            "organization_id",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    recipient_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(180), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    response_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(120), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class IncidentUpdate(Base):
    __tablename__ = "incident_updates"
    __table_args__ = (
        ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_updates_incident_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_incident_updates_created_by_user",
            ondelete="SET NULL",
        ),
        CheckConstraint(
            "status IN ('investigating', 'identified', 'monitoring', 'resolved')",
            name="ck_incident_updates_status",
        ),
        CheckConstraint(
            "length(trim(message)) BETWEEN 1 AND 2000",
            name="ck_incident_updates_message_length",
        ),
        Index(
            "ix_incident_updates_public_feed",
            "organization_id",
            "published_at",
        ),
        Index("ix_incident_updates_incident_published", "incident_id", "published_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    organization_id: Mapped[str] = mapped_column(String(36), nullable=False)
    incident_id: Mapped[str] = mapped_column(String(36), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
