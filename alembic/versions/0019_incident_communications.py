"""Add opt-in email notifications and public incident updates."""

import sqlalchemy as sa

from alembic import op

revision = "0019_incident_communications"
down_revision = "0018_oncall_escalation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_notification_preferences",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column(
            "incident_notifications_enabled",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column(
            "slo_alert_notifications_enabled",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_email_notification_preferences_membership_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "user_id",
            name="uq_email_notification_preferences_membership",
        ),
    )
    op.create_index(
        "ix_email_notification_preferences_organization",
        "email_notification_preferences",
        ["organization_id"],
    )

    op.create_table(
        "email_notification_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("recipient_user_id", sa.String(length=36), nullable=False),
        sa.Column("event_type", sa.String(length=40), nullable=False),
        sa.Column("idempotency_key", sa.String(length=180), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("response_status_code", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(length=120), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_email_notification_deliveries_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_email_notification_deliveries_attempt_count",
        ),
        sa.CheckConstraint(
            "event_type IN ('incident.opened', 'incident.acknowledged', "
            "'incident.resolved', 'incident.escalated', 'slo.alert.firing', "
            "'slo.alert.resolved')",
            name="ck_email_notification_deliveries_event_type",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "recipient_user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_email_notification_deliveries_membership_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "recipient_user_id",
            "idempotency_key",
            name="uq_email_notification_deliveries_recipient_idempotency",
        ),
    )
    op.create_index(
        "ix_email_notification_deliveries_claim",
        "email_notification_deliveries",
        ["status", "available_at", "created_at"],
    )
    op.create_index(
        "ix_email_notification_deliveries_organization_created",
        "email_notification_deliveries",
        ["organization_id", "created_at"],
    )

    op.create_table(
        "incident_updates",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('investigating', 'identified', 'monitoring', 'resolved')",
            name="ck_incident_updates_status",
        ),
        sa.CheckConstraint(
            "length(trim(message)) BETWEEN 1 AND 2000",
            name="ck_incident_updates_message_length",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_updates_incident_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name="fk_incident_updates_created_by_user",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_incident_updates_public_feed",
        "incident_updates",
        ["organization_id", "published_at"],
    )
    op.create_index(
        "ix_incident_updates_incident_published",
        "incident_updates",
        ["incident_id", "published_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_incident_updates_incident_published", table_name="incident_updates")
    op.drop_index("ix_incident_updates_public_feed", table_name="incident_updates")
    op.drop_table("incident_updates")

    op.drop_index(
        "ix_email_notification_deliveries_organization_created",
        table_name="email_notification_deliveries",
    )
    op.drop_index(
        "ix_email_notification_deliveries_claim",
        table_name="email_notification_deliveries",
    )
    op.drop_table("email_notification_deliveries")

    op.drop_index(
        "ix_email_notification_preferences_organization",
        table_name="email_notification_preferences",
    )
    op.drop_table("email_notification_preferences")
