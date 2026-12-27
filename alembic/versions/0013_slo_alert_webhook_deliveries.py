"""Allow the notification outbox to reference SLO alert lifecycle events."""

import sqlalchemy as sa

from alembic import op

revision = "0013_slo_alert_webhook_deliveries"
down_revision = "0012_slo_alert_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column(
        "notification_deliveries",
        "incident_id",
        existing_type=sa.String(length=36),
        nullable=True,
    )
    op.add_column(
        "notification_deliveries",
        sa.Column("slo_alert_event_id", sa.String(length=36), nullable=True),
    )
    op.create_foreign_key(
        "fk_notification_deliveries_slo_alert_event",
        "notification_deliveries",
        "slo_alert_events",
        ["slo_alert_event_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_check_constraint(
        "ck_notification_deliveries_exactly_one_subject",
        "notification_deliveries",
        "(incident_id IS NOT NULL AND slo_alert_event_id IS NULL) OR "
        "(incident_id IS NULL AND slo_alert_event_id IS NOT NULL)",
    )


def downgrade() -> None:
    # SLO deliveries cannot be represented by the incident-only schema.
    op.execute(
        sa.text("DELETE FROM notification_deliveries WHERE incident_id IS NULL")
    )
    op.drop_constraint(
        "ck_notification_deliveries_exactly_one_subject",
        "notification_deliveries",
        type_="check",
    )
    op.drop_constraint(
        "fk_notification_deliveries_slo_alert_event",
        "notification_deliveries",
        type_="foreignkey",
    )
    op.drop_column("notification_deliveries", "slo_alert_event_id")
    op.alter_column(
        "notification_deliveries",
        "incident_id",
        existing_type=sa.String(length=36),
        nullable=False,
    )
