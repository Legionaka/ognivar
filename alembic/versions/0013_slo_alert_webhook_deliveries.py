"""Allow the notification outbox to reference SLO alert lifecycle events."""

import sqlalchemy as sa

from alembic import op

revision = "0013_slo_webhook_outbox"
down_revision = "0012_slo_alert_state"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("notification_deliveries") as batch_op:
        batch_op.alter_column(
            "incident_id",
            existing_type=sa.String(length=36),
            nullable=True,
        )
        batch_op.add_column(sa.Column("slo_alert_event_id", sa.String(length=36), nullable=True))
        batch_op.create_foreign_key(
            "fk_notification_deliveries_slo_alert_event",
            "slo_alert_events",
            ["slo_alert_event_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch_op.create_check_constraint(
            "ck_notification_deliveries_exactly_one_subject",
            "(incident_id IS NOT NULL AND slo_alert_event_id IS NULL) OR "
            "(incident_id IS NULL AND slo_alert_event_id IS NOT NULL)",
        )


def downgrade() -> None:
    # SLO deliveries cannot be represented by the incident-only schema.
    op.execute(sa.text("DELETE FROM notification_deliveries WHERE incident_id IS NULL"))
    with op.batch_alter_table("notification_deliveries") as batch_op:
        batch_op.drop_constraint(
            "ck_notification_deliveries_exactly_one_subject",
            type_="check",
        )
        batch_op.drop_constraint(
            "fk_notification_deliveries_slo_alert_event",
            type_="foreignkey",
        )
        batch_op.drop_column("slo_alert_event_id")
        batch_op.alter_column(
            "incident_id",
            existing_type=sa.String(length=36),
            nullable=False,
        )
