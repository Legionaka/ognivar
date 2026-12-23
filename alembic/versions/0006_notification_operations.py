"""Add bounded manual retry metadata for notification deliveries."""

import sqlalchemy as sa

from alembic import op

revision = "0006_notification_operations"
down_revision = "0005_webhook_notifications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "notification_deliveries",
        sa.Column(
            "manual_retry_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade() -> None:
    op.drop_column("notification_deliveries", "manual_retry_count")
