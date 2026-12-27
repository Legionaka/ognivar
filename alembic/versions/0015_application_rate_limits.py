"""Add shared application request-rate limit buckets."""

import sqlalchemy as sa

from alembic import op

revision = "0015_application_rate_limits"
down_revision = "0014_public_status_pages"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rate_limit_buckets",
        sa.Column("bucket_key", sa.String(length=64), primary_key=True),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("request_count", sa.Integer(), server_default="1", nullable=False),
    )
    op.create_index(
        "ix_rate_limit_buckets_window_started",
        "rate_limit_buckets",
        ["window_started_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_rate_limit_buckets_window_started",
        table_name="rate_limit_buckets",
    )
    op.drop_table("rate_limit_buckets")
