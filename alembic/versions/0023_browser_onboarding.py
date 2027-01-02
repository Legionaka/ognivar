"""Add demo and browser profile fields to users."""

import sqlalchemy as sa

from alembic import op

revision = "0023_browser_onboarding"
down_revision = "0022_mfa_lifecycle_maintenance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("avatar_data_url", sa.Text(), nullable=True))
    op.add_column(
        "users",
        sa.Column("is_demo", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("users", "is_demo")
    op.drop_column("users", "avatar_data_url")
