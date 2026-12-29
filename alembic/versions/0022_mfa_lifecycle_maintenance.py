"""Add a partial index supporting abandoned pending MFA enrollment cleanup."""

import sqlalchemy as sa

from alembic import op

revision = "0022_mfa_lifecycle_maintenance"
down_revision = "0021_multi_factor_authentication"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_mfa_credentials_pending_updated",
        "mfa_credentials",
        ["updated_at", "id"],
        unique=False,
        sqlite_where=sa.text("confirmed_at IS NULL"),
        postgresql_where=sa.text("confirmed_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_mfa_credentials_pending_updated", table_name="mfa_credentials")
