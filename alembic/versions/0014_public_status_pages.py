"""Create tenant-scoped opt-in public status pages."""

import sqlalchemy as sa

from alembic import op

revision = "0014_public_status_pages"
down_revision = "0013_slo_webhook_outbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "public_status_pages",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("slug", sa.String(63), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.String(500), nullable=True),
        sa.Column("logo_url", sa.String(2048), nullable=True),
        sa.Column("service_ids", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(slug) >= 2 AND length(slug) <= 63",
            name="ck_public_status_pages_slug_length",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("slug", name="uq_public_status_pages_slug"),
    )
    op.create_index(
        "ix_public_status_pages_organization_created",
        "public_status_pages",
        ["organization_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_public_status_pages_organization_created",
        table_name="public_status_pages",
    )
    op.drop_table("public_status_pages")
