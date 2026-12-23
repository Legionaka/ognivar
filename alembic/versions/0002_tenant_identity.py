"""Add organizations, scoped API keys, and tenant ownership."""

from datetime import UTC, datetime

import sqlalchemy as sa

from alembic import op

revision = "0002_tenant_identity"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

DEFAULT_ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001"


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("slug", sa.String(63), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_organizations_slug", "organizations", ["slug"], unique=True)

    op.create_table(
        "api_keys",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("key_prefix", sa.String(12), nullable=False, unique=True),
        sa.Column("key_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_index(
        "ix_api_keys_organization_created",
        "api_keys",
        ["organization_id", "created_at"],
    )

    organization_table = sa.table(
        "organizations",
        sa.column("id", sa.String(36)),
        sa.column("name", sa.String(120)),
        sa.column("slug", sa.String(63)),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    op.bulk_insert(
        organization_table,
        [
            {
                "id": DEFAULT_ORGANIZATION_ID,
                "name": "Default Organization",
                "slug": "default",
                "created_at": datetime.now(UTC),
            }
        ],
    )

    with op.batch_alter_table("services") as batch_op:
        batch_op.add_column(sa.Column("organization_id", sa.String(36), nullable=True))

    op.execute(
        sa.text("UPDATE services SET organization_id = :organization_id").bindparams(
            organization_id=DEFAULT_ORGANIZATION_ID
        )
    )

    with op.batch_alter_table("services") as batch_op:
        batch_op.alter_column(
            "organization_id",
            existing_type=sa.String(36),
            nullable=False,
        )
        batch_op.create_foreign_key(
            "fk_services_organization_id_organizations",
            "organizations",
            ["organization_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch_op.create_index(
            "ix_services_organization_created",
            ["organization_id", "created_at"],
        )


def downgrade() -> None:
    with op.batch_alter_table("services") as batch_op:
        batch_op.drop_index("ix_services_organization_created")
        batch_op.drop_constraint(
            "fk_services_organization_id_organizations",
            type_="foreignkey",
        )
        batch_op.drop_column("organization_id")

    op.drop_index("ix_api_keys_organization_created", table_name="api_keys")
    op.drop_table("api_keys")
    op.drop_index("ix_organizations_slug", table_name="organizations")
    op.drop_table("organizations")
