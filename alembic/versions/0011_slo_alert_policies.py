"""Add tenant-safe SLO burn-rate alert policies."""

import sqlalchemy as sa

from alembic import op

revision = "0011_slo_alert_policies"
down_revision = "0010_service_level_objectives"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "uq_slos_id_organization_service",
        "service_level_objectives",
        ["id", "organization_id", "service_id"],
        unique=True,
    )
    op.create_table(
        "slo_alert_policies",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(36), nullable=False),
        sa.Column("service_id", sa.String(36), nullable=False),
        sa.Column("slo_id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("short_window_seconds", sa.Integer(), nullable=False),
        sa.Column("long_window_seconds", sa.Integer(), nullable=False),
        sa.Column("short_burn_rate_threshold", sa.Numeric(9, 4), nullable=False),
        sa.Column("long_burn_rate_threshold", sa.Numeric(9, 4), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('warning', 'critical')",
            name="ck_slo_alert_policies_severity",
        ),
        sa.CheckConstraint(
            "short_window_seconds > 0",
            name="ck_slo_alert_policies_short_window_positive",
        ),
        sa.CheckConstraint(
            "long_window_seconds > short_window_seconds "
            "AND long_window_seconds <= 7776000",
            name="ck_slo_alert_policies_window_order",
        ),
        sa.CheckConstraint(
            "short_burn_rate_threshold > 0",
            name="ck_slo_alert_policies_short_threshold_positive",
        ),
        sa.CheckConstraint(
            "long_burn_rate_threshold > 0",
            name="ck_slo_alert_policies_long_threshold_positive",
        ),
        sa.ForeignKeyConstraint(
            ["slo_id", "organization_id", "service_id"],
            [
                "service_level_objectives.id",
                "service_level_objectives.organization_id",
                "service_level_objectives.service_id",
            ],
            ondelete="CASCADE",
            name="fk_slo_alert_policies_slo_tenant_service",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "slo_id",
            "name",
            name="uq_slo_alert_policies_organization_slo_name",
        ),
    )
    op.create_index(
        "ix_slo_alert_policies_organization_service_enabled",
        "slo_alert_policies",
        ["organization_id", "service_id", "slo_id", "is_enabled"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_slo_alert_policies_organization_service_enabled",
        table_name="slo_alert_policies",
    )
    op.drop_table("slo_alert_policies")
    op.drop_index(
        "uq_slos_id_organization_service",
        table_name="service_level_objectives",
    )
