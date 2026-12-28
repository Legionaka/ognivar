"""Add tenant-safe deployment-to-incident correlations."""

import sqlalchemy as sa

from alembic import op

revision = "0017_deployment_correlation"
down_revision = "0016_incident_detection"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch_op:
        batch_op.create_unique_constraint(
            "uq_incidents_id_organization",
            ["id", "organization_id"],
        )

    with op.batch_alter_table("github_deployments") as batch_op:
        batch_op.create_unique_constraint(
            "uq_github_deployments_id_organization",
            ["id", "organization_id"],
        )

    op.create_table(
        "incident_deployments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("deployment_id", sa.String(length=36), nullable=False),
        sa.Column("correlation_type", sa.String(length=16), nullable=False),
        sa.Column("correlated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "correlation_type IN ('preceding', 'during')",
            name="ck_incident_deployments_correlation_type",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_deployments_incident_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["deployment_id", "organization_id"],
            ["github_deployments.id", "github_deployments.organization_id"],
            name="fk_incident_deployments_deployment_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "incident_id",
            "deployment_id",
            name="uq_incident_deployments_incident_deployment",
        ),
    )
    op.create_index(
        "ix_incident_deployments_organization_incident",
        "incident_deployments",
        ["organization_id", "incident_id"],
    )
    op.create_index(
        "ix_incident_deployments_organization_deployment",
        "incident_deployments",
        ["organization_id", "deployment_id"],
    )

    with op.batch_alter_table("incident_events") as batch_op:
        batch_op.drop_constraint("ck_incident_events_type", type_="check")
        batch_op.create_check_constraint(
            "ck_incident_events_type",
            "event_type IN ('opened', 'acknowledged', 'resolved', 'deployment_correlated')",
        )


def downgrade() -> None:
    with op.batch_alter_table("incident_events") as batch_op:
        batch_op.drop_constraint("ck_incident_events_type", type_="check")
        batch_op.create_check_constraint(
            "ck_incident_events_type",
            "event_type IN ('opened', 'acknowledged', 'resolved')",
        )

    op.drop_index(
        "ix_incident_deployments_organization_deployment",
        table_name="incident_deployments",
    )
    op.drop_index(
        "ix_incident_deployments_organization_incident",
        table_name="incident_deployments",
    )
    op.drop_table("incident_deployments")

    with op.batch_alter_table("github_deployments") as batch_op:
        batch_op.drop_constraint("uq_github_deployments_id_organization", type_="unique")

    with op.batch_alter_table("incidents") as batch_op:
        batch_op.drop_constraint("uq_incidents_id_organization", type_="unique")
