"""Add tenant-scoped incidents and incident lifecycle events."""

import sqlalchemy as sa

from alembic import op

revision = "0004_incidents"
down_revision = "0003_identity_access"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "service_id",
            sa.String(36),
            sa.ForeignKey("services.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("failure_count", sa.Integer(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_failure_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True)),
        sa.Column(
            "acknowledged_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column(
            "last_check_id",
            sa.String(36),
            sa.ForeignKey("service_checks.id", ondelete="SET NULL"),
        ),
        sa.Column(
            "resolution_check_id",
            sa.String(36),
            sa.ForeignKey("service_checks.id", ondelete="SET NULL"),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')",
            name="ck_incidents_status",
        ),
        sa.CheckConstraint("failure_count >= 1", name="ck_incidents_failure_count"),
    )
    op.create_index(
        "ix_incidents_organization_status_started",
        "incidents",
        ["organization_id", "status", "started_at"],
    )
    op.create_index(
        "uq_incidents_active_service",
        "incidents",
        ["service_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('open', 'acknowledged')"),
        sqlite_where=sa.text("status IN ('open', 'acknowledged')"),
    )

    op.create_table(
        "incident_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "incident_id",
            sa.String(36),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "service_check_id",
            sa.String(36),
            sa.ForeignKey("service_checks.id", ondelete="SET NULL"),
        ),
        sa.Column(
            "actor_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
        ),
        sa.Column("event_type", sa.String(24), nullable=False),
        sa.Column("message", sa.String(255), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('opened', 'acknowledged', 'resolved')",
            name="ck_incident_events_type",
        ),
    )
    op.create_index(
        "ix_incident_events_incident_created",
        "incident_events",
        ["incident_id", "created_at"],
    )
    op.create_index(
        "ix_incident_events_organization_created",
        "incident_events",
        ["organization_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_incident_events_organization_created", table_name="incident_events")
    op.drop_index("ix_incident_events_incident_created", table_name="incident_events")
    op.drop_table("incident_events")
    op.drop_index("uq_incidents_active_service", table_name="incidents")
    op.drop_index("ix_incidents_organization_status_started", table_name="incidents")
    op.drop_table("incidents")
