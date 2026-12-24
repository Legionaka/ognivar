"""Add incident postmortems and corrective actions."""

import sqlalchemy as sa

from alembic import op

revision = "0008_incident_postmortems"
down_revision = "0007_github_deployments"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incident_postmortems",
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
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("impact", sa.Text(), nullable=True),
        sa.Column("root_cause", sa.Text(), nullable=True),
        sa.Column("contributing_factors", sa.Text(), nullable=True),
        sa.Column("detection", sa.Text(), nullable=True),
        sa.Column("resolution", sa.Text(), nullable=True),
        sa.Column("lessons_learned", sa.Text(), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "updated_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "published_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('draft', 'published')",
            name="ck_incident_postmortems_status",
        ),
        sa.UniqueConstraint("incident_id", name="uq_incident_postmortems_incident"),
    )
    op.create_index(
        "ix_incident_postmortems_organization_status_created",
        "incident_postmortems",
        ["organization_id", "status", "created_at"],
    )

    op.create_table(
        "postmortem_actions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "postmortem_id",
            sa.String(36),
            sa.ForeignKey("incident_postmortems.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "assignee_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "completed_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "updated_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'completed', 'cancelled')",
            name="ck_postmortem_actions_status",
        ),
    )
    op.create_index(
        "ix_postmortem_actions_organization_postmortem_status",
        "postmortem_actions",
        ["organization_id", "postmortem_id", "status"],
    )
    op.create_index(
        "ix_postmortem_actions_organization_due",
        "postmortem_actions",
        ["organization_id", "due_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_postmortem_actions_organization_due",
        table_name="postmortem_actions",
    )
    op.drop_index(
        "ix_postmortem_actions_organization_postmortem_status",
        table_name="postmortem_actions",
    )
    op.drop_table("postmortem_actions")
    op.drop_index(
        "ix_incident_postmortems_organization_status_created",
        table_name="incident_postmortems",
    )
    op.drop_table("incident_postmortems")
