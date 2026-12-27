"""Persist SLO alert evaluation state and lifecycle transitions."""

import sqlalchemy as sa

from alembic import op

revision = "0012_slo_alert_state"
down_revision = "0011_slo_alert_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "slo_alert_states",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("policy_id", sa.String(36), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("short_burn_rate", sa.Numeric(14, 5), nullable=True),
        sa.Column("long_burn_rate", sa.Numeric(14, 5), nullable=True),
        sa.Column(
            "short_total_checks",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "long_total_checks",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("last_evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_evaluation_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "transition_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('normal', 'firing')",
            name="ck_slo_alert_states_status",
        ),
        sa.CheckConstraint(
            "short_total_checks >= 0 AND long_total_checks >= 0",
            name="ck_slo_alert_states_check_counts",
        ),
        sa.CheckConstraint(
            "transition_count >= 0",
            name="ck_slo_alert_states_transition_count",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["slo_alert_policies.id"],
            ondelete="CASCADE",
            name="fk_slo_alert_states_policy",
        ),
        sa.UniqueConstraint("policy_id", name="uq_slo_alert_states_policy"),
    )
    op.create_index(
        "ix_slo_alert_states_due",
        "slo_alert_states",
        ["next_evaluation_at", "status"],
    )

    op.create_table(
        "slo_alert_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("alert_state_id", sa.String(36), nullable=False),
        sa.Column("transition_number", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(16), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('firing', 'resolved')",
            name="ck_slo_alert_events_type",
        ),
        sa.CheckConstraint(
            "transition_number > 0",
            name="ck_slo_alert_events_transition_number",
        ),
        sa.ForeignKeyConstraint(
            ["alert_state_id"],
            ["slo_alert_states.id"],
            ondelete="CASCADE",
            name="fk_slo_alert_events_state",
        ),
        sa.UniqueConstraint(
            "alert_state_id",
            "transition_number",
            name="uq_slo_alert_events_state_transition",
        ),
    )
    op.create_index(
        "ix_slo_alert_events_state_created",
        "slo_alert_events",
        ["alert_state_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_slo_alert_events_state_created", table_name="slo_alert_events")
    op.drop_table("slo_alert_events")
    op.drop_index("ix_slo_alert_states_due", table_name="slo_alert_states")
    op.drop_table("slo_alert_states")
