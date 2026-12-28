"""Add per-service incident thresholds and flapping detection state."""

import sqlalchemy as sa

from alembic import op

revision = "0016_incident_detection_thresholds"
down_revision = "0015_application_rate_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("services") as batch_op:
        batch_op.add_column(
            sa.Column(
                "failure_threshold",
                sa.Integer(),
                server_default=sa.text("2"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "recovery_threshold",
                sa.Integer(),
                server_default=sa.text("2"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "consecutive_failure_count",
                sa.Integer(),
                server_default=sa.text("0"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "consecutive_success_count",
                sa.Integer(),
                server_default=sa.text("0"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "flapping_detection_enabled",
                sa.Boolean(),
                server_default=sa.true(),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "flapping_window_seconds",
                sa.Integer(),
                server_default=sa.text("600"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "flapping_transition_threshold",
                sa.Integer(),
                server_default=sa.text("4"),
                nullable=False,
            )
        )
        batch_op.add_column(
            sa.Column(
                "is_flapping",
                sa.Boolean(),
                server_default=sa.false(),
                nullable=False,
            )
        )
        batch_op.add_column(sa.Column("flapping_since", sa.DateTime(timezone=True)))
        batch_op.create_check_constraint(
            "ck_services_failure_threshold_range",
            "failure_threshold BETWEEN 1 AND 10",
        )
        batch_op.create_check_constraint(
            "ck_services_recovery_threshold_range",
            "recovery_threshold BETWEEN 1 AND 10",
        )
        batch_op.create_check_constraint(
            "ck_services_streak_counts_nonnegative",
            "consecutive_failure_count >= 0 AND consecutive_success_count >= 0",
        )
        batch_op.create_check_constraint(
            "ck_services_streaks_mutually_exclusive",
            "consecutive_failure_count = 0 OR consecutive_success_count = 0",
        )
        batch_op.create_check_constraint(
            "ck_services_flapping_window_range",
            "flapping_window_seconds BETWEEN 60 AND 3600",
        )
        batch_op.create_check_constraint(
            "ck_services_flapping_transition_range",
            "flapping_transition_threshold BETWEEN 2 AND 20",
        )
        batch_op.create_check_constraint(
            "ck_services_flapping_state_consistent",
            "(is_flapping AND flapping_since IS NOT NULL) OR "
            "(NOT is_flapping AND flapping_since IS NULL)",
        )


def downgrade() -> None:
    with op.batch_alter_table("services") as batch_op:
        batch_op.drop_constraint("ck_services_flapping_state_consistent", type_="check")
        batch_op.drop_constraint("ck_services_flapping_transition_range", type_="check")
        batch_op.drop_constraint("ck_services_flapping_window_range", type_="check")
        batch_op.drop_constraint("ck_services_streaks_mutually_exclusive", type_="check")
        batch_op.drop_constraint("ck_services_streak_counts_nonnegative", type_="check")
        batch_op.drop_constraint("ck_services_recovery_threshold_range", type_="check")
        batch_op.drop_constraint("ck_services_failure_threshold_range", type_="check")
        batch_op.drop_column("flapping_since")
        batch_op.drop_column("is_flapping")
        batch_op.drop_column("flapping_transition_threshold")
        batch_op.drop_column("flapping_window_seconds")
        batch_op.drop_column("flapping_detection_enabled")
        batch_op.drop_column("consecutive_success_count")
        batch_op.drop_column("consecutive_failure_count")
        batch_op.drop_column("recovery_threshold")
        batch_op.drop_column("failure_threshold")
