"""Add on-call rotations and timed incident escalation."""

import json

import sqlalchemy as sa

from alembic import op

revision = "0018_oncall_escalation"
down_revision = "0017_deployment_correlation"
branch_labels = None
depends_on = None

def _update_legacy_oncall_scopes(add: bool) -> None:
    context = op.get_context()
    if context.as_sql:
        if context.dialect.name != "postgresql":
            raise RuntimeError("Offline on-call scope migration requires the PostgreSQL dialect.")
        if add:
            op.execute(
                sa.text(
                    """
                    UPDATE api_keys
                    SET scopes = (
                        api_keys.scopes::jsonb || COALESCE(
                            (
                                SELECT jsonb_agg(to_jsonb(missing.scope) ORDER BY missing.ordinal)
                                FROM unnest(ARRAY['oncall:manage', 'oncall:read']::text[])
                                    WITH ORDINALITY AS missing(scope, ordinal)
                                WHERE NOT (
                                    api_keys.scopes::jsonb
                                    @> jsonb_build_array(missing.scope)
                                )
                            ),
                            '[]'::jsonb
                        )
                    )::json
                    WHERE api_keys.scopes::jsonb @>
                        '["monitor:read", "monitor:write", "keys:manage"]'::jsonb
                    """
                )
            )
        else:
            op.execute(
                sa.text(
                    """
                    UPDATE api_keys
                    SET scopes = (
                        SELECT COALESCE(
                            jsonb_agg(existing.scope ORDER BY existing.ordinal), '[]'::jsonb
                        )
                        FROM jsonb_array_elements(api_keys.scopes::jsonb)
                            WITH ORDINALITY AS existing(scope, ordinal)
                        WHERE existing.scope NOT IN (
                            '"oncall:read"'::jsonb,
                            '"oncall:manage"'::jsonb
                        )
                    )::json
                    WHERE api_keys.scopes::jsonb @>
                        '["monitor:read", "monitor:write", "keys:manage"]'::jsonb
                    """
                )
            )
        return

    connection = op.get_bind()
    api_keys = sa.table(
        "api_keys",
        sa.column("id", sa.String(36)),
        sa.column("scopes", sa.JSON()),
    )
    broad_scopes = {"monitor:read", "monitor:write", "keys:manage"}
    oncall_scopes = {"oncall:read", "oncall:manage"}
    for row in connection.execute(sa.select(api_keys.c.id, api_keys.c.scopes)):
        scopes = row.scopes
        if isinstance(scopes, str):
            scopes = json.loads(scopes)
        current = list(scopes or [])
        current_set = set(current)
        if add and broad_scopes.issubset(current_set):
            current.extend(scope for scope in sorted(oncall_scopes) if scope not in current_set)
        elif not add and broad_scopes.issubset(current_set):
            current = [scope for scope in current if scope not in oncall_scopes]
        else:
            continue
        connection.execute(
            sa.update(api_keys).where(api_keys.c.id == row.id).values(scopes=current)
        )



def upgrade() -> None:
    op.create_table(
        "on_call_schedules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("rotation_interval_seconds", sa.Integer(), nullable=False),
        sa.Column("rotation_starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "rotation_interval_seconds BETWEEN 3600 AND 2678400",
            name="ck_on_call_schedules_rotation_interval",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["organizations.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "name",
            name="uq_on_call_schedules_organization_name",
        ),
    )
    op.create_index(
        "uq_on_call_schedules_organization_id",
        "on_call_schedules",
        ["organization_id", "id"],
        unique=True,
    )
    op.create_index(
        "ix_on_call_schedules_organization_enabled",
        "on_call_schedules",
        ["organization_id", "enabled"],
    )

    op.create_table(
        "on_call_schedule_members",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("schedule_id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("position >= 0", name="ck_on_call_schedule_members_position"),
        sa.ForeignKeyConstraint(
            ["organization_id", "schedule_id"],
            ["on_call_schedules.organization_id", "on_call_schedules.id"],
            name="fk_on_call_schedule_members_schedule_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "user_id"],
            ["organization_memberships.organization_id", "organization_memberships.user_id"],
            name="fk_on_call_schedule_members_membership_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "schedule_id",
            "user_id",
            name="uq_on_call_schedule_members_schedule_user",
        ),
        sa.UniqueConstraint(
            "schedule_id",
            "position",
            name="uq_on_call_schedule_members_schedule_position",
        ),
    )
    op.create_index(
        "ix_on_call_schedule_members_organization_schedule",
        "on_call_schedule_members",
        ["organization_id", "schedule_id"],
    )

    op.create_table(
        "incident_escalation_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("service_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            name="fk_incident_escalation_policies_service_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "organization_id",
            "service_id",
            name="uq_incident_escalation_policies_service",
        ),
    )
    op.create_index(
        "uq_incident_escalation_policies_organization_id",
        "incident_escalation_policies",
        ["organization_id", "id"],
        unique=True,
    )
    op.create_index(
        "ix_incident_escalation_policies_organization_enabled",
        "incident_escalation_policies",
        ["organization_id", "enabled"],
    )

    op.create_table(
        "incident_escalation_steps",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=False),
        sa.Column("schedule_id", sa.String(length=36), nullable=False),
        sa.Column("step_number", sa.Integer(), nullable=False),
        sa.Column("delay_seconds", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "step_number BETWEEN 1 AND 10",
            name="ck_incident_escalation_steps_number",
        ),
        sa.CheckConstraint(
            "delay_seconds BETWEEN 0 AND 604800",
            name="ck_incident_escalation_steps_delay",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            [
                "incident_escalation_policies.organization_id",
                "incident_escalation_policies.id",
            ],
            name="fk_incident_escalation_steps_policy_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "schedule_id"],
            ["on_call_schedules.organization_id", "on_call_schedules.id"],
            name="fk_incident_escalation_steps_schedule_tenant",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "policy_id",
            "step_number",
            name="uq_incident_escalation_steps_policy_number",
        ),
    )
    op.create_index(
        "ix_incident_escalation_steps_organization_policy",
        "incident_escalation_steps",
        ["organization_id", "policy_id"],
    )

    op.create_table(
        "incident_escalations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("organization_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("policy_id", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("current_step_number", sa.Integer(), nullable=False),
        sa.Column("next_escalation_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_escalated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancellation_reason", sa.String(length=40), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'completed', 'cancelled')",
            name="ck_incident_escalations_status",
        ),
        sa.CheckConstraint(
            "current_step_number BETWEEN 1 AND 10",
            name="ck_incident_escalations_current_step",
        ),
        sa.CheckConstraint(
            "(status = 'active' AND next_escalation_at IS NOT NULL "
            "AND completed_at IS NULL AND cancelled_at IS NULL) OR "
            "(status = 'completed' AND next_escalation_at IS NULL "
            "AND completed_at IS NOT NULL AND cancelled_at IS NULL) OR "
            "(status = 'cancelled' AND next_escalation_at IS NULL "
            "AND cancelled_at IS NOT NULL AND completed_at IS NULL)",
            name="ck_incident_escalations_state_timestamps",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id", "organization_id"],
            ["incidents.id", "incidents.organization_id"],
            name="fk_incident_escalations_incident_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "policy_id"],
            [
                "incident_escalation_policies.organization_id",
                "incident_escalation_policies.id",
            ],
            name="fk_incident_escalations_policy_tenant",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", name="uq_incident_escalations_incident"),
    )
    op.create_index(
        "ix_incident_escalations_due",
        "incident_escalations",
        ["status", "next_escalation_at"],
    )
    op.create_index(
        "ix_incident_escalations_organization_status",
        "incident_escalations",
        ["organization_id", "status"],
    )

    with op.batch_alter_table("incident_events") as batch_op:
        batch_op.drop_constraint("ck_incident_events_type", type_="check")
        batch_op.create_check_constraint(
            "ck_incident_events_type",
            "event_type IN ('opened', 'acknowledged', 'resolved', 'deployment_correlated', "
            "'escalation_started', 'escalated', 'escalation_cancelled', 'escalation_completed')",
        )

    _update_legacy_oncall_scopes(add=True)


def downgrade() -> None:
    op.execute(
        "DELETE FROM incident_events WHERE event_type IN "
        "('escalation_started', 'escalated', 'escalation_cancelled', 'escalation_completed')"
    )
    with op.batch_alter_table("incident_events") as batch_op:
        batch_op.drop_constraint("ck_incident_events_type", type_="check")
        batch_op.create_check_constraint(
            "ck_incident_events_type",
            "event_type IN ('opened', 'acknowledged', 'resolved', 'deployment_correlated')",
        )

    op.drop_index("ix_incident_escalations_organization_status", table_name="incident_escalations")
    op.drop_index("ix_incident_escalations_due", table_name="incident_escalations")
    op.drop_table("incident_escalations")

    op.drop_index(
        "ix_incident_escalation_steps_organization_policy",
        table_name="incident_escalation_steps",
    )
    op.drop_table("incident_escalation_steps")

    op.drop_index(
        "ix_incident_escalation_policies_organization_enabled",
        table_name="incident_escalation_policies",
    )
    op.drop_index(
        "uq_incident_escalation_policies_organization_id",
        table_name="incident_escalation_policies",
    )
    op.drop_table("incident_escalation_policies")

    op.drop_index(
        "ix_on_call_schedule_members_organization_schedule",
        table_name="on_call_schedule_members",
    )
    op.drop_table("on_call_schedule_members")

    op.drop_index("ix_on_call_schedules_organization_enabled", table_name="on_call_schedules")
    op.drop_index("uq_on_call_schedules_organization_id", table_name="on_call_schedules")
    op.drop_table("on_call_schedules")

    _update_legacy_oncall_scopes(add=False)
