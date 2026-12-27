"""Add the persistent foundation for service level objectives."""

import json

import sqlalchemy as sa

from alembic import op

revision = "0010_service_level_objectives"
down_revision = "0009_telemetry_ingestion"
branch_labels = None
depends_on = None


def _update_legacy_slo_scopes(add: bool) -> None:
    context = op.get_context()
    if context.as_sql:
        if context.dialect.name != "postgresql":
            raise RuntimeError("Offline SLO scope migration requires the PostgreSQL dialect.")
        if add:
            op.execute(
                sa.text(
                    """
                    UPDATE api_keys
                    SET scopes = (
                        api_keys.scopes::jsonb || COALESCE(
                            (
                                SELECT jsonb_agg(to_jsonb(missing.scope) ORDER BY missing.ordinal)
                                FROM unnest(ARRAY['slos:read', 'slos:write']::text[])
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
                            '"slos:read"'::jsonb,
                            '"slos:write"'::jsonb
                        )
                    )::json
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
    slo_scopes = {"slos:read", "slos:write"}
    for row in connection.execute(sa.select(api_keys.c.id, api_keys.c.scopes)):
        scopes = row.scopes
        if isinstance(scopes, str):
            scopes = json.loads(scopes)
        current = list(scopes or [])
        if add and broad_scopes.issubset(current):
            current.extend(scope for scope in sorted(slo_scopes) if scope not in current)
        elif not add:
            current = [scope for scope in current if scope not in slo_scopes]
        connection.execute(
            sa.update(api_keys).where(api_keys.c.id == row.id).values(scopes=current)
        )


def upgrade() -> None:
    op.create_index(
        "uq_services_organization_service",
        "services",
        ["organization_id", "id"],
        unique=True,
    )
    op.create_table(
        "service_level_objectives",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("service_id", sa.String(36), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("indicator_type", sa.String(16), nullable=False),
        sa.Column("target_percentage", sa.Numeric(7, 5), nullable=False),
        sa.Column("window_days", sa.Integer(), nullable=False),
        sa.Column("latency_threshold_ms", sa.Integer(), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "indicator_type IN ('availability', 'latency')",
            name="ck_service_level_objectives_indicator_type",
        ),
        sa.CheckConstraint(
            "target_percentage > 0 AND target_percentage < 100",
            name="ck_service_level_objectives_target_percentage",
        ),
        sa.CheckConstraint(
            "window_days IN (7, 30, 90)",
            name="ck_service_level_objectives_window_days",
        ),
        sa.CheckConstraint(
            "(indicator_type = 'availability' AND latency_threshold_ms IS NULL) OR "
            "(indicator_type = 'latency' AND latency_threshold_ms IS NOT NULL "
            "AND latency_threshold_ms > 0)",
            name="ck_service_level_objectives_latency_threshold",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            ondelete="CASCADE",
            name="fk_service_level_objectives_service_tenant",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "service_id",
            "name",
            name="uq_service_level_objectives_organization_service_name",
        ),
    )
    op.create_index(
        "ix_slos_organization_service_enabled",
        "service_level_objectives",
        ["organization_id", "service_id", "is_enabled"],
    )
    _update_legacy_slo_scopes(add=True)


def downgrade() -> None:
    _update_legacy_slo_scopes(add=False)
    op.drop_index("ix_slos_organization_service_enabled", table_name="service_level_objectives")
    op.drop_table("service_level_objectives")
    op.drop_index("uq_services_organization_service", table_name="services")
