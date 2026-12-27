"""Add tenant-scoped telemetry metrics, series, and points."""

import json

import sqlalchemy as sa

from alembic import op

revision = "0009_telemetry_ingestion"
down_revision = "0008_incident_postmortems"
branch_labels = None
depends_on = None


def _update_legacy_admin_scopes(add: bool) -> None:
    context = op.get_context()
    if context.as_sql:
        if context.dialect.name != "postgresql":
            raise RuntimeError(
                "Offline legacy API-key scope migration requires the PostgreSQL dialect."
            )
        if add:
            op.execute(
                sa.text(
                    """
                    UPDATE api_keys
                    SET scopes = (
                        api_keys.scopes::jsonb || COALESCE(
                            (
                                SELECT jsonb_agg(to_jsonb(missing.scope) ORDER BY missing.ordinal)
                                FROM unnest(ARRAY[
                                    'telemetry:read', 'telemetry:write'
                                ]::text[]) WITH ORDINALITY AS missing(scope, ordinal)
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
                            '"telemetry:read"'::jsonb,
                            '"telemetry:write"'::jsonb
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
    for row in connection.execute(sa.select(api_keys.c.id, api_keys.c.scopes)):
        scopes = row.scopes
        if isinstance(scopes, str):
            scopes = json.loads(scopes)
        current = list(scopes or [])
        legacy_full_access = {"monitor:read", "monitor:write", "keys:manage"}
        telemetry_scopes = {"telemetry:read", "telemetry:write"}
        if add and legacy_full_access.issubset(current):
            current.extend(scope for scope in telemetry_scopes if scope not in current)
        elif not add:
            current = [scope for scope in current if scope not in telemetry_scopes]
        connection.execute(
            sa.update(api_keys).where(api_keys.c.id == row.id).values(scopes=current)
        )


def upgrade() -> None:
    op.create_table(
        "telemetry_metrics",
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
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("metric_type", sa.String(16), nullable=False),
        sa.Column("unit", sa.String(32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "metric_type IN ('gauge', 'counter')",
            name="ck_telemetry_metrics_type",
        ),
        sa.UniqueConstraint(
            "organization_id",
            "service_id",
            "name",
            name="uq_telemetry_metrics_organization_service_name",
        ),
    )
    op.create_index(
        "ix_telemetry_metrics_service_created",
        "telemetry_metrics",
        ["organization_id", "service_id", "created_at"],
    )

    op.create_table(
        "telemetry_series",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "metric_id",
            sa.String(36),
            sa.ForeignKey("telemetry_metrics.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("attributes", sa.JSON(), nullable=False),
        sa.Column("attributes_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "metric_id",
            "attributes_hash",
            name="uq_telemetry_series_metric_attributes",
        ),
    )

    op.create_table(
        "telemetry_points",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "series_id",
            sa.String(36),
            sa.ForeignKey("telemetry_series.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("value", sa.Float(), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "series_id",
            "observed_at",
            name="uq_telemetry_points_series_observed",
        ),
    )
    op.create_index(
        "ix_telemetry_points_observed",
        "telemetry_points",
        ["observed_at"],
    )

    _update_legacy_admin_scopes(add=True)


def downgrade() -> None:
    _update_legacy_admin_scopes(add=False)
    op.drop_index("ix_telemetry_points_observed", table_name="telemetry_points")
    op.drop_table("telemetry_points")
    op.drop_table("telemetry_series")
    op.drop_index(
        "ix_telemetry_metrics_service_created",
        table_name="telemetry_metrics",
    )
    op.drop_table("telemetry_metrics")
