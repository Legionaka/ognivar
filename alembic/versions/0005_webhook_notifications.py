"""Add tenant-scoped webhook endpoints and a durable notification outbox."""

import json

import sqlalchemy as sa

from alembic import op

revision = "0005_webhook_notifications"
down_revision = "0004_incidents"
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
                                    'notifications:read', 'notifications:manage'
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
                            '"notifications:read"'::jsonb,
                            '"notifications:manage"'::jsonb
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
        if add and legacy_full_access.issubset(current):
            for scope in ("notifications:read", "notifications:manage"):
                if scope not in current:
                    current.append(scope)
        elif not add:
            current = [
                scope
                for scope in current
                if scope not in {"notifications:read", "notifications:manage"}
            ]
        connection.execute(
            sa.update(api_keys).where(api_keys.c.id == row.id).values(scopes=current)
        )


def upgrade() -> None:
    op.create_table(
        "webhook_endpoints",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.Column("event_types", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id", "name", name="uq_webhook_endpoints_organization_name"
        ),
    )
    op.create_index(
        "ix_webhook_endpoints_organization_created",
        "webhook_endpoints",
        ["organization_id", "created_at"],
    )
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "endpoint_id",
            sa.String(36),
            sa.ForeignKey("webhook_endpoints.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "incident_id",
            sa.String(36),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(40), nullable=False),
        sa.Column("idempotency_key", sa.String(180), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("locked_at", sa.DateTime(timezone=True)),
        sa.Column("delivered_at", sa.DateTime(timezone=True)),
        sa.Column("response_status_code", sa.Integer()),
        sa.Column("last_error", sa.String(120)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'delivering', 'delivered', 'dead', 'cancelled')",
            name="ck_notification_deliveries_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_notification_deliveries_attempt_count"),
        sa.UniqueConstraint(
            "endpoint_id",
            "idempotency_key",
            name="uq_notification_deliveries_endpoint_idempotency",
        ),
    )
    op.create_index(
        "ix_notification_deliveries_claim",
        "notification_deliveries",
        ["status", "available_at", "created_at"],
    )
    op.create_index(
        "ix_notification_deliveries_organization_created",
        "notification_deliveries",
        ["organization_id", "created_at"],
    )
    _update_legacy_admin_scopes(add=True)


def downgrade() -> None:
    _update_legacy_admin_scopes(add=False)
    op.drop_index(
        "ix_notification_deliveries_organization_created",
        table_name="notification_deliveries",
    )
    op.drop_index("ix_notification_deliveries_claim", table_name="notification_deliveries")
    op.drop_table("notification_deliveries")
    op.drop_index(
        "ix_webhook_endpoints_organization_created",
        table_name="webhook_endpoints",
    )
    op.drop_table("webhook_endpoints")
