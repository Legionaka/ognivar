"""Add tenant-scoped GitHub deployment integrations and event history."""

import json

import sqlalchemy as sa

from alembic import op

revision = "0007_github_deployments"
down_revision = "0006_notification_operations"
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
                                    'deployments:read', 'deployments:manage'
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
                            '"deployments:read"'::jsonb,
                            '"deployments:manage"'::jsonb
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
        deployment_scopes = {"deployments:read", "deployments:manage"}
        if add and legacy_full_access.issubset(current):
            current.extend(scope for scope in deployment_scopes if scope not in current)
        elif not add:
            current = [scope for scope in current if scope not in deployment_scopes]
        connection.execute(
            sa.update(api_keys).where(api_keys.c.id == row.id).values(scopes=current)
        )


def upgrade() -> None:
    op.create_table(
        "github_integrations",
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
        sa.Column("repository", sa.String(255), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id",
            "service_id",
            "repository",
            name="uq_github_integrations_org_service_repository",
        ),
    )
    op.create_index(
        "ix_github_integrations_organization_created",
        "github_integrations",
        ["organization_id", "created_at"],
    )
    op.create_table(
        "github_deployments",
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
        sa.Column(
            "integration_id",
            sa.String(36),
            sa.ForeignKey("github_integrations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("github_deployment_id", sa.String(64), nullable=False),
        sa.Column("repository", sa.String(255), nullable=False),
        sa.Column("sha", sa.String(64)),
        sa.Column("ref", sa.String(255)),
        sa.Column("environment", sa.String(120)),
        sa.Column("task", sa.String(120)),
        sa.Column("description", sa.String(500)),
        sa.Column("creator", sa.String(120)),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("target_url", sa.String(2048)),
        sa.Column("environment_url", sa.String(2048)),
        sa.Column("status_description", sa.String(500)),
        sa.Column("github_created_at", sa.DateTime(timezone=True)),
        sa.Column("github_updated_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "state IN ('queued', 'pending', 'in_progress', 'success', 'failure', "
            "'error', 'inactive')",
            name="ck_github_deployments_state",
        ),
        sa.UniqueConstraint(
            "integration_id",
            "github_deployment_id",
            name="uq_github_deployments_integration_deployment",
        ),
    )
    op.create_index(
        "ix_github_deployments_organization_created",
        "github_deployments",
        ["organization_id", "created_at"],
    )
    op.create_index(
        "ix_github_deployments_service_created",
        "github_deployments",
        ["service_id", "created_at"],
    )
    op.create_table(
        "github_deployment_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "organization_id",
            sa.String(36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "integration_id",
            sa.String(36),
            sa.ForeignKey("github_integrations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "deployment_id",
            sa.String(36),
            sa.ForeignKey("github_deployments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("github_delivery_id", sa.String(120), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("state", sa.String(32), nullable=False),
        sa.Column("description", sa.String(500)),
        sa.Column("target_url", sa.String(2048)),
        sa.Column("environment_url", sa.String(2048)),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "event_type IN ('deployment', 'deployment_status')",
            name="ck_github_deployment_events_type",
        ),
        sa.UniqueConstraint(
            "integration_id",
            "github_delivery_id",
            name="uq_github_deployment_events_integration_delivery",
        ),
    )
    op.create_index(
        "ix_github_deployment_events_deployment_received",
        "github_deployment_events",
        ["deployment_id", "received_at"],
    )
    _update_legacy_admin_scopes(add=True)


def downgrade() -> None:
    _update_legacy_admin_scopes(add=False)
    op.drop_index(
        "ix_github_deployment_events_deployment_received",
        table_name="github_deployment_events",
    )
    op.drop_table("github_deployment_events")
    op.drop_index("ix_github_deployments_service_created", table_name="github_deployments")
    op.drop_index("ix_github_deployments_organization_created", table_name="github_deployments")
    op.drop_table("github_deployments")
    op.drop_index(
        "ix_github_integrations_organization_created",
        table_name="github_integrations",
    )
    op.drop_table("github_integrations")
