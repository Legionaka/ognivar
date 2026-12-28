import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError

from alembic import command


def _json_value(value):
    return json.loads(value) if isinstance(value, str) else value


def test_tenant_migration_preserves_existing_services(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy.sqlite"
    database_url = f"sqlite:///{database_path}"
    monkeypatch.setenv("DATABASE_URL", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    repository_root = Path(__file__).resolve().parents[1]
    config = Config(str(repository_root / "alembic.ini"))
    config.set_main_option("script_location", str(repository_root / "alembic"))
    engine = None

    try:
        command.upgrade(config, "0001_initial")
        engine = create_engine(database_url)
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO services (
                        id, name, url, monitor_interval_seconds, timeout_seconds,
                        monitor_enabled, current_status, next_check_at, created_at, updated_at
                    ) VALUES (
                        'legacy-service', 'Legacy monitor', 'https://example.com',
                        60, 8.0, 1, 'unknown',
                        '2026-12-23 00:00:00', '2026-12-23 00:00:00',
                        '2026-12-23 00:00:00'
                    )
                    """
                )
            )

        command.upgrade(config, "0004_incidents")
        with engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO api_keys (
                        id, organization_id, name, key_prefix, key_hash, scopes, created_at
                    ) VALUES
                    (
                        'legacy-admin-key',
                        '00000000-0000-4000-8000-000000000001',
                        'Legacy narrow key manager',
                        'legacy-admin',
                        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                        '["keys:manage"]',
                        '2026-12-23 00:00:00'
                    ),
                    (
                        'legacy-full-admin-key',
                        '00000000-0000-4000-8000-000000000001',
                        'Legacy full administrator',
                        'legacy-full',
                        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                        '["monitor:read", "monitor:write", "keys:manage"]',
                        '2026-12-23 00:00:00'
                    ),
                    (
                        'legacy-narrow-oncall-key',
                        '00000000-0000-4000-8000-000000000001',
                        'Legacy on-call read only',
                        'legacy-oncall',
                        'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                        '["oncall:read"]',
                        '2026-12-23 00:00:00'
                    )
                    """
                )
            )
        command.upgrade(config, "head")
        with engine.connect() as connection:
            organization = connection.execute(
                text("SELECT id, name, slug FROM organizations WHERE slug = 'default'")
            ).one()
            service = connection.execute(
                text(
                    "SELECT id, organization_id, failure_threshold, recovery_threshold, "
                    "consecutive_failure_count, consecutive_success_count, "
                    "flapping_detection_enabled, flapping_window_seconds, "
                    "flapping_transition_threshold, is_flapping, flapping_since "
                    "FROM services WHERE id = 'legacy-service'"
                )
            ).one()
            api_key_count = connection.execute(text("SELECT COUNT(*) FROM api_keys")).scalar_one()
            legacy_scopes = json.loads(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'legacy-admin-key'")
                ).scalar_one()
            )
            legacy_full_scopes = json.loads(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'legacy-full-admin-key'")
                ).scalar_one()
            )
            legacy_narrow_oncall_scopes = json.loads(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'legacy-narrow-oncall-key'")
                ).scalar_one()
            )
            users_exists = connection.execute(
                text("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'users'")
            ).scalar_one()
            membership_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'organization_memberships'"
                )
            ).scalar_one()
            incidents_exists = connection.execute(
                text("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='incidents'")
            ).scalar_one()
            webhook_endpoints_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'webhook_endpoints'"
                )
            ).scalar_one()
            notification_deliveries_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'notification_deliveries'"
                )
            ).scalar_one()
            slo_alert_policies_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'slo_alert_policies'"
                )
            ).scalar_one()
            on_call_tables = {
                table_name: connection.execute(
                    text("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=:name"),
                    {"name": table_name},
                ).scalar_one()
                for table_name in (
                    "on_call_schedules",
                    "on_call_schedule_members",
                    "incident_escalation_policies",
                    "incident_escalation_steps",
                    "incident_escalations",
                )
            }
            notification_delivery_columns = {
                row[1]
                for row in connection.execute(text("PRAGMA table_info(notification_deliveries)"))
            }
            incident_events_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'incident_events'"
                )
            ).scalar_one()
            incident_indexes = {
                row[1] for row in connection.execute(text("PRAGMA index_list('incidents')"))
            }
            github_integrations_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name='github_integrations'"
                )
            ).scalar_one()
            github_deployments_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name='github_deployments'"
                )
            ).scalar_one()
            github_deployment_events_exists = connection.execute(
                text(
                    "SELECT COUNT(*) FROM sqlite_master "
                    "WHERE type='table' AND name='github_deployment_events'"
                )
            ).scalar_one()
            api_key_columns = {
                row[1] for row in connection.execute(text("PRAGMA table_info(api_keys)"))
            }

        assert organization.name == "Default Organization"
        assert service.organization_id == organization.id
        assert service.failure_threshold == 2
        assert service.recovery_threshold == 2
        assert service.consecutive_failure_count == 0
        assert service.consecutive_success_count == 0
        assert service.flapping_detection_enabled == 1
        assert service.flapping_window_seconds == 600
        assert service.flapping_transition_threshold == 4
        assert service.is_flapping == 0
        assert service.flapping_since is None
        assert api_key_count == 3
        assert set(legacy_scopes) == {"keys:manage"}
        assert set(legacy_narrow_oncall_scopes) == {"oncall:read"}
        assert set(legacy_full_scopes) == {
            "monitor:read",
            "monitor:write",
            "keys:manage",
            "notifications:read",
            "notifications:manage",
            "deployments:read",
            "deployments:manage",
            "telemetry:read",
            "telemetry:write",
            "slos:read",
            "slos:write",
            "oncall:read",
            "oncall:manage",
        }
        assert users_exists == 1
        assert membership_exists == 1
        assert incidents_exists == 1
        assert incident_events_exists == 1
        assert webhook_endpoints_exists == 1
        assert notification_deliveries_exists == 1
        assert slo_alert_policies_exists == 1
        assert set(on_call_tables.values()) == {1}
        assert "manual_retry_count" in notification_delivery_columns
        assert github_integrations_exists == 1
        assert github_deployments_exists == 1
        assert github_deployment_events_exists == 1
        assert "uq_incidents_active_service" in incident_indexes
        assert "created_by_user_id" in api_key_columns

        command.downgrade(config, "0004_incidents")
        with engine.connect() as connection:
            downgraded_scopes = json.loads(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'legacy-full-admin-key'")
                ).scalar_one()
            )
        assert set(downgraded_scopes) == {"monitor:read", "monitor:write", "keys:manage"}
        with engine.connect() as connection:
            narrow_downgraded_scopes = json.loads(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'legacy-narrow-oncall-key'")
                ).scalar_one()
            )
        assert set(narrow_downgraded_scopes) == {"oncall:read"}
    finally:
        if engine is not None:
            engine.dispose()
        get_settings.cache_clear()


def test_postgresql_offline_upgrade_generates_complete_chain(monkeypatch):
    database_url = "postgresql+psycopg://localhost/ognivar"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    repository_root = Path(__file__).resolve().parents[1]
    output = StringIO()
    config = Config(str(repository_root / "alembic.ini"), output_buffer=output)
    config.set_main_option("script_location", str(repository_root / "alembic"))

    try:
        command.upgrade(config, "head", sql=True)
        generated_sql = output.getvalue()

        organization_backfill = (
            "UPDATE services SET organization_id = '00000000-0000-4000-8000-000000000001'"
        )
        assert organization_backfill in generated_sql
        upgrade_marker = (
            "-- Running upgrade 0006_notification_operations -> 0007_github_deployments"
        )
        assert upgrade_marker in generated_sql
        assert "CREATE TABLE github_deployments" in generated_sql
        assert "0007_github_deployments -> 0008_incident_postmortems" in generated_sql
        assert "0008_incident_postmortems -> 0009_telemetry_ingestion" in generated_sql
        assert "0009_telemetry_ingestion -> 0010_service_level_objectives" in generated_sql
        assert "0010_service_level_objectives -> 0011_slo_alert_policies" in generated_sql
        assert "CREATE TABLE incident_postmortems" in generated_sql
        assert "CREATE TABLE postmortem_actions" in generated_sql
        assert "CREATE TABLE telemetry_metrics" in generated_sql
        assert "CREATE TABLE telemetry_series" in generated_sql
        assert "CREATE TABLE telemetry_points" in generated_sql
        assert "CREATE TABLE service_level_objectives" in generated_sql
        assert "CREATE TABLE slo_alert_policies" in generated_sql
        assert "uq_slos_id_organization_service" in generated_sql
        assert "fk_slo_alert_policies_slo_tenant_service" in generated_sql
        assert "ck_slo_alert_policies_window_order" in generated_sql
        assert "uq_incident_postmortems_incident" in generated_sql
        assert "uq_telemetry_points_series_observed" in generated_sql
        assert "ck_postmortem_actions_status" in generated_sql
        assert "UPDATE api_keys" in generated_sql
        assert "notifications:manage" in generated_sql
        assert "deployments:manage" in generated_sql
        assert "telemetry:read" in generated_sql
        assert "telemetry:write" in generated_sql
        assert "slos:read" in generated_sql
        assert "slos:write" in generated_sql
        assert "ck_service_level_objectives_latency_threshold" in generated_sql
        assert "0015_application_rate_limits -> 0016_incident_detection" in generated_sql
        assert "ck_services_failure_threshold_range" in generated_sql
        assert "ck_services_recovery_threshold_range" in generated_sql
        assert "ck_services_flapping_state_consistent" in generated_sql
        assert "0016_incident_detection -> 0017_deployment_correlation" in generated_sql
        assert "CREATE TABLE incident_deployments" in generated_sql
        assert "uq_incident_deployments_incident_deployment" in generated_sql
        assert "fk_incident_deployments_incident_tenant" in generated_sql
        assert "fk_incident_deployments_deployment_tenant" in generated_sql
        assert "deployment_correlated" in generated_sql
        assert "0017_deployment_correlation -> 0018_oncall_escalation" in generated_sql
        assert "0018_oncall_escalation -> 0019_incident_communications" in generated_sql
        assert "CREATE TABLE email_notification_preferences" in generated_sql
        assert "CREATE TABLE email_notification_deliveries" in generated_sql
        assert "CREATE TABLE incident_updates" in generated_sql
        assert "fk_email_notification_preferences_membership_tenant" in generated_sql
        assert "fk_email_notification_deliveries_membership_tenant" in generated_sql
        assert "fk_incident_updates_incident_tenant" in generated_sql
        assert "uq_email_notification_deliveries_recipient_idempotency" in generated_sql
        assert "ck_incident_updates_status" in generated_sql
        assert "CREATE TABLE on_call_schedules" in generated_sql
        assert "CREATE TABLE on_call_schedule_members" in generated_sql
        assert "CREATE TABLE incident_escalation_policies" in generated_sql
        assert "CREATE TABLE incident_escalation_steps" in generated_sql
        assert "CREATE TABLE incident_escalations" in generated_sql
        assert "fk_on_call_schedule_members_membership_tenant" in generated_sql
        assert "fk_incident_escalations_incident_tenant" in generated_sql
        assert "oncall:read" in generated_sql
        assert "oncall:manage" in generated_sql
        assert "0019_incident_communications -> 0020_identity_lifecycle_security" in generated_sql
        assert "email_verified_at" in generated_sql
        assert "CREATE TABLE email_verification_tokens" in generated_sql
        assert "CREATE TABLE password_reset_tokens" in generated_sql
        assert "CREATE TABLE identity_email_deliveries" in generated_sql
        assert "fk_email_verification_tokens_user" in generated_sql
        assert "fk_password_reset_tokens_user" in generated_sql
        assert "fk_identity_email_deliveries_user" in generated_sql
        assert "ux_email_verification_tokens_token_hash" in generated_sql
        assert "ux_password_reset_tokens_token_hash" in generated_sql
        assert "uq_email_verification_tokens_outstanding_user" in generated_sql
        assert "uq_password_reset_tokens_outstanding_user" in generated_sql
        assert "uq_identity_email_deliveries_user_idempotency" in generated_sql
        assert "ck_identity_email_deliveries_status" in generated_sql
        assert "consumed_at IS NULL AND revoked_at IS NULL" in generated_sql

        output.seek(0)
        output.truncate(0)
        command.downgrade(config, "head:0017_deployment_correlation", sql=True)
        generated_sql = output.getvalue()
        assert "jsonb_array_elements" in generated_sql
        assert "'\"oncall:manage\"'::jsonb" in generated_sql
        assert "'\"oncall:read\"'::jsonb" in generated_sql
        assert "DROP TABLE identity_email_deliveries" in generated_sql
        assert "DROP TABLE password_reset_tokens" in generated_sql
        assert "DROP TABLE email_verification_tokens" in generated_sql
        assert "0020_identity_lifecycle_security -> 0019_incident_communications" in generated_sql

        output.seek(0)
        output.truncate(0)
        command.downgrade(config, "0011_slo_alert_policies:0004_incidents", sql=True)
        generated_sql = output.getvalue()
        assert "jsonb_array_elements" in generated_sql
        assert "'\"deployments:manage\"'::jsonb" in generated_sql
        assert "'\"telemetry:write\"'::jsonb" in generated_sql
        assert "'\"slos:write\"'::jsonb" in generated_sql
    finally:
        get_settings.cache_clear()


def test_postgresql_online_postmortem_migration_upgrade_and_downgrade(monkeypatch):
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    from app.config import get_settings

    schema_name = f"ognivar_migration_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url)
    migration_engine = None
    get_settings.cache_clear()

    try:
        with admin_engine.begin() as connection:
            server_version = connection.execute(text("SHOW server_version_num")).scalar_one()
            if not str(server_version).startswith("17"):
                pytest.skip("Online migration validation requires PostgreSQL 17.")
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))

        isolated_url = make_url(database_url).update_query_dict(
            {"options": f"-csearch_path={schema_name}"}
        )
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", isolated_database_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_database_url)
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        config = Config(str(repository_root / "alembic.ini"))
        config.set_main_option("script_location", str(repository_root / "alembic"))
        migration_engine = create_engine(isolated_database_url)

        command.upgrade(config, "head")
        inspector = inspect(migration_engine)
        on_call_tables = {
            "on_call_schedules",
            "on_call_schedule_members",
            "incident_escalation_policies",
            "incident_escalation_steps",
            "incident_escalations",
        }
        assert all(inspector.has_table(table_name) for table_name in on_call_tables)
        communication_tables = {
            "email_notification_preferences",
            "email_notification_deliveries",
            "incident_updates",
        }
        assert all(inspector.has_table(table_name) for table_name in communication_tables)
        incident_update_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("incident_updates")
        }
        assert incident_update_foreign_keys == {
            (("incident_id", "organization_id"), "incidents", ("id", "organization_id"), "CASCADE"),
            (("created_by_user_id",), "users", ("id",), "SET NULL"),
        }
        email_delivery_constraints = {
            constraint["name"]
            for constraint in inspector.get_check_constraints("email_notification_deliveries")
        }
        assert email_delivery_constraints == {
            "ck_email_notification_deliveries_status",
            "ck_email_notification_deliveries_attempt_count",
            "ck_email_notification_deliveries_event_type",
        }

        on_call_member_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("on_call_schedule_members")
        }
        assert on_call_member_foreign_keys == {
            (
                ("organization_id", "schedule_id"),
                "on_call_schedules",
                ("organization_id", "id"),
                "CASCADE",
            ),
            (
                ("organization_id", "user_id"),
                "organization_memberships",
                ("organization_id", "user_id"),
                "CASCADE",
            ),
        }
        escalation_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("incident_escalations")
        }
        assert escalation_foreign_keys == {
            (
                ("incident_id", "organization_id"),
                "incidents",
                ("id", "organization_id"),
                "CASCADE",
            ),
            (
                ("organization_id", "policy_id"),
                "incident_escalation_policies",
                ("organization_id", "id"),
                "CASCADE",
            ),
        }
        escalation_constraints = {
            constraint["name"]
            for table_name in (
                "on_call_schedules",
                "on_call_schedule_members",
                "incident_escalation_steps",
                "incident_escalations",
            )
            for constraint in inspector.get_check_constraints(table_name)
        }
        assert escalation_constraints == {
            "ck_on_call_schedules_rotation_interval",
            "ck_on_call_schedule_members_position",
            "ck_incident_escalation_steps_number",
            "ck_incident_escalation_steps_delay",
            "ck_incident_escalations_status",
            "ck_incident_escalations_current_step",
            "ck_incident_escalations_state_timestamps",
        }
        assert "ck_incident_events_type" in {
            constraint["name"] for constraint in inspector.get_check_constraints("incident_events")
        }

        postmortem_foreign_keys = {
            (
                "incident_postmortems",
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("incident_postmortems")
        }
        action_foreign_keys = {
            (
                "postmortem_actions",
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("postmortem_actions")
        }
        index_names = {
            index["name"]
            for table_name in ("incident_postmortems", "postmortem_actions")
            for index in inspector.get_indexes(table_name)
        }
        constraint_names = {
            constraint["name"]
            for table_name in ("incident_postmortems", "postmortem_actions")
            for constraint in inspector.get_check_constraints(table_name)
        }
        unique_names = {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("incident_postmortems")
        }

        telemetry_metric_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("telemetry_metrics")
        }
        telemetry_series_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("telemetry_series")
        }
        telemetry_point_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("telemetry_points")
        }
        slo_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("service_level_objectives")
        }
        telemetry_constraint_names = {
            constraint["name"]
            for constraint in inspector.get_check_constraints("telemetry_metrics")
        }
        telemetry_unique_names = {
            constraint["name"]
            for table_name in ("telemetry_metrics", "telemetry_series", "telemetry_points")
            for constraint in inspector.get_unique_constraints(table_name)
        }
        telemetry_index_names = {
            index["name"]
            for table_name in ("telemetry_metrics", "telemetry_points")
            for index in inspector.get_indexes(table_name)
        }
        slo_constraint_names = {
            constraint["name"]
            for constraint in inspector.get_check_constraints("service_level_objectives")
        }
        slo_index_names = {
            index["name"] for index in inspector.get_indexes("service_level_objectives")
        }
        assert telemetry_metric_foreign_keys == {
            (("organization_id",), "organizations", "CASCADE"),
            (("service_id",), "services", "CASCADE"),
        }
        assert telemetry_series_foreign_keys == {
            (("metric_id",), "telemetry_metrics", "CASCADE"),
        }
        assert telemetry_point_foreign_keys == {
            (("series_id",), "telemetry_series", "CASCADE"),
        }
        assert slo_foreign_keys == {
            (("organization_id",), "organizations", "CASCADE"),
            (("organization_id", "service_id"), "services", "CASCADE"),
        }
        assert slo_constraint_names == {
            "ck_service_level_objectives_indicator_type",
            "ck_service_level_objectives_target_percentage",
            "ck_service_level_objectives_window_days",
            "ck_service_level_objectives_latency_threshold",
        }
        assert "ix_slos_organization_service_enabled" in slo_index_names
        assert telemetry_constraint_names == {"ck_telemetry_metrics_type"}
        assert telemetry_unique_names == {
            "uq_telemetry_metrics_organization_service_name",
            "uq_telemetry_series_metric_attributes",
            "uq_telemetry_points_series_observed",
        }
        assert {
            "ix_telemetry_metrics_service_created",
            "ix_telemetry_points_observed",
        } <= telemetry_index_names
        expected_postmortem_foreign_keys = {
            ("incident_postmortems", ("organization_id",), "organizations", "CASCADE"),
            ("incident_postmortems", ("incident_id",), "incidents", "CASCADE"),
            ("incident_postmortems", ("created_by_user_id",), "users", "SET NULL"),
            ("incident_postmortems", ("updated_by_user_id",), "users", "SET NULL"),
            ("incident_postmortems", ("published_by_user_id",), "users", "SET NULL"),
        }
        expected_action_foreign_keys = {
            ("postmortem_actions", ("organization_id",), "organizations", "CASCADE"),
            ("postmortem_actions", ("postmortem_id",), "incident_postmortems", "CASCADE"),
            ("postmortem_actions", ("assignee_user_id",), "users", "SET NULL"),
            ("postmortem_actions", ("completed_by_user_id",), "users", "SET NULL"),
            ("postmortem_actions", ("created_by_user_id",), "users", "SET NULL"),
            ("postmortem_actions", ("updated_by_user_id",), "users", "SET NULL"),
        }
        expected_indexes = {
            "ix_incident_postmortems_organization_status_created",
            "ix_postmortem_actions_organization_postmortem_status",
            "ix_postmortem_actions_organization_due",
        }
        assert postmortem_foreign_keys == expected_postmortem_foreign_keys
        assert action_foreign_keys == expected_action_foreign_keys
        assert expected_indexes <= index_names
        assert constraint_names == {
            "ck_incident_postmortems_status",
            "ck_postmortem_actions_status",
        }
        assert unique_names == {"uq_incident_postmortems_incident"}

        with migration_engine.connect() as connection:
            postmortem_table = connection.execute(
                text("SELECT to_regclass('incident_postmortems')")
            ).scalar_one()
            action_table = connection.execute(
                text("SELECT to_regclass('postmortem_actions')")
            ).scalar_one()
        assert postmortem_table == "incident_postmortems"
        assert action_table == "postmortem_actions"
        for table_name in (
            "telemetry_metrics",
            "telemetry_series",
            "telemetry_points",
            "service_level_objectives",
            "slo_alert_policies",
        ):
            assert inspect(migration_engine).has_table(table_name)

        command.downgrade(config, "0007_github_deployments")
        with migration_engine.connect() as connection:
            postmortem_table = connection.execute(
                text("SELECT to_regclass('incident_postmortems')")
            ).scalar_one()
            action_table = connection.execute(
                text("SELECT to_regclass('postmortem_actions')")
            ).scalar_one()
            assert postmortem_table is None
            assert action_table is None
            for table_name in (
                "telemetry_metrics",
                "telemetry_series",
                "telemetry_points",
                "service_level_objectives",
                "slo_alert_policies",
                "email_notification_preferences",
                "email_notification_deliveries",
                "incident_updates",
            ):
                assert (
                    connection.execute(
                        text("SELECT to_regclass(:table_name)"),
                        {"table_name": table_name},
                    ).scalar_one()
                    is None
                )

        command.upgrade(config, "head")
        with migration_engine.connect() as connection:
            postmortem_table = connection.execute(
                text("SELECT to_regclass('incident_postmortems')")
            ).scalar_one()
            action_table = connection.execute(
                text("SELECT to_regclass('postmortem_actions')")
            ).scalar_one()
            assert postmortem_table == "incident_postmortems"
            assert action_table == "postmortem_actions"
            for table_name in (
                "telemetry_metrics",
                "telemetry_series",
                "telemetry_points",
                "service_level_objectives",
                "slo_alert_policies",
                "email_notification_preferences",
                "email_notification_deliveries",
                "incident_updates",
            ):
                assert (
                    connection.execute(
                        text("SELECT to_regclass(:table_name)"),
                        {"table_name": table_name},
                    ).scalar_one()
                    == table_name
                )
    finally:
        get_settings.cache_clear()
        if migration_engine is not None:
            migration_engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        admin_engine.dispose()


def test_postgresql_17_slo_migration_upgrade_downgrade_and_reupgrade(monkeypatch):
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    from app.config import get_settings

    schema_name = f"ognivar_slo_migration_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url)
    migration_engine = None
    get_settings.cache_clear()

    try:
        with admin_engine.begin() as connection:
            server_version = str(connection.execute(text("SHOW server_version_num")).scalar_one())
            assert server_version.startswith("17"), (
                "Online SLO migration tests require PostgreSQL 17"
            )
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))

        isolated_url = make_url(database_url).update_query_dict(
            {"options": f"-csearch_path={schema_name}"}
        )
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", isolated_database_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_database_url)
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        config = Config(str(repository_root / "alembic.ini"))
        config.set_main_option("script_location", str(repository_root / "alembic"))
        migration_engine = create_engine(isolated_database_url)
        command.upgrade(config, "0009_telemetry_ingestion")

        organization_id = "00000000-0000-4000-8000-000000000001"
        other_organization_id = str(uuid.uuid4())
        service_id = str(uuid.uuid4())
        now = datetime.now(UTC)
        broad_scopes = ["monitor:read", "monitor:write", "keys:manage"]
        narrow_scopes = ["monitor:read"]
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO organizations (id, name, slug, created_at) "
                    "VALUES (:id, :name, :slug, :created_at)"
                ),
                {
                    "id": other_organization_id,
                    "name": "Other tenant",
                    "slug": f"other-{uuid.uuid4().hex[:12]}",
                    "created_at": now,
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO services (
                        id, organization_id, name, url, monitor_interval_seconds,
                        timeout_seconds, monitor_enabled, current_status, next_check_at,
                        created_at, updated_at
                    ) VALUES (
                        :id, :organization_id, 'Migration test service',
                        'https://example.test', 60, 8.0, true, 'unknown',
                        :next_check_at, :created_at, :updated_at
                    )
                    """
                ),
                {
                    "id": service_id,
                    "organization_id": organization_id,
                    "next_check_at": now,
                    "created_at": now,
                    "updated_at": now,
                },
            )
            for key_id, scopes in (("broad-key", broad_scopes), ("narrow-key", narrow_scopes)):
                connection.execute(
                    text(
                        """
                        INSERT INTO api_keys (
                            id, organization_id, name, key_prefix, key_hash, scopes, created_at
                        ) VALUES (
                            :id, :organization_id, :name, :key_prefix, :key_hash,
                            CAST(:scopes AS json), :created_at
                        )
                        """
                    ),
                    {
                        "id": key_id,
                        "organization_id": organization_id,
                        "name": key_id,
                        "key_prefix": key_id,
                        "key_hash": (key_id[0] * 64),
                        "scopes": json.dumps(scopes),
                        "created_at": now,
                    },
                )

        assert not inspect(migration_engine).has_table("service_level_objectives")
        command.upgrade(config, "0010_service_level_objectives")
        inspector = inspect(migration_engine)
        assert inspector.has_table("service_level_objectives")
        columns = {
            column["name"]: column for column in inspector.get_columns("service_level_objectives")
        }
        assert columns["target_percentage"]["type"].precision == 7
        assert columns["target_percentage"]["type"].scale == 5

        foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("service_level_objectives")
        }
        assert foreign_keys == {
            (("organization_id",), "organizations", ("id",), "CASCADE"),
            (
                ("organization_id", "service_id"),
                "services",
                ("organization_id", "id"),
                "CASCADE",
            ),
        }
        checks = {
            constraint["name"]
            for constraint in inspector.get_check_constraints("service_level_objectives")
        }
        assert checks == {
            "ck_service_level_objectives_indicator_type",
            "ck_service_level_objectives_target_percentage",
            "ck_service_level_objectives_window_days",
            "ck_service_level_objectives_latency_threshold",
        }
        unique_constraints = {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("service_level_objectives")
        }
        assert "uq_service_level_objectives_organization_service_name" in unique_constraints
        assert "ix_slos_organization_service_enabled" in {
            index["name"] for index in inspector.get_indexes("service_level_objectives")
        }

        with migration_engine.connect() as connection:
            broad_after_upgrade = _json_value(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'broad-key'")
                ).scalar_one()
            )
            narrow_after_upgrade = _json_value(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'narrow-key'")
                ).scalar_one()
            )
        assert {"slos:read", "slos:write"} <= set(broad_after_upgrade)
        assert set(narrow_after_upgrade) == set(narrow_scopes)

        insert_objective = text(
            """
            INSERT INTO service_level_objectives (
                id, organization_id, service_id, name, indicator_type,
                target_percentage, window_days, latency_threshold_ms, is_enabled,
                created_at, updated_at
            ) VALUES (
                :id, :organization_id, :service_id, :name, :indicator_type,
                :target_percentage, :window_days, :latency_threshold_ms, true,
                :created_at, :updated_at
            )
            """
        )
        with migration_engine.begin() as connection:
            for objective_id, name, indicator, target, window, threshold in (
                (str(uuid.uuid4()), "Availability", "availability", "99.95000", 30, None),
                (str(uuid.uuid4()), "Latency", "latency", "99.90000", 7, 250),
            ):
                connection.execute(
                    insert_objective,
                    {
                        "id": objective_id,
                        "organization_id": organization_id,
                        "service_id": service_id,
                        "name": name,
                        "indicator_type": indicator,
                        "target_percentage": target,
                        "window_days": window,
                        "latency_threshold_ms": threshold,
                        "created_at": now,
                        "updated_at": now,
                    },
                )
            saved_target = connection.execute(
                text(
                    "SELECT target_percentage FROM service_level_objectives "
                    "WHERE name = 'Availability'"
                )
            ).scalar_one()
            assert str(saved_target) == "99.95000"

        invalid_rows = [
            (
                "bad-target",
                organization_id,
                service_id,
                "Bad target",
                "availability",
                "0",
                30,
                None,
            ),
            (
                "bad-window",
                organization_id,
                service_id,
                "Bad window",
                "availability",
                "99",
                14,
                None,
            ),
            ("bad-indicator", organization_id, service_id, "Bad indicator", "other", "99", 7, None),
            (
                "missing-threshold",
                organization_id,
                service_id,
                "Missing threshold",
                "latency",
                "99",
                7,
                None,
            ),
            (
                "extra-threshold",
                organization_id,
                service_id,
                "Extra threshold",
                "availability",
                "99",
                7,
                250,
            ),
        ]
        for (
            objective_id,
            tenant_id,
            target_service_id,
            name,
            indicator,
            target,
            window,
            threshold,
        ) in invalid_rows:
            with pytest.raises(IntegrityError):
                with migration_engine.begin() as connection:
                    connection.execute(
                        insert_objective,
                        {
                            "id": objective_id,
                            "organization_id": tenant_id,
                            "service_id": target_service_id,
                            "name": name,
                            "indicator_type": indicator,
                            "target_percentage": target,
                            "window_days": window,
                            "latency_threshold_ms": threshold,
                            "created_at": now,
                            "updated_at": now,
                        },
                    )

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(
                    insert_objective,
                    {
                        "id": str(uuid.uuid4()),
                        "organization_id": other_organization_id,
                        "service_id": service_id,
                        "name": "Wrong tenant",
                        "indicator_type": "availability",
                        "target_percentage": "99",
                        "window_days": 7,
                        "latency_threshold_ms": None,
                        "created_at": now,
                        "updated_at": now,
                    },
                )

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(
                    insert_objective,
                    {
                        "id": str(uuid.uuid4()),
                        "organization_id": organization_id,
                        "service_id": service_id,
                        "name": "Availability",
                        "indicator_type": "availability",
                        "target_percentage": "99",
                        "window_days": 7,
                        "latency_threshold_ms": None,
                        "created_at": now,
                        "updated_at": now,
                    },
                )

        command.downgrade(config, "0009_telemetry_ingestion")
        assert not inspect(migration_engine).has_table("service_level_objectives")
        with migration_engine.connect() as connection:
            broad_after_downgrade = _json_value(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'broad-key'")
                ).scalar_one()
            )
            narrow_after_downgrade = _json_value(
                connection.execute(
                    text("SELECT scopes FROM api_keys WHERE id = 'narrow-key'")
                ).scalar_one()
            )
        assert "slos:read" not in broad_after_downgrade
        assert "slos:write" not in broad_after_downgrade
        assert set(narrow_after_downgrade) == set(narrow_scopes)

        command.upgrade(config, "0010_service_level_objectives")
        assert inspect(migration_engine).has_table("service_level_objectives")
        with migration_engine.begin() as connection:
            connection.execute(
                insert_objective,
                {
                    "id": str(uuid.uuid4()),
                    "organization_id": organization_id,
                    "service_id": service_id,
                    "name": "Cascade on service delete",
                    "indicator_type": "availability",
                    "target_percentage": "99.95",
                    "window_days": 30,
                    "latency_threshold_ms": None,
                    "created_at": now,
                    "updated_at": now,
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO services (
                        id, organization_id, name, url, monitor_interval_seconds,
                        timeout_seconds, monitor_enabled, current_status, next_check_at,
                        created_at, updated_at
                    ) VALUES (
                        :id, :organization_id, 'Second tenant service',
                        'https://other.example.test', 60, 8.0, true, 'unknown',
                        :next_check_at, :created_at, :updated_at
                    )
                    """
                ),
                {
                    "id": "org-two-service",
                    "organization_id": other_organization_id,
                    "next_check_at": now,
                    "created_at": now,
                    "updated_at": now,
                },
            )
            connection.execute(
                insert_objective,
                {
                    "id": str(uuid.uuid4()),
                    "organization_id": other_organization_id,
                    "service_id": "org-two-service",
                    "name": "Cascade on organization delete",
                    "indicator_type": "availability",
                    "target_percentage": "99.95",
                    "window_days": 30,
                    "latency_threshold_ms": None,
                    "created_at": now,
                    "updated_at": now,
                },
            )
        with migration_engine.begin() as connection:
            connection.execute(text("DELETE FROM services WHERE id = :id"), {"id": service_id})
            remaining_objectives = connection.execute(
                text("SELECT COUNT(*) FROM service_level_objectives")
            ).scalar_one()
        assert remaining_objectives == 1
        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM organizations WHERE id = :id"),
                {"id": other_organization_id},
            )
            remaining_objectives = connection.execute(
                text("SELECT COUNT(*) FROM service_level_objectives")
            ).scalar_one()
        assert remaining_objectives == 0
    finally:
        get_settings.cache_clear()
        if migration_engine is not None:
            migration_engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        admin_engine.dispose()


def test_postgresql_17_slo_alert_policy_migration_upgrade_downgrade_and_reupgrade(monkeypatch):
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    from app.config import get_settings

    schema_name = f"ognivar_alert_policy_migration_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url)
    migration_engine = None
    get_settings.cache_clear()

    try:
        with admin_engine.begin() as connection:
            server_version = str(connection.execute(text("SHOW server_version_num")).scalar_one())
            assert server_version.startswith("17"), (
                "Online SLO alert policy migration tests require PostgreSQL 17"
            )
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))

        isolated_url = make_url(database_url).update_query_dict(
            {"options": f"-csearch_path={schema_name}"}
        )
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", isolated_database_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_database_url)
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        config = Config(str(repository_root / "alembic.ini"))
        config.set_main_option("script_location", str(repository_root / "alembic"))
        migration_engine = create_engine(isolated_database_url)
        command.upgrade(config, "0010_service_level_objectives")

        organization_id = "00000000-0000-4000-8000-000000000001"
        service_id = str(uuid.uuid4())
        other_service_id = str(uuid.uuid4())
        slo_id = str(uuid.uuid4())
        now = datetime.now(UTC)
        with migration_engine.begin() as connection:
            for current_service_id, service_name in (
                (service_id, "Alert policy owner"),
                (other_service_id, "Different service"),
            ):
                connection.execute(
                    text(
                        """
                        INSERT INTO services (
                            id, organization_id, name, url, monitor_interval_seconds,
                            timeout_seconds, monitor_enabled, current_status, next_check_at,
                            created_at, updated_at
                        ) VALUES (
                            :id, :organization_id, :name, 'https://example.test',
                            60, 8.0, true, 'unknown', :next_check_at, :created_at, :updated_at
                        )
                        """
                    ),
                    {
                        "id": current_service_id,
                        "organization_id": organization_id,
                        "name": service_name,
                        "next_check_at": now,
                        "created_at": now,
                        "updated_at": now,
                    },
                )
            connection.execute(
                text(
                    """
                    INSERT INTO service_level_objectives (
                        id, organization_id, service_id, name, indicator_type,
                        target_percentage, window_days, latency_threshold_ms, is_enabled,
                        created_at, updated_at
                    ) VALUES (
                        :id, :organization_id, :service_id, 'Core API', 'availability',
                        99.90000, 30, NULL, true, :created_at, :updated_at
                    )
                    """
                ),
                {
                    "id": slo_id,
                    "organization_id": organization_id,
                    "service_id": service_id,
                    "created_at": now,
                    "updated_at": now,
                },
            )

        assert not inspect(migration_engine).has_table("slo_alert_policies")
        command.upgrade(config, "head")
        inspector = inspect(migration_engine)
        assert inspector.has_table("slo_alert_policies")
        assert inspector.has_table("slo_alert_states")
        assert inspector.has_table("slo_alert_events")

        state_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("slo_alert_states")
        }
        assert state_foreign_keys == {(("policy_id",), "slo_alert_policies", ("id",), "CASCADE")}
        event_foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("slo_alert_events")
        }
        assert event_foreign_keys == {(("alert_state_id",), "slo_alert_states", ("id",), "CASCADE")}
        assert {
            constraint["name"] for constraint in inspector.get_check_constraints("slo_alert_states")
        } == {
            "ck_slo_alert_states_status",
            "ck_slo_alert_states_check_counts",
            "ck_slo_alert_states_transition_count",
        }
        assert {
            constraint["name"] for constraint in inspector.get_check_constraints("slo_alert_events")
        } == {
            "ck_slo_alert_events_type",
            "ck_slo_alert_events_transition_number",
        }
        assert "uq_slo_alert_states_policy" in {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("slo_alert_states")
        }
        assert "uq_slo_alert_events_state_transition" in {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("slo_alert_events")
        }
        assert "ix_slo_alert_states_due" in {
            index["name"] for index in inspector.get_indexes("slo_alert_states")
        }
        assert "ix_slo_alert_events_state_created" in {
            index["name"] for index in inspector.get_indexes("slo_alert_events")
        }

        columns = {column["name"]: column for column in inspector.get_columns("slo_alert_policies")}
        for column_name in ("short_burn_rate_threshold", "long_burn_rate_threshold"):
            assert columns[column_name]["type"].precision == 9
            assert columns[column_name]["type"].scale == 4

        foreign_keys = {
            (
                tuple(foreign_key["constrained_columns"]),
                foreign_key["referred_table"],
                tuple(foreign_key["referred_columns"]),
                foreign_key["options"].get("ondelete"),
            )
            for foreign_key in inspector.get_foreign_keys("slo_alert_policies")
        }
        assert foreign_keys == {
            (
                ("slo_id", "organization_id", "service_id"),
                "service_level_objectives",
                ("id", "organization_id", "service_id"),
                "CASCADE",
            )
        }
        checks = {
            constraint["name"]
            for constraint in inspector.get_check_constraints("slo_alert_policies")
        }
        assert checks == {
            "ck_slo_alert_policies_severity",
            "ck_slo_alert_policies_short_window_positive",
            "ck_slo_alert_policies_window_order",
            "ck_slo_alert_policies_short_threshold_positive",
            "ck_slo_alert_policies_long_threshold_positive",
        }
        assert "uq_slo_alert_policies_organization_slo_name" in {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("slo_alert_policies")
        }
        assert "ix_slo_alert_policies_organization_service_enabled" in {
            index["name"] for index in inspector.get_indexes("slo_alert_policies")
        }
        assert "uq_slos_id_organization_service" in {
            index["name"] for index in inspector.get_indexes("service_level_objectives")
        }

        insert_policy = text(
            """
            INSERT INTO slo_alert_policies (
                id, organization_id, service_id, slo_id, name, severity,
                short_window_seconds, long_window_seconds,
                short_burn_rate_threshold, long_burn_rate_threshold,
                is_enabled, created_at, updated_at
            ) VALUES (
                :id, :organization_id, :service_id, :slo_id, :name, :severity,
                :short_window_seconds, :long_window_seconds,
                :short_burn_rate_threshold, :long_burn_rate_threshold,
                true, :created_at, :updated_at
            )
            """
        )
        valid_policy = {
            "id": str(uuid.uuid4()),
            "organization_id": organization_id,
            "service_id": service_id,
            "slo_id": slo_id,
            "name": "Fast burn warning",
            "severity": "warning",
            "short_window_seconds": 300,
            "long_window_seconds": 3600,
            "short_burn_rate_threshold": "14.4000",
            "long_burn_rate_threshold": "6.0000",
            "created_at": now,
            "updated_at": now,
        }
        with migration_engine.begin() as connection:
            connection.execute(insert_policy, valid_policy)
            saved_threshold = connection.execute(
                text("SELECT short_burn_rate_threshold FROM slo_alert_policies WHERE id = :id"),
                {"id": valid_policy["id"]},
            ).scalar_one()
        assert str(saved_threshold) == "14.4000"

        state_id = str(uuid.uuid4())
        event_id = str(uuid.uuid4())
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO slo_alert_states (
                        id, policy_id, status, short_burn_rate, long_burn_rate,
                        short_total_checks, long_total_checks, last_evaluated_at,
                        next_evaluation_at, fired_at, resolved_at, transition_count,
                        created_at, updated_at
                    ) VALUES (
                        :id, :policy_id, 'firing', 12.50000, 7.25000,
                        12, 24, :now, :next_at, :now, NULL, 1, :now, :now
                    )
                    """
                ),
                {
                    "id": state_id,
                    "policy_id": valid_policy["id"],
                    "now": now,
                    "next_at": now + timedelta(minutes=1),
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO slo_alert_events (
                        id, alert_state_id, transition_number, event_type, details, created_at
                    ) VALUES (
                        :id, :state_id, 1, 'firing',
                        '{"reason":"burn_rate_thresholds_exceeded"}', :now
                    )
                    """
                ),
                {"id": event_id, "state_id": state_id, "now": now},
            )
            saved_state = connection.execute(
                text("SELECT status, transition_count FROM slo_alert_states WHERE id = :id"),
                {"id": state_id},
            ).one()
        assert tuple(saved_state) == ("firing", 1)

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO slo_alert_states (
                            id, policy_id, status, short_total_checks, long_total_checks,
                            last_evaluated_at, next_evaluation_at, transition_count,
                            created_at, updated_at
                        ) VALUES (
                            :id, :policy_id, 'normal', 0, 0, :now, :now, 0, :now, :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid.uuid4()),
                        "policy_id": valid_policy["id"],
                        "now": now,
                    },
                )

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO slo_alert_events (
                            id, alert_state_id, transition_number, event_type, details, created_at
                        ) VALUES (
                            :id, :state_id, 1, 'resolved', '{}', :now
                        )
                        """
                    ),
                    {
                        "id": str(uuid.uuid4()),
                        "state_id": state_id,
                        "now": now,
                    },
                )

        invalid_policies = [
            {"severity": "info", "name": "Bad severity"},
            {"short_window_seconds": 0, "name": "Bad short window"},
            {"long_window_seconds": 300, "name": "Equal windows"},
            {"long_window_seconds": 7_776_001, "name": "Longer than ninety days"},
            {"short_burn_rate_threshold": "0", "name": "Zero short threshold"},
            {"long_burn_rate_threshold": "-1", "name": "Negative long threshold"},
            {"service_id": other_service_id, "name": "Wrong service"},
        ]
        for overrides in invalid_policies:
            override_values = {key: value for key, value in overrides.items() if key != "name"}
            parameters = (
                valid_policy
                | {
                    "id": str(uuid.uuid4()),
                    "name": "Invalid " + overrides["name"],
                }
                | override_values
            )
            with pytest.raises(IntegrityError):
                with migration_engine.begin() as connection:
                    connection.execute(insert_policy, parameters)

        with pytest.raises(IntegrityError):
            with migration_engine.begin() as connection:
                connection.execute(insert_policy, valid_policy | {"id": str(uuid.uuid4())})

        with migration_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM service_level_objectives WHERE id = :id"),
                {"id": slo_id},
            )
            remaining = connection.execute(
                text("SELECT COUNT(*) FROM slo_alert_policies")
            ).scalar_one()
        assert remaining == 0
        with migration_engine.connect() as connection:
            assert (
                connection.execute(text("SELECT COUNT(*) FROM slo_alert_states")).scalar_one() == 0
            )
            assert (
                connection.execute(text("SELECT COUNT(*) FROM slo_alert_events")).scalar_one() == 0
            )

        command.downgrade(config, "0010_service_level_objectives")
        inspector = inspect(migration_engine)
        assert not inspector.has_table("slo_alert_events")
        assert not inspector.has_table("slo_alert_states")
        assert not inspector.has_table("slo_alert_policies")
        assert "uq_slos_id_organization_service" not in {
            index["name"]
            for index in inspect(migration_engine).get_indexes("service_level_objectives")
        }

        command.upgrade(config, "head")
        inspector = inspect(migration_engine)
        assert inspector.has_table("slo_alert_policies")
        assert inspector.has_table("slo_alert_states")
        assert inspector.has_table("slo_alert_events")
    finally:
        get_settings.cache_clear()
        if migration_engine is not None:
            migration_engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        admin_engine.dispose()


def test_identity_lifecycle_migration_preserves_accounts_and_rolls_back_cleanly(
    tmp_path, monkeypatch
):
    database_path = tmp_path / "identity-migration.sqlite"
    database_url = f"sqlite:///{database_path}"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DATABASE_URL_UNPOOLED", database_url)

    from app.config import get_settings

    get_settings.cache_clear()
    repository_root = Path(__file__).resolve().parents[1]
    config = Config(str(repository_root / "alembic.ini"))
    config.set_main_option("script_location", str(repository_root / "alembic"))
    engine = None
    try:
        command.upgrade(config, "0019_incident_communications")
        engine = create_engine(database_url)
        with engine.begin() as connection:
            organization_id = connection.execute(
                text("SELECT id FROM organizations WHERE slug = 'default'")
            ).scalar_one()
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'existing-user', 'existing@example.com', 'Existing User',
                        '$argon2id$existing', '2026-12-23 00:00:00', NULL
                    )
                    """
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO organization_memberships (
                        id, organization_id, user_id, role, created_at, updated_at
                    ) VALUES (
                        'existing-membership', :organization_id, 'existing-user',
                        'owner', '2026-12-23 00:00:00', '2026-12-23 00:00:00'
                    )
                    """
                ),
                {"organization_id": organization_id},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO user_sessions (
                        id, user_id, organization_id, token_hash, created_at, expires_at
                    ) VALUES (
                        'existing-session', 'existing-user', :organization_id,
                        :token_hash, '2026-12-23 00:00:00', '2026-12-24 00:00:00'
                    )
                    """
                ),
                {"organization_id": organization_id, "token_hash": "a" * 64},
            )

        command.upgrade(config, "head")
        inspector = inspect(engine)
        for table_name in (
            "email_verification_tokens",
            "password_reset_tokens",
            "identity_email_deliveries",
        ):
            assert inspector.has_table(table_name)
        user_columns = {column["name"] for column in inspector.get_columns("users")}
        assert "email_verified_at" in user_columns
        verification_indexes = {
            index["name"] for index in inspector.get_indexes("email_verification_tokens")
        }
        reset_indexes = {index["name"] for index in inspector.get_indexes("password_reset_tokens")}
        delivery_indexes = {
            index["name"] for index in inspector.get_indexes("identity_email_deliveries")
        }
        assert {
            "ux_email_verification_tokens_token_hash",
            "ix_email_verification_tokens_user_expires",
            "ix_email_verification_tokens_expires",
            "uq_email_verification_tokens_outstanding_user",
        } <= verification_indexes
        assert {
            "ux_password_reset_tokens_token_hash",
            "ix_password_reset_tokens_user_expires",
            "ix_password_reset_tokens_expires",
            "uq_password_reset_tokens_outstanding_user",
        } <= reset_indexes
        assert {
            "ix_identity_email_deliveries_claim",
            "ix_identity_email_deliveries_user_created",
        } <= delivery_indexes

        with engine.begin() as connection:
            preserved_user = connection.execute(
                text(
                    "SELECT email, display_name, password_hash, email_verified_at "
                    "FROM users WHERE id = 'existing-user'"
                )
            ).one()
            preserved_session = connection.execute(
                text(
                    "SELECT user_id, organization_id, token_hash, revoked_at "
                    "FROM user_sessions WHERE id = 'existing-session'"
                )
            ).one()
            preserved_membership = connection.execute(
                text(
                    "SELECT organization_id, user_id, role "
                    "FROM organization_memberships WHERE id = 'existing-membership'"
                )
            ).one()
            connection.execute(
                text(
                    """
                    INSERT INTO email_verification_tokens (
                        id, user_id, email, token_hash, created_at, expires_at
                    ) VALUES (
                        'verification-one', 'existing-user', 'existing@example.com',
                        :token_hash, '2026-12-23 00:00:00', '2027-01-01 00:00:00'
                    )
                    """
                ),
                {"token_hash": "b" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO password_reset_tokens (
                        id, user_id, email, token_hash, created_at, expires_at
                    ) VALUES (
                        'reset-one', 'existing-user', 'existing@example.com',
                        :token_hash, '2026-12-23 00:00:00', '2027-01-01 00:00:00'
                    )
                    """
                ),
                {"token_hash": "c" * 64},
            )
        assert tuple(preserved_user) == (
            "existing@example.com",
            "Existing User",
            "$argon2id$existing",
            None,
        )
        assert tuple(preserved_session) == (
            "existing-user",
            organization_id,
            "a" * 64,
            None,
        )
        assert tuple(preserved_membership) == (organization_id, "existing-user", "owner")

        for table_name, token_hash, row_id in (
            ("email_verification_tokens", "d" * 64, "verification-two"),
            ("password_reset_tokens", "e" * 64, "reset-two"),
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as connection:
                    connection.execute(
                        text(
                            f"""
                            INSERT INTO {table_name} (
                                id, user_id, email, token_hash, created_at, expires_at
                            ) VALUES (
                                :id, 'existing-user', 'existing@example.com',
                                :token_hash, '2026-12-23 00:00:00', '2027-01-01 00:00:00'
                            )
                            """
                        ),
                        {"id": row_id, "token_hash": token_hash},
                    )
        with engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE email_verification_tokens SET revoked_at = '2026-12-23 01:00:00' "
                    "WHERE id = 'verification-one'"
                )
            )
            connection.execute(
                text(
                    "UPDATE password_reset_tokens SET consumed_at = '2026-12-23 01:00:00' "
                    "WHERE id = 'reset-one'"
                )
            )
            connection.execute(
                text(
                    """
                    INSERT INTO email_verification_tokens (
                        id, user_id, email, token_hash, created_at, expires_at
                    ) VALUES (
                        'verification-two', 'existing-user', 'existing@example.com',
                        :token_hash, '2026-12-23 00:00:00', '2027-01-01 00:00:00'
                    )
                    """
                ),
                {"token_hash": "d" * 64},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO password_reset_tokens (
                        id, user_id, email, token_hash, created_at, expires_at
                    ) VALUES (
                        'reset-two', 'existing-user', 'existing@example.com',
                        :token_hash, '2026-12-23 00:00:00', '2027-01-01 00:00:00'
                    )
                    """
                ),
                {"token_hash": "e" * 64},
            )

        command.downgrade(config, "0019_incident_communications")
        inspector = inspect(engine)
        for table_name in (
            "email_verification_tokens",
            "password_reset_tokens",
            "identity_email_deliveries",
        ):
            assert not inspector.has_table(table_name)
        assert "email_verified_at" not in {
            column["name"] for column in inspector.get_columns("users")
        }
        with engine.connect() as connection:
            assert tuple(
                connection.execute(
                    text(
                        "SELECT email, display_name, password_hash FROM users "
                        "WHERE id = 'existing-user'"
                    )
                ).one()
            ) == ("existing@example.com", "Existing User", "$argon2id$existing")
            assert tuple(
                connection.execute(
                    text(
                        "SELECT user_id, organization_id, token_hash, revoked_at "
                        "FROM user_sessions WHERE id = 'existing-session'"
                    )
                ).one()
            ) == ("existing-user", organization_id, "a" * 64, None)
            assert tuple(
                connection.execute(
                    text(
                        "SELECT organization_id, user_id, role "
                        "FROM organization_memberships WHERE id = 'existing-membership'"
                    )
                ).one()
            ) == (organization_id, "existing-user", "owner")

        command.upgrade(config, "head")
        inspector = inspect(engine)
        assert inspector.has_table("email_verification_tokens")
        assert inspector.has_table("password_reset_tokens")
        assert inspector.has_table("identity_email_deliveries")
        assert "email_verified_at" in {column["name"] for column in inspector.get_columns("users")}
        with engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'existing-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'existing-session'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'existing-membership'"
                    )
                ).scalar_one()
                == 1
            )
    finally:
        if engine is not None:
            engine.dispose()
        get_settings.cache_clear()


def test_postgresql_17_identity_lifecycle_migration_upgrade_downgrade_and_reupgrade(
    monkeypatch,
):
    database_url = os.getenv("OGNIVAR_TEST_POSTGRES_URL")
    if not database_url:
        pytest.skip("OGNIVAR_TEST_POSTGRES_URL is not configured.")

    from app.config import get_settings

    schema_name = f"ognivar_identity_migration_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(database_url)
    migration_engine = None
    get_settings.cache_clear()
    try:
        with admin_engine.begin() as connection:
            server_version = str(connection.execute(text("SHOW server_version_num")).scalar_one())
            assert server_version.startswith("17"), (
                "Online identity migration tests require PostgreSQL 17"
            )
            connection.execute(text(f'CREATE SCHEMA "{schema_name}"'))

        isolated_url = make_url(database_url).update_query_dict(
            {"options": f"-csearch_path={schema_name}"}
        )
        isolated_database_url = isolated_url.render_as_string(hide_password=False)
        monkeypatch.setenv("DATABASE_URL", isolated_database_url)
        monkeypatch.setenv("DATABASE_URL_UNPOOLED", isolated_database_url)
        get_settings.cache_clear()

        repository_root = Path(__file__).resolve().parents[1]
        config = Config(str(repository_root / "alembic.ini"))
        config.set_main_option("script_location", str(repository_root / "alembic"))
        migration_engine = create_engine(isolated_database_url)
        command.upgrade(config, "0019_incident_communications")

        organization_id = "00000000-0000-4000-8000-000000000001"
        now = datetime.now(UTC)
        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'pg-existing-user', 'pg-existing@example.test', 'Existing PG User',
                        '$argon2id$existing', :now, NULL
                    )
                    """
                ),
                {"now": now},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO organization_memberships (
                        id, organization_id, user_id, role, created_at, updated_at
                    ) VALUES (
                        'pg-existing-membership', :organization_id, 'pg-existing-user',
                        'owner', :now, :now
                    )
                    """
                ),
                {"organization_id": organization_id, "now": now},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO user_sessions (
                        id, user_id, organization_id, token_hash, created_at, expires_at
                    ) VALUES (
                        'pg-existing-session', 'pg-existing-user', :organization_id,
                        :token_hash, :now, :expires_at
                    )
                    """
                ),
                {
                    "organization_id": organization_id,
                    "token_hash": "f" * 64,
                    "now": now,
                    "expires_at": now + timedelta(hours=2),
                },
            )

        assert not inspect(migration_engine).has_table("email_verification_tokens")
        command.upgrade(config, "head")
        inspector = inspect(migration_engine)
        for table_name in (
            "email_verification_tokens",
            "password_reset_tokens",
            "identity_email_deliveries",
        ):
            assert inspector.has_table(table_name)
        assert "email_verified_at" in {column["name"] for column in inspector.get_columns("users")}
        for table_name, expected_fk in (
            ("email_verification_tokens", "fk_email_verification_tokens_user"),
            ("password_reset_tokens", "fk_password_reset_tokens_user"),
            ("identity_email_deliveries", "fk_identity_email_deliveries_user"),
        ):
            foreign_keys = {
                (
                    foreign_key["name"],
                    tuple(foreign_key["constrained_columns"]),
                    foreign_key["referred_table"],
                    tuple(foreign_key["referred_columns"]),
                    foreign_key["options"].get("ondelete"),
                )
                for foreign_key in inspector.get_foreign_keys(table_name)
            }
            assert foreign_keys == {
                (
                    expected_fk,
                    ("user_id",),
                    "users",
                    ("id",),
                    "CASCADE",
                )
            }
        assert {
            constraint["name"]
            for constraint in inspector.get_check_constraints("identity_email_deliveries")
        } == {
            "ck_identity_email_deliveries_status",
            "ck_identity_email_deliveries_attempt_count",
            "ck_identity_email_deliveries_event_type",
        }
        assert {index["name"] for index in inspector.get_indexes("email_verification_tokens")} >= {
            "ux_email_verification_tokens_token_hash",
            "ix_email_verification_tokens_user_expires",
            "ix_email_verification_tokens_expires",
            "uq_email_verification_tokens_outstanding_user",
        }
        assert {index["name"] for index in inspector.get_indexes("password_reset_tokens")} >= {
            "ux_password_reset_tokens_token_hash",
            "ix_password_reset_tokens_user_expires",
            "ix_password_reset_tokens_expires",
            "uq_password_reset_tokens_outstanding_user",
        }
        assert {index["name"] for index in inspector.get_indexes("identity_email_deliveries")} >= {
            "ix_identity_email_deliveries_claim",
            "ix_identity_email_deliveries_user_created",
        }
        assert "uq_identity_email_deliveries_user_idempotency" in {
            constraint["name"]
            for constraint in inspector.get_unique_constraints("identity_email_deliveries")
        }

        with migration_engine.connect() as connection:
            assert tuple(
                connection.execute(
                    text(
                        "SELECT email, display_name, password_hash, email_verified_at "
                        "FROM users WHERE id = 'pg-existing-user'"
                    )
                ).one()
            ) == ("pg-existing@example.test", "Existing PG User", "$argon2id$existing", None)
            assert tuple(
                connection.execute(
                    text(
                        "SELECT user_id, organization_id, token_hash, revoked_at "
                        "FROM user_sessions WHERE id = 'pg-existing-session'"
                    )
                ).one()
            ) == ("pg-existing-user", organization_id, "f" * 64, None)
            assert tuple(
                connection.execute(
                    text(
                        "SELECT organization_id, user_id, role "
                        "FROM organization_memberships WHERE id = 'pg-existing-membership'"
                    )
                ).one()
            ) == (organization_id, "pg-existing-user", "owner")

        for table_name, purpose_column in (
            ("email_verification_tokens", "revoked_at"),
            ("password_reset_tokens", "consumed_at"),
        ):
            with migration_engine.begin() as connection:
                connection.execute(
                    text(
                        f"""
                        INSERT INTO {table_name} (
                            id, user_id, email, token_hash, created_at, expires_at
                        ) VALUES (
                            'partial-one', 'pg-existing-user', 'pg-existing@example.test',
                            :token_hash, :now, :expires_at
                        )
                        """
                    ),
                    {
                        "token_hash": "1" * 64,
                        "now": now,
                        "expires_at": now + timedelta(minutes=30),
                    },
                )
            with pytest.raises(IntegrityError):
                with migration_engine.begin() as connection:
                    connection.execute(
                        text(
                            f"""
                            INSERT INTO {table_name} (
                                id, user_id, email, token_hash, created_at, expires_at
                            ) VALUES (
                                'partial-two', 'pg-existing-user', 'pg-existing@example.test',
                                :token_hash, :now, :expires_at
                            )
                            """
                        ),
                        {
                            "token_hash": "2" * 64,
                            "now": now,
                            "expires_at": now + timedelta(minutes=30),
                        },
                    )
            with migration_engine.begin() as connection:
                connection.execute(
                    text(
                        f"UPDATE {table_name} SET {purpose_column} = :now WHERE id = 'partial-one'"
                    ),
                    {"now": now},
                )
                connection.execute(
                    text(
                        f"""
                        INSERT INTO {table_name} (
                            id, user_id, email, token_hash, created_at, expires_at
                        ) VALUES (
                            'partial-two', 'pg-existing-user', 'pg-existing@example.test',
                            :token_hash, :now, :expires_at
                        )
                        """
                    ),
                    {
                        "token_hash": "2" * 64,
                        "now": now,
                        "expires_at": now + timedelta(minutes=30),
                    },
                )

        with migration_engine.begin() as connection:
            connection.execute(
                text(
                    """
                    INSERT INTO users (
                        id, email, display_name, password_hash, created_at, disabled_at
                    ) VALUES (
                        'pg-cascade-user', 'pg-cascade@example.test', 'Cascade User',
                        '$argon2id$cascade', :now, NULL
                    )
                    """
                ),
                {"now": now},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO email_verification_tokens (
                        id, user_id, email, token_hash, created_at, expires_at
                    ) VALUES (
                        'pg-cascade-token', 'pg-cascade-user', 'pg-cascade@example.test',
                        :token_hash, :now, :expires_at
                    )
                    """
                ),
                {
                    "token_hash": "3" * 64,
                    "now": now,
                    "expires_at": now + timedelta(minutes=30),
                },
            )
            connection.execute(
                text(
                    """
                    INSERT INTO identity_email_deliveries (
                        id, user_id, event_type, token_id, idempotency_key, payload,
                        status, attempt_count, available_at, created_at, updated_at
                    ) VALUES (
                        'pg-cascade-delivery', 'pg-cascade-user', 'email_verification',
                        'pg-cascade-token', 'email_verification:pg-cascade-token', '{}',
                        'queued', 0, :now, :now, :now
                    )
                    """
                ),
                {"now": now},
            )
            connection.execute(text("DELETE FROM users WHERE id = 'pg-cascade-user'"))
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM email_verification_tokens "
                        "WHERE user_id = 'pg-cascade-user'"
                    )
                ).scalar_one()
                == 0
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM identity_email_deliveries "
                        "WHERE user_id = 'pg-cascade-user'"
                    )
                ).scalar_one()
                == 0
            )

        command.downgrade(config, "0019_incident_communications")
        inspector = inspect(migration_engine)
        for table_name in (
            "email_verification_tokens",
            "password_reset_tokens",
            "identity_email_deliveries",
        ):
            assert not inspector.has_table(table_name)
        assert "email_verified_at" not in {
            column["name"] for column in inspector.get_columns("users")
        }
        with migration_engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'pg-existing-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'pg-existing-session'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'pg-existing-membership'"
                    )
                ).scalar_one()
                == 1
            )

        command.upgrade(config, "head")
        inspector = inspect(migration_engine)
        assert inspector.has_table("email_verification_tokens")
        assert inspector.has_table("password_reset_tokens")
        assert inspector.has_table("identity_email_deliveries")
        assert "email_verified_at" in {column["name"] for column in inspector.get_columns("users")}
        with migration_engine.connect() as connection:
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM users WHERE id = 'pg-existing-user'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text("SELECT COUNT(*) FROM user_sessions WHERE id = 'pg-existing-session'")
                ).scalar_one()
                == 1
            )
            assert (
                connection.execute(
                    text(
                        "SELECT COUNT(*) FROM organization_memberships "
                        "WHERE id = 'pg-existing-membership'"
                    )
                ).scalar_one()
                == 1
            )
    finally:
        get_settings.cache_clear()
        if migration_engine is not None:
            migration_engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE'))
        admin_engine.dispose()
