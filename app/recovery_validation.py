"""Reusable post-restore recovery validation for disposable OGNIVAR databases."""

from __future__ import annotations

import hmac
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app import models
from app.auth import hash_api_key, hash_token
from app.config import get_settings
from app.database import Base, get_session
from app.mfa_crypto import MFAConfigurationError, MFAInvalidCiphertextError, decrypt_totp_secret
from app.models import (
    APIKey,
    GitHubDeployment,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
    IncidentEscalation,
    IncidentEscalationPolicy,
    IncidentEscalationStep,
    IncidentEvent,
    IncidentUpdate,
    MFACredential,
    MFALoginChallenge,
    MFARecoveryCode,
    NotificationDelivery,
    OnCallSchedule,
    OnCallScheduleMember,
    OrganizationMembership,
    Service,
    ServiceLevelObjective,
    SLOAlertEvent,
    SLOAlertPolicy,
    SLOAlertState,
    UserSession,
    WebhookEndpoint,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UNSET = object()


def current_alembic_head() -> str:
    """Return the single Alembic head for this application revision."""
    root = Path(__file__).resolve().parent.parent
    config_path = root / "alembic.ini"
    config = Config(str(config_path))
    script_location = config.get_main_option("script_location")
    if script_location and not Path(script_location).is_absolute():
        config.set_main_option(
            "script_location", str((config_path.parent / script_location).resolve())
        )
    heads = ScriptDirectory.from_config(config).get_heads()
    if len(heads) != 1:
        raise ValueError("Alembic configuration must declare exactly one head")
    return heads[0]


def _actual_alembic_revisions(session: Session) -> list[str]:
    try:
        rows = session.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
        return [str(row) for row in rows]
    except SQLAlchemyError:
        session.rollback()
        return []


def _count(session: Session, statement) -> int:
    return int(session.scalar(statement) or 0)


def _foreign_key_orphan_count(session: Session, table) -> int:
    total = 0
    for constraint in sorted(table.foreign_key_constraints, key=lambda item: item.name or ""):
        parent = constraint.referred_table
        pairs = [(element.parent, element.column) for element in constraint.elements]
        if not pairs:
            continue
        parent_alias = parent.alias()
        onclause = None
        for child_column, parent_column in pairs:
            condition = child_column == parent_alias.c[parent_column.name]
            onclause = condition if onclause is None else onclause & condition
        where = [child_column.is_not(None) for child_column, _ in pairs]
        where.append(parent_alias.c[pairs[0][1].name].is_(None))
        statement = (
            select(func.count())
            .select_from(table)
            .join(parent_alias, onclause, isouter=True)
            .where(*where)
        )
        total += _count(session, statement)
    return total


def validate_recovered_database(
    session_factory: sessionmaker,
    *,
    expected_revision: str | None | object = _UNSET,
) -> dict[str, Any]:
    """Validate recovered schema, referential integrity, and representative invariants."""
    report: dict[str, Any] = {
        "valid": False,
        "expected_alembic_revision": None,
        "current_application_head": None,
        "actual_alembic_revisions": [],
        "revision_matches": False,
        "core_tables_expected": len(Base.metadata.tables),
        "missing_tables": [],
        "missing_indexes": [],
        "foreign_key_orphan_count": 0,
        "invariant_counts": {},
        "invariant_failures": {},
        "counts": {},
        "errors": [],
    }
    try:
        current_head = current_alembic_head()
        report["current_application_head"] = current_head
        if expected_revision is _UNSET:
            expected_revision = current_head
        report["expected_alembic_revision"] = expected_revision
    except Exception as exc:  # noqa: BLE001 - report a safe aggregate failure
        report["errors"].append(
            {
                "code": "alembic_head_unavailable",
                "message": "Application Alembic head could not be determined",
                "error_type": type(exc).__name__,
            }
        )
        return report

    try:
        with session_factory() as session:
            revisions = _actual_alembic_revisions(session)
            report["actual_alembic_revisions"] = revisions
            if expected_revision is None:
                report["revision_matches"] = len(revisions) == 0
            else:
                report["revision_matches"] = revisions == [expected_revision]

            bind = session.get_bind()
            inspector = inspect(bind)
            existing_tables = set(inspector.get_table_names())
            expected_tables = sorted(Base.metadata.tables.keys())
            report["missing_tables"] = [
                name for name in expected_tables if name not in existing_tables
            ]

            missing_indexes: list[str] = []
            for table in Base.metadata.sorted_tables:
                if table.name not in existing_tables:
                    continue
                reflected = {
                    item.get("name")
                    for item in inspector.get_indexes(table.name)
                    if item.get("name")
                }
                for index in sorted(table.indexes, key=lambda item: item.name or ""):
                    if index.name and index.name not in reflected:
                        missing_indexes.append(f"{table.name}.{index.name}")
            report["missing_indexes"] = sorted(missing_indexes)

            orphan_count = 0
            for table in Base.metadata.sorted_tables:
                if table.name not in existing_tables:
                    continue
                if not table.foreign_key_constraints:
                    continue
                orphan_count += _foreign_key_orphan_count(session, table)
            report["foreign_key_orphan_count"] = orphan_count

            invariant_counts = {
                "incident_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(Incident)
                    .join(Service, Incident.service_id == Service.id)
                    .where(Incident.organization_id != Service.organization_id),
                ),
                "incident_event_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentEvent)
                    .join(Incident, IncidentEvent.incident_id == Incident.id)
                    .where(IncidentEvent.organization_id != Incident.organization_id),
                ),
                "incident_update_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentUpdate)
                    .join(Incident, IncidentUpdate.incident_id == Incident.id)
                    .where(IncidentUpdate.organization_id != Incident.organization_id),
                ),
                "slo_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(ServiceLevelObjective)
                    .join(Service, ServiceLevelObjective.service_id == Service.id)
                    .where(ServiceLevelObjective.organization_id != Service.organization_id),
                ),
                "slo_alert_policy_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(SLOAlertPolicy)
                    .join(Service, SLOAlertPolicy.service_id == Service.id)
                    .where(SLOAlertPolicy.organization_id != Service.organization_id),
                ),
                "slo_alert_policy_slo_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(SLOAlertPolicy)
                    .join(
                        ServiceLevelObjective,
                        SLOAlertPolicy.slo_id == ServiceLevelObjective.id,
                    )
                    .where(SLOAlertPolicy.organization_id != ServiceLevelObjective.organization_id),
                ),
                "webhook_delivery_endpoint_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(NotificationDelivery)
                    .join(
                        WebhookEndpoint,
                        NotificationDelivery.endpoint_id == WebhookEndpoint.id,
                    )
                    .where(NotificationDelivery.organization_id != WebhookEndpoint.organization_id),
                ),
                "webhook_delivery_incident_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(NotificationDelivery)
                    .join(Incident, NotificationDelivery.incident_id == Incident.id)
                    .where(NotificationDelivery.organization_id != Incident.organization_id),
                ),
                "webhook_delivery_slo_event_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(NotificationDelivery)
                    .join(
                        SLOAlertEvent, NotificationDelivery.slo_alert_event_id == SLOAlertEvent.id
                    )
                    .join(SLOAlertState, SLOAlertEvent.alert_state_id == SLOAlertState.id)
                    .join(SLOAlertPolicy, SLOAlertState.policy_id == SLOAlertPolicy.id)
                    .where(NotificationDelivery.organization_id != SLOAlertPolicy.organization_id),
                ),
                "github_integration_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(GitHubIntegration)
                    .join(Service, GitHubIntegration.service_id == Service.id)
                    .where(GitHubIntegration.organization_id != Service.organization_id),
                ),
                "github_deployment_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(GitHubDeployment)
                    .join(Service, GitHubDeployment.service_id == Service.id)
                    .where(GitHubDeployment.organization_id != Service.organization_id),
                ),
                "github_deployment_integration_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(GitHubDeployment)
                    .join(
                        GitHubIntegration,
                        GitHubDeployment.integration_id == GitHubIntegration.id,
                    )
                    .where(GitHubDeployment.organization_id != GitHubIntegration.organization_id),
                ),
                "incident_deployment_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentDeployment)
                    .join(Incident, IncidentDeployment.incident_id == Incident.id)
                    .where(IncidentDeployment.organization_id != Incident.organization_id),
                ),
                "incident_deployment_deployment_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentDeployment)
                    .join(
                        GitHubDeployment,
                        IncidentDeployment.deployment_id == GitHubDeployment.id,
                    )
                    .where(IncidentDeployment.organization_id != GitHubDeployment.organization_id),
                ),
                "on_call_member_schedule_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(OnCallScheduleMember)
                    .join(OnCallSchedule, OnCallScheduleMember.schedule_id == OnCallSchedule.id)
                    .where(OnCallScheduleMember.organization_id != OnCallSchedule.organization_id),
                ),
                "escalation_policy_service_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentEscalationPolicy)
                    .join(Service, IncidentEscalationPolicy.service_id == Service.id)
                    .where(IncidentEscalationPolicy.organization_id != Service.organization_id),
                ),
                "escalation_step_policy_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentEscalationStep)
                    .join(
                        IncidentEscalationPolicy,
                        IncidentEscalationStep.policy_id == IncidentEscalationPolicy.id,
                    )
                    .where(
                        IncidentEscalationStep.organization_id
                        != IncidentEscalationPolicy.organization_id
                    ),
                ),
                "escalation_incident_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentEscalation)
                    .join(Incident, IncidentEscalation.incident_id == Incident.id)
                    .where(IncidentEscalation.organization_id != Incident.organization_id),
                ),
                "escalation_policy_tenant_mismatch": _count(
                    session,
                    select(func.count())
                    .select_from(IncidentEscalation)
                    .join(
                        IncidentEscalationPolicy,
                        IncidentEscalation.policy_id == IncidentEscalationPolicy.id,
                    )
                    .where(
                        IncidentEscalation.organization_id
                        != IncidentEscalationPolicy.organization_id
                    ),
                ),
                "duplicate_active_incidents": _count(
                    session,
                    select(func.count()).select_from(
                        select(Incident.service_id)
                        .where(Incident.status.in_(("open", "acknowledged")))
                        .group_by(Incident.service_id)
                        .having(func.count() > 1)
                        .subquery()
                    ),
                ),
                "mfa_challenge_missing_membership": _count(
                    session,
                    select(func.count())
                    .select_from(MFALoginChallenge)
                    .join(
                        OrganizationMembership,
                        (MFALoginChallenge.user_id == OrganizationMembership.user_id)
                        & (
                            MFALoginChallenge.organization_id
                            == OrganizationMembership.organization_id
                        ),
                    )
                    .where(OrganizationMembership.id.is_(None)),
                ),
            }
            report["invariant_counts"] = invariant_counts
            report["invariant_failures"] = {
                name: value for name, value in invariant_counts.items() if value
            }

            count_models = {
                "organizations": models.Organization,
                "users": models.User,
                "organization_memberships": models.OrganizationMembership,
                "user_sessions": models.UserSession,
                "api_keys": models.APIKey,
                "services": models.Service,
                "incidents": models.Incident,
                "open_incidents": Incident,
                "incident_events": IncidentEvent,
                "incident_deployments": IncidentDeployment,
                "webhook_endpoints": models.WebhookEndpoint,
                "notification_deliveries": NotificationDelivery,
                "github_integrations": GitHubIntegration,
                "github_deployments": GitHubDeployment,
                "mfa_credentials": MFACredential,
                "mfa_recovery_codes": MFARecoveryCode,
                "mfa_login_challenges": MFALoginChallenge,
                "audit_events": models.AuditEvent,
            }
            counts = {
                name: _count(session, select(func.count()).select_from(model))
                for name, model in count_models.items()
                if name != "open_incidents"
            }
            counts["open_incidents"] = _count(
                session,
                select(func.count())
                .select_from(Incident)
                .where(Incident.status.in_(("open", "acknowledged"))),
            )
            counts["queued_notification_deliveries"] = _count(
                session,
                select(func.count())
                .select_from(NotificationDelivery)
                .where(NotificationDelivery.status.in_(("queued", "delivering"))),
            )
            counts["confirmed_mfa_credentials"] = _count(
                session,
                select(func.count())
                .select_from(MFACredential)
                .where(MFACredential.confirmed_at.is_not(None)),
            )
            report["counts"] = counts

            report["valid"] = (
                report["revision_matches"]
                and not report["missing_tables"]
                and not report["missing_indexes"]
                and report["foreign_key_orphan_count"] == 0
                and not report["invariant_failures"]
            )
            if not report["valid"]:
                report["errors"].append(
                    {
                        "code": "database_validation_failed",
                        "message": "Recovered database failed schema or invariant validation",
                    }
                )
    except Exception as exc:  # noqa: BLE001 - preserve sanitized aggregate diagnostics
        report["valid"] = False
        report["errors"].append(
            {
                "code": "database_validation_failed",
                "message": "Recovered database could not be validated",
                "error_type": type(exc).__name__,
            }
        )
    return report


def validate_mfa_recovery(session_factory: sessionmaker) -> dict[str, Any]:
    """Validate encrypted MFA state, recovery hashes, and replay/pending metadata."""
    settings = get_settings()
    report: dict[str, Any] = {
        "valid": False,
        "key_configured": bool(settings.ognivar_mfa_encryption_key),
        "previous_key_configured": bool(settings.ognivar_mfa_encryption_key_previous),
        "credential_total": 0,
        "credential_confirmed": 0,
        "credential_pending": 0,
        "decryptable_credentials": 0,
        "missing_key_credentials": 0,
        "malformed_credentials": 0,
        "undecryptable_credentials": 0,
        "replay_state_credentials": 0,
        "invalid_counter_credentials": 0,
        "recovery_codes_total": 0,
        "recovery_codes_consumed": 0,
        "invalid_recovery_code_hashes": 0,
        "challenges_total": 0,
        "challenges_consumed": 0,
        "invalid_challenge_hashes": 0,
        "errors": [],
    }
    try:
        with session_factory() as session:
            credentials = session.execute(
                select(
                    MFACredential.user_id,
                    MFACredential.secret_ciphertext,
                    MFACredential.confirmed_at,
                    MFACredential.last_used_totp_counter,
                )
            ).all()
            for user_id, ciphertext, confirmed_at, counter in credentials:
                report["credential_total"] += 1
                if confirmed_at is None:
                    report["credential_pending"] += 1
                else:
                    report["credential_confirmed"] += 1
                if counter is not None:
                    report["replay_state_credentials"] += 1
                    if counter < 0:
                        report["invalid_counter_credentials"] += 1
                try:
                    decrypt_totp_secret(ciphertext, user_id=user_id)
                    report["decryptable_credentials"] += 1
                except MFAConfigurationError:
                    report["missing_key_credentials"] += 1
                except MFAInvalidCiphertextError:
                    # Distinguish envelope structure failures from authentication failures
                    # without ever exposing ciphertext or plaintext.
                    from app.mfa_crypto import parse_totp_envelope

                    try:
                        parse_totp_envelope(ciphertext)
                        report["undecryptable_credentials"] += 1
                    except MFAInvalidCiphertextError:
                        report["malformed_credentials"] += 1

            recovery_codes = session.execute(
                select(MFARecoveryCode.code_hash, MFARecoveryCode.consumed_at)
            ).all()
            for code_hash, consumed_at in recovery_codes:
                report["recovery_codes_total"] += 1
                if consumed_at is not None:
                    report["recovery_codes_consumed"] += 1
                if not isinstance(code_hash, str) or not _SHA256_RE.fullmatch(code_hash):
                    report["invalid_recovery_code_hashes"] += 1

            challenges = session.execute(
                select(MFALoginChallenge.token_hash, MFALoginChallenge.consumed_at)
            ).all()
            for token_hash, consumed_at in challenges:
                report["challenges_total"] += 1
                if consumed_at is not None:
                    report["challenges_consumed"] += 1
                if (
                    not isinstance(token_hash, str)
                    or not _SHA256_RE.fullmatch(token_hash)
                    or token_hash.startswith("ogmc_")
                ):
                    report["invalid_challenge_hashes"] += 1

            report["valid"] = (
                report["missing_key_credentials"] == 0
                and report["malformed_credentials"] == 0
                and report["undecryptable_credentials"] == 0
                and report["invalid_counter_credentials"] == 0
                and report["invalid_recovery_code_hashes"] == 0
                and report["invalid_challenge_hashes"] == 0
                and (report["credential_total"] == 0 or report["key_configured"])
            )
            if not report["valid"]:
                report["errors"].append(
                    {
                        "code": "mfa_validation_failed",
                        "message": "Recovered MFA state failed key, ciphertext, or hash validation",
                    }
                )
    except Exception as exc:  # noqa: BLE001 - preserve sanitized aggregate diagnostics
        report["valid"] = False
        report["errors"].append(
            {
                "code": "mfa_validation_failed",
                "message": "Recovered MFA state could not be validated",
                "error_type": type(exc).__name__,
            }
        )
    return report


def validate_worker_recovery(
    session_factory: sessionmaker,
    *,
    max_runtime_seconds: float = 5.0,
) -> dict[str, Any]:
    """Exercise bounded worker startup and maintenance without external network calls."""
    report: dict[str, Any] = {
        "valid": False,
        "scheduled_checks": 0,
        "processed_check_jobs": 0,
        "processed_notifications": 0,
        "processed_email_notifications": 0,
        "processed_escalations": 0,
        "evaluated_slo_alert_policies": 0,
        "scheduled_backups": 0,
        "pruned_mfa_challenges": 0,
        "pruned_mfa_pending_enrollments": 0,
        "elapsed_seconds": 0.0,
        "external_calls_performed": False,
        "errors": [],
    }
    try:
        from app.worker import run_once

        def forbidden_checker(_url: str, _timeout: float):
            raise AssertionError("External checks are forbidden during recovery validation")

        summary = run_once(
            session_factory,
            max_check_jobs=0,
            max_notification_jobs=0,
            max_email_notification_jobs=0,
            max_escalation_jobs=0,
            max_slo_alert_policies=0,
            max_runtime_seconds=max_runtime_seconds,
            checker=forbidden_checker,
            enable_backup_scheduling=False,
        )
        report.update(
            {
                "scheduled_checks": summary.scheduled_checks,
                "processed_check_jobs": summary.processed_check_jobs,
                "processed_notifications": summary.processed_notifications,
                "processed_email_notifications": summary.processed_email_notifications,
                "processed_escalations": summary.processed_escalations,
                "evaluated_slo_alert_policies": summary.evaluated_slo_alert_policies,
                "scheduled_backups": summary.scheduled_backups,
                "pruned_mfa_challenges": summary.pruned_mfa_challenges,
                "pruned_mfa_pending_enrollments": summary.pruned_mfa_pending_enrollments,
                "elapsed_seconds": round(float(summary.elapsed_seconds), 6),
            }
        )
        report["valid"] = not any(
            (
                summary.processed_check_jobs,
                summary.processed_notifications,
                summary.processed_email_notifications,
                summary.processed_escalations,
                summary.evaluated_slo_alert_policies,
            )
        )
        if not report["valid"]:
            report["errors"].append(
                {
                    "code": "worker_validation_failed",
                    "message": "Worker smoke validation performed unexpected external work",
                }
            )
    except Exception as exc:  # noqa: BLE001 - preserve sanitized aggregate diagnostics
        report["valid"] = False
        report["errors"].append(
            {
                "code": "worker_validation_failed",
                "message": "Worker smoke validation failed",
                "error_type": type(exc).__name__,
            }
        )
    return report


def validate_api_recovery(
    session_factory: sessionmaker,
    *,
    api_key: str | None = None,
    session_token: str | None = None,
    expected_mfa_enabled: bool | None = None,
) -> dict[str, Any]:
    """Exercise in-process API readiness, authentication, and tenant isolation."""
    from fastapi.testclient import TestClient

    from app.api import create_app

    settings = get_settings()
    rate_limit_configured = bool(
        settings.ognivar_rate_limit_hash_key or settings.ognivar_bootstrap_key
    )
    report: dict[str, Any] = {
        "valid": False,
        "health_status": None,
        "ready_status": None,
        "unauthenticated_services_status": None,
        "unauthenticated_mfa_status": None,
        "rate_limit_configured": rate_limit_configured,
        "api_key_authenticated_services_status": None,
        "api_key_tenant_isolation_ok": None,
        "api_key_service_count": None,
        "api_key_mfa_endpoint_denied": None,
        "session_authenticated_services_status": None,
        "session_tenant_isolation_ok": None,
        "session_service_count": None,
        "session_mfa_status": None,
        "session_mfa_enabled": None,
        "authenticated_checks_skipped": not (api_key or session_token),
        "errors": [],
    }
    application = create_app()
    application.state.rate_limit_session_factory = session_factory

    def override_get_session():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    application.dependency_overrides[get_session] = override_get_session
    try:
        with TestClient(application) as client:
            health = client.get("/health")
            report["health_status"] = health.status_code
            ready = client.get("/ready")
            report["ready_status"] = ready.status_code
            unauth_services = client.get("/api/v1/services")
            report["unauthenticated_services_status"] = unauth_services.status_code
            if rate_limit_configured:
                unauth_mfa = client.get("/api/v1/auth/mfa/status")
                report["unauthenticated_mfa_status"] = unauth_mfa.status_code

            if api_key:
                services = client.get("/api/v1/services", headers={"X-API-Key": api_key})
                report["api_key_authenticated_services_status"] = services.status_code
                if services.status_code == 200:
                    returned_ids = {item.get("id") for item in services.json()}
                    report["api_key_service_count"] = len(returned_ids)
                    with session_factory() as session:
                        key_record = session.scalar(
                            select(APIKey).where(
                                APIKey.key_prefix == api_key[:12],
                                APIKey.revoked_at.is_(None),
                            )
                        )
                        expected_ids: set[str] = set()
                        key_verified = key_record is not None and hmac.compare_digest(
                            key_record.key_hash, hash_api_key(api_key)
                        )
                        if key_verified:
                            expected_ids = set(
                                session.scalars(
                                    select(Service.id)
                                    .where(Service.organization_id == key_record.organization_id)
                                    .order_by(Service.created_at.desc())
                                    .limit(50)
                                ).all()
                            )
                    report["api_key_tenant_isolation_ok"] = (
                        key_verified and returned_ids == expected_ids
                    )
                if rate_limit_configured:
                    denied = client.get("/api/v1/auth/mfa/status", headers={"X-API-Key": api_key})
                    report["api_key_mfa_endpoint_denied"] = denied.status_code in (401, 403)

            if session_token:
                auth_headers = {"Authorization": f"Bearer {session_token}"}
                services = client.get("/api/v1/services", headers=auth_headers)
                report["session_authenticated_services_status"] = services.status_code
                if services.status_code == 200:
                    returned_ids = {item.get("id") for item in services.json()}
                    report["session_service_count"] = len(returned_ids)
                    with session_factory() as session:
                        session_record = session.scalar(
                            select(UserSession).where(
                                UserSession.token_hash == hash_token(session_token),
                                UserSession.revoked_at.is_(None),
                            )
                        )
                        expected_ids = set()
                        if session_record is not None:
                            expected_ids = set(
                                session.scalars(
                                    select(Service.id)
                                    .where(
                                        Service.organization_id == session_record.organization_id
                                    )
                                    .order_by(Service.created_at.desc())
                                    .limit(50)
                                ).all()
                            )
                    report["session_tenant_isolation_ok"] = returned_ids == expected_ids
                if rate_limit_configured:
                    mfa_status = client.get("/api/v1/auth/mfa/status", headers=auth_headers)
                    report["session_mfa_status"] = mfa_status.status_code
                    if mfa_status.status_code == 200:
                        try:
                            report["session_mfa_enabled"] = bool(mfa_status.json().get("enabled"))
                        except ValueError:
                            report["session_mfa_enabled"] = None

        checks = [
            report["health_status"] == 200,
            report["ready_status"] == 200,
            report["unauthenticated_services_status"] == 401,
            not rate_limit_configured or report["unauthenticated_mfa_status"] == 401,
        ]
        if api_key:
            checks.extend(
                [
                    report["api_key_authenticated_services_status"] == 200,
                    report["api_key_tenant_isolation_ok"] is True,
                    not rate_limit_configured or report["api_key_mfa_endpoint_denied"] is True,
                ]
            )
        if session_token:
            checks.extend(
                [
                    report["session_authenticated_services_status"] == 200,
                    report["session_tenant_isolation_ok"] is True,
                    not rate_limit_configured or report["session_mfa_status"] == 200,
                ]
            )
            if expected_mfa_enabled is not None and rate_limit_configured:
                checks.append(report["session_mfa_enabled"] == expected_mfa_enabled)
        report["valid"] = all(checks)
        if not report["valid"]:
            report["errors"].append(
                {
                    "code": "api_validation_failed",
                    "message": "In-process API recovery smoke validation failed",
                }
            )
    except Exception as exc:  # noqa: BLE001 - preserve sanitized aggregate diagnostics
        report["valid"] = False
        report["errors"].append(
            {
                "code": "api_validation_failed",
                "message": "In-process API recovery smoke validation could not complete",
                "error_type": type(exc).__name__,
            }
        )
    finally:
        application.dependency_overrides.clear()
    return report


def validate_recovery_smoke(
    session_factory: sessionmaker,
    *,
    expected_revision: str | None | object = _UNSET,
    api_key: str | None = None,
    session_token: str | None = None,
    expected_mfa_enabled: bool | None = None,
) -> dict[str, Any]:
    """Run database, MFA, worker, and API recovery checks in safe order."""
    database = validate_recovered_database(
        session_factory,
        expected_revision=expected_revision,
    )
    mfa = validate_mfa_recovery(session_factory)
    worker = validate_worker_recovery(session_factory)
    api = validate_api_recovery(
        session_factory,
        api_key=api_key,
        session_token=session_token,
        expected_mfa_enabled=expected_mfa_enabled,
    )
    return {
        "valid": bool(database["valid"] and mfa["valid"] and worker["valid"] and api["valid"]),
        "validated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "database": database,
        "mfa": mfa,
        "worker": worker,
        "api": api,
    }
