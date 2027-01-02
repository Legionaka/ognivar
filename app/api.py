import json
import logging
import re
import time
import uuid
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from prometheus_client.exposition import generate_latest
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload
from starlette.concurrency import run_in_threadpool
from starlette.staticfiles import StaticFiles
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.auth import API_KEY_SCOPES, Principal, issue_api_key, require_bootstrap_key, require_scope
from app.burn_rate import calculate_burn_rate
from app.communications import router as communications_router
from app.config import Settings, get_settings
from app.database import SessionLocal, dispose_engine, get_session
from app.deployment_correlation import correlate_deployment_to_recent_incidents
from app.error_budget import calculate_error_budget
from app.escalation import cancel_incident_escalation
from app.github import (
    MAX_GITHUB_WEBHOOK_BYTES,
    derive_github_webhook_secret,
    extract_deployment_event,
    verify_github_signature,
)
from app.health import DependencyProbeError, check_readiness, startup_dependency_probe
from app.identity import record_audit_event
from app.identity import router as identity_router
from app.lifecycle import LifecycleManager, LifecycleState
from app.metrics import (
    HttpMetrics,
    build_queue_diagnostics_registry,
    is_metrics_client_allowed,
    verify_metrics_bearer_token,
)
from app.mfa_api import router as mfa_router
from app.models import (
    APIKey,
    AuditEvent,
    CheckJob,
    GitHubDeployment,
    GitHubDeploymentEvent,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
    IncidentEvent,
    IncidentPostmortem,
    NotificationDelivery,
    Organization,
    OrganizationMembership,
    PostmortemAction,
    Service,
    ServiceCheck,
    ServiceLevelObjective,
    SLOAlertEvent,
    SLOAlertPolicy,
    SLOAlertState,
    User,
    WebhookEndpoint,
)
from app.notifications import derive_signing_secret, enqueue_incident_event
from app.observability import configure_logging, normalize_request_id, request_id_var
from app.onboarding import router as onboarding_router
from app.oncall_api import router as oncall_router
from app.rate_limiting import consume_rate_limit, get_rate_limit_policy
from app.release import APP_VERSION
from app.reliability import build_reliability_overview
from app.runtime_config import validate_runtime_configuration
from app.schemas import (
    APIKeyCreate,
    APIKeyIssuedOut,
    APIKeyOut,
    BurnRateResultOut,
    CheckOut,
    ErrorBudgetResultOut,
    GitHubDeploymentDetailOut,
    GitHubDeploymentOut,
    GitHubIntegrationCreate,
    GitHubIntegrationIssuedOut,
    GitHubIntegrationOut,
    GitHubIntegrationUpdate,
    GitHubWebhookAcceptedOut,
    IncidentDetailOut,
    IncidentOut,
    JobOut,
    NotificationDeliveryDetailOut,
    NotificationDeliveryOut,
    NotificationDeliveryPageOut,
    NotificationDeliverySummaryOut,
    OrganizationCreate,
    OrganizationOut,
    OrganizationProvisionedOut,
    PostmortemActionCreate,
    PostmortemActionOut,
    PostmortemActionUpdate,
    PostmortemCreate,
    PostmortemDetailOut,
    PostmortemIncidentOut,
    PostmortemOut,
    PostmortemUpdate,
    ReliabilityOverviewOut,
    ServiceCreate,
    ServiceLevelObjectiveCreate,
    ServiceLevelObjectiveOut,
    ServiceLevelObjectiveUpdate,
    ServiceOut,
    ServiceUpdate,
    SLIResultOut,
    SLOAlertEventPageOut,
    SLOAlertPolicyCreate,
    SLOAlertPolicyOut,
    SLOAlertPolicyUpdate,
    SLOAlertStateOut,
    SLODeliveryAnalyticsOut,
    WebhookEndpointCreate,
    WebhookEndpointIssuedOut,
    WebhookEndpointOut,
    WebhookEndpointUpdate,
)
from app.sli import calculate_sli
from app.status_pages import router as status_pages_router
from app.telemetry import router as telemetry_router

FULL_SCOPES = sorted(API_KEY_SCOPES)
MAX_MANUAL_NOTIFICATION_RETRIES = 3


def require_reliability_read(
    principal: Principal = Depends(require_scope("monitor:read")),
) -> Principal:
    """Require service and SLO read permissions for the combined reliability overview."""
    if "slos:read" not in principal.scopes:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Credential does not have the required permission: slos:read",
        )
    return principal


def _tenant_service(db: Session, service_id: str, organization_id: str) -> Service:
    service = db.scalar(
        select(Service).where(
            Service.id == service_id,
            Service.organization_id == organization_id,
        )
    )
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return service


def _tenant_slo(
    db: Session,
    service_id: str,
    slo_id: str,
    organization_id: str,
    *,
    for_update: bool = False,
) -> ServiceLevelObjective:
    statement = select(ServiceLevelObjective).where(
        ServiceLevelObjective.id == slo_id,
        ServiceLevelObjective.service_id == service_id,
        ServiceLevelObjective.organization_id == organization_id,
    )
    if for_update:
        statement = statement.with_for_update()
    objective = db.scalar(statement)
    if objective is None:
        raise HTTPException(status_code=404, detail="SLO not found")
    return objective


def _enriched_slo(db: Session, objective: ServiceLevelObjective, service_name: str) -> dict:
    result = ServiceLevelObjectiveOut.model_validate(objective).model_dump()
    result["service_name"] = service_name
    if not objective.is_enabled:
        result.update(
            status="disabled",
            sli_percentage=None,
            meets_target=None,
            total_checks=None,
            good_checks=None,
            consumed_bad_checks=None,
            remaining_bad_checks=None,
            allowed_bad_checks=None,
            budget_remaining_percentage=None,
            burn_rates=[],
        )
        return result

    sli = calculate_sli(db, objective)
    budget = calculate_error_budget(db, objective)
    burn_rate = calculate_burn_rate(db, objective)
    window_names = {
        timedelta(hours=1): "1h",
        timedelta(hours=6): "6h",
        timedelta(hours=24): "24h",
        timedelta(days=3): "3d",
    }
    result.update(
        status=sli.status,
        sli_percentage=sli.sli_percentage,
        meets_target=sli.meets_target,
        total_checks=sli.total_checks,
        good_checks=sli.good_checks,
        consumed_bad_checks=budget.consumed_bad_checks,
        remaining_bad_checks=budget.remaining_bad_checks,
        allowed_bad_checks=budget.allowed_bad_checks,
        budget_remaining_percentage=budget.budget_remaining_percentage,
        burn_rates=[
            {
                "window": window_names[item.window],
                "window_seconds": int(item.window.total_seconds()),
                "total_checks": item.total_checks,
                "good_checks": item.good_checks,
                "bad_checks": item.bad_checks,
                "error_rate": item.error_rate_percentage,
                "allowed_error_rate": item.allowed_error_rate_percentage,
                "burn_rate": item.burn_rate,
                "status": item.status,
            }
            for item in burn_rate.windows
        ],
    )
    return result


def _tenant_slo_alert_policy(
    db: Session,
    service_id: str,
    slo_id: str,
    policy_id: str,
    organization_id: str,
) -> SLOAlertPolicy:
    policy = db.scalar(
        select(SLOAlertPolicy).where(
            SLOAlertPolicy.id == policy_id,
            SLOAlertPolicy.organization_id == organization_id,
            SLOAlertPolicy.service_id == service_id,
            SLOAlertPolicy.slo_id == slo_id,
        )
    )
    if policy is None:
        raise HTTPException(status_code=404, detail="SLO alert policy not found")
    return policy


def _tenant_postmortem(
    db: Session,
    postmortem_id: str,
    organization_id: str,
    *,
    for_update: bool = False,
) -> IncidentPostmortem:
    statement = select(IncidentPostmortem).where(
        IncidentPostmortem.id == postmortem_id,
        IncidentPostmortem.organization_id == organization_id,
    )
    if for_update:
        statement = statement.with_for_update()
    postmortem = db.scalar(statement)
    if postmortem is None:
        raise HTTPException(status_code=404, detail="Postmortem not found")
    return postmortem


def _postmortem_detail(db: Session, postmortem: IncidentPostmortem) -> PostmortemDetailOut:
    incident = db.scalar(
        select(Incident).where(
            Incident.id == postmortem.incident_id,
            Incident.organization_id == postmortem.organization_id,
        )
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Postmortem incident not found")
    actions = list(
        db.scalars(
            select(PostmortemAction)
            .where(
                PostmortemAction.postmortem_id == postmortem.id,
                PostmortemAction.organization_id == postmortem.organization_id,
            )
            .order_by(PostmortemAction.created_at, PostmortemAction.id)
        )
    )
    return PostmortemDetailOut(
        **PostmortemOut.model_validate(postmortem).model_dump(),
        incident=PostmortemIncidentOut(
            id=incident.id,
            service_id=incident.service_id,
            status=incident.status,
            started_at=incident.started_at,
            resolved_at=incident.resolved_at,
        ),
        actions=[PostmortemActionOut.model_validate(action) for action in actions],
    )


def _validate_postmortem_assignee(
    db: Session,
    user_id: str,
    organization_id: str,
) -> User:
    user = db.scalar(
        select(User)
        .join(OrganizationMembership, OrganizationMembership.user_id == User.id)
        .where(
            User.id == user_id,
            User.disabled_at.is_(None),
            OrganizationMembership.organization_id == organization_id,
        )
    )
    if user is None:
        raise HTTPException(status_code=404, detail="Active organisation member not found")
    return user


def _issue_key_response(
    db: Session,
    organization_id: str,
    name: str,
    scopes: list[str],
    created_by_user_id: str | None = None,
) -> APIKeyIssuedOut:
    plaintext, key = issue_api_key(organization_id, name, scopes)
    key.created_by_user_id = created_by_user_id
    db.add(key)
    db.flush()
    return APIKeyIssuedOut(
        id=key.id,
        name=key.name,
        key_prefix=key.key_prefix,
        scopes=key.scopes,
        key=plaintext,
        created_at=key.created_at,
    )


def create_app(
    settings: Settings | None = None,
    *,
    startup_probe: Callable[[Settings], None] | None = None,
) -> FastAPI:
    http_metrics = HttpMetrics()
    lifecycle = LifecycleManager(role="api")
    logger = logging.getLogger("ognivar.api")

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        startup_ok = False
        active_settings = application.state.settings
        if active_settings is None:
            try:
                active_settings = get_settings()
            except Exception as exc:  # noqa: BLE001 - sanitized startup failure
                failure_code = "configuration_invalid"
                lifecycle.mark_failed(failure_code)
                http_metrics.set_lifecycle_state(LifecycleState.FAILED.value)
                http_metrics.record_startup(outcome="failure", duration_seconds=0.0)
                logger.error(
                    "api_startup_failed",
                    extra={
                        "event": "api.startup.failed",
                        "role": "api",
                        "lifecycle": "failed",
                        "status": "failed",
                        "error_code": failure_code,
                        "error_type": type(exc).__name__,
                    },
                )
                raise RuntimeError("API startup failed") from None
        configure_logging("api", level=getattr(active_settings, "log_level", "INFO"))
        started = time.monotonic()
        startup_phase = "configuration"
        try:
            validation = validate_runtime_configuration(active_settings, role="api")
            if not validation.valid:
                codes = ",".join(sorted({issue.code for issue in validation.errors}))
                settings_names = ",".join(sorted({issue.setting for issue in validation.errors}))
                logger.error(
                    "api startup configuration invalid: %s (%s)",
                    codes,
                    settings_names,
                    extra={
                        "event": "api.startup.failed",
                        "role": "api",
                        "lifecycle": "failed",
                        "status": "failed",
                        "error_code": "configuration_invalid",
                        "error_type": "ConfigurationValidationError",
                    },
                )
                raise RuntimeError("invalid runtime configuration")
            logger.info(
                "api_startup_started",
                extra={
                    "event": "api.startup.started",
                    "role": "api",
                    "lifecycle": "starting",
                    "status": "starting",
                    "app_version": active_settings.app_version,
                    "git_revision": active_settings.app_revision,
                    "build_timestamp": active_settings.build_timestamp,
                    "release_id": active_settings.release_id,
                },
            )
            startup_phase = "dependency"
            probe = application.state.startup_probe or startup_dependency_probe
            await run_in_threadpool(probe, active_settings)
            startup_phase = "initialization"
            schema_status = (
                "current"
                if bool(getattr(active_settings, "schema_compatibility_check", False))
                else "not_checked"
            )
            lifecycle.update_health(database="ok", schema=schema_status)
            http_metrics.set_schema_status(schema_status)
            http_metrics.database_ready.set(1.0)
            http_metrics.database_ready_last_checked_timestamp_seconds.set(time.time())
            lifecycle.mark_ready()
            http_metrics.set_lifecycle_state(LifecycleState.READY.value)
            http_metrics.record_startup(
                outcome="success", duration_seconds=time.monotonic() - started
            )
            startup_ok = True
            logger.info(
                "api_startup_completed",
                extra={
                    "event": "api.startup.completed",
                    "role": "api",
                    "lifecycle": "ready",
                    "status": "ready",
                    "app_version": active_settings.app_version,
                    "git_revision": active_settings.app_revision,
                    "build_timestamp": active_settings.build_timestamp,
                    "release_id": active_settings.release_id,
                },
            )
        except Exception as exc:  # noqa: BLE001 - sanitized startup failure
            failure_code = (
                exc.code
                if isinstance(exc, DependencyProbeError)
                else "configuration_invalid"
                if startup_phase == "configuration"
                else "startup_failed"
            )
            lifecycle.mark_failed(failure_code)
            http_metrics.set_lifecycle_state(LifecycleState.FAILED.value)
            http_metrics.record_startup(
                outcome="failure", duration_seconds=time.monotonic() - started
            )
            logger.error(
                "api_startup_failed",
                extra={
                    "event": "api.startup.failed",
                    "role": "api",
                    "lifecycle": "failed",
                    "status": "failed",
                    "error_code": failure_code,
                    "error_type": type(exc).__name__,
                },
            )
            raise RuntimeError("API startup failed") from None
        except BaseException:
            lifecycle.mark_failed("startup_cancelled")
            http_metrics.set_lifecycle_state(LifecycleState.FAILED.value)
            http_metrics.record_startup(
                outcome="failure", duration_seconds=time.monotonic() - started
            )
            raise
        else:
            try:
                yield
            finally:
                lifecycle.begin_draining()
                http_metrics.set_lifecycle_state(lifecycle.state.value)
                logger.info(
                    "api_shutdown_started",
                    extra={
                        "event": "api.shutdown.started",
                        "role": "api",
                        "lifecycle": "draining",
                        "status": "draining",
                    },
                )
                grace_seconds = float(getattr(active_settings, "shutdown_grace_seconds", 30))
                drained = await run_in_threadpool(lifecycle.wait_until_idle, grace_seconds)
                await run_in_threadpool(dispose_engine)
                lifecycle.mark_stopped()
                http_metrics.set_lifecycle_state(LifecycleState.STOPPED.value)
                http_metrics.database_ready.set(0.0)
                logger.info(
                    "api_shutdown_completed",
                    extra={
                        "event": "api.shutdown.completed",
                        "role": "api",
                        "lifecycle": "stopped",
                        "status": "stopped" if drained else "drain_timeout",
                    },
                )
        finally:
            if not startup_ok:
                await run_in_threadpool(dispose_engine)

    application = FastAPI(
        title="OGNIVAR Monitor API",
        version=APP_VERSION,
        description="Multi-tenant application health monitoring and reliability API.",
        lifespan=lifespan,
    )
    application.state.rate_limit_session_factory = SessionLocal
    application.state.http_metrics = http_metrics
    application.state.lifecycle = lifecycle
    application.state.settings = settings
    application.state.startup_probe = startup_probe
    active_settings = settings or get_settings()

    @application.middleware("http")
    async def sensitive_route_rate_limit(request: Request, call_next):
        policy = get_rate_limit_policy(request.method, request.url.path)
        if policy is None:
            return await call_next(request)

        # Use the transport peer, never an untrusted X-Forwarded-For value.
        client_address = request.client.host if request.client is not None else "unknown"
        settings = get_settings()
        hash_key = settings.ognivar_rate_limit_hash_key or settings.ognivar_bootstrap_key
        try:
            decision = await run_in_threadpool(
                consume_rate_limit,
                request.app.state.rate_limit_session_factory,
                bucket_name=policy.bucket_name,
                client_address=client_address,
                limit=policy.limit,
                window_seconds=policy.window_seconds,
                hash_key=hash_key,
            )
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"detail": "Request protection is temporarily unavailable"},
                headers={"Retry-After": "5", "Cache-Control": "no-store"},
            )

        headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(int(decision.reset_at.timestamp())),
            "Cache-Control": "no-store",
        }
        if not decision.allowed:
            headers["Retry-After"] = str(decision.retry_after_seconds)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Too many requests. Try again later."},
                headers=headers,
            )

        response = await call_next(request)
        response.headers.update(headers)
        return response

    @application.middleware("http")
    async def request_correlation_and_access_log(request: Request, call_next):
        request_id = normalize_request_id(request.headers.get("X-Request-ID"))
        token = request_id_var.set(request_id)
        http_metrics: HttpMetrics = request.app.state.http_metrics
        request_lifecycle: LifecycleManager = request.app.state.lifecycle
        exempt_from_draining = request.url.path in {
            "/health",
            "/ready",
            "/status",
            "/metrics",
        }
        entered_request = False
        in_progress_incremented = False
        try:
            http_metrics.requests_in_progress.inc()
            in_progress_incremented = True
        except Exception as exc:
            logger.warning(
                "http_metrics_failed",
                extra={"event": "metrics.http.failed", "error_type": type(exc).__name__},
            )
        started = time.perf_counter()
        status_code = 500
        try:
            if not exempt_from_draining:
                entered_request = request_lifecycle.try_enter_request()
                if not entered_request:
                    response = JSONResponse(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        content={"detail": "Service is not ready"},
                        headers={"Retry-After": "5", "Cache-Control": "no-store"},
                    )
                    status_code = response.status_code
                    response.headers["X-Request-ID"] = request_id
                    return response
            response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Request-ID"] = request_id
            return response
        except Exception:
            logger.exception(
                "request_failed",
                extra={
                    "event": "http.request.failed",
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                },
            )
            raise
        finally:
            if entered_request:
                request_lifecycle.leave_request()
            elapsed_seconds = time.perf_counter() - started
            try:
                if in_progress_incremented:
                    http_metrics.requests_in_progress.dec()
                matched_route = request.scope.get("route")
                route_label = getattr(matched_route, "path", None) or "unmatched"
                http_metrics.observe_request(
                    method=request.method,
                    route=route_label,
                    status_code=status_code,
                    duration_seconds=elapsed_seconds,
                )
            except Exception as exc:
                logger.warning(
                    "http_metrics_failed",
                    extra={"event": "metrics.http.failed", "error_type": type(exc).__name__},
                )
            duration_ms = round(elapsed_seconds * 1000, 2)
            logger.info(
                "request_completed",
                extra={
                    "event": "http.request.completed",
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            request_id_var.reset(token)

    trusted_proxy_hosts = [
        host.strip() for host in get_settings().trusted_proxy_hosts.split(",") if host.strip()
    ]
    application.add_middleware(
        ProxyHeadersMiddleware,
        trusted_hosts=trusted_proxy_hosts,
    )
    cors_origins = [
        origin.strip()
        for origin in active_settings.ognivar_cors_allow_origins.split(",")
        if origin.strip()
    ]
    if "*" in cors_origins:
        raise ValueError("OGNIVAR_CORS_ALLOW_ORIGINS must contain explicit origins, not '*'")
    if cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "X-API-Key",
                "X-OGNIVAR-Bootstrap-Key",
            ],
        )

    application.include_router(identity_router)
    application.include_router(onboarding_router)
    application.include_router(mfa_router)
    application.include_router(telemetry_router)
    application.include_router(status_pages_router)
    application.include_router(oncall_router)
    application.include_router(communications_router)

    @application.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        """Process liveness; deliberately does not depend on database availability."""
        return {"status": "ok", "service": "ognivar-monitor-api"}

    @application.get("/ready", tags=["system"])
    def readiness(request: Request, db: Session = Depends(get_session)) -> dict[str, str]:
        """Readiness check used by a load balancer or container health probe."""
        http_metrics: HttpMetrics = request.app.state.http_metrics
        readiness_lifecycle: LifecycleManager = request.app.state.lifecycle
        checked_at = time.time()
        if not readiness_lifecycle.is_ready:
            try:
                http_metrics.database_ready.set(0.0)
                http_metrics.database_ready_last_checked_timestamp_seconds.set(checked_at)
            except Exception:
                pass
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Service is not ready",
            )
        settings = request.app.state.settings or get_settings()
        result = check_readiness(db, settings)
        try:
            http_metrics.database_ready.set(1.0 if result.database == "ok" else 0.0)
            http_metrics.database_ready_last_checked_timestamp_seconds.set(checked_at)
            http_metrics.set_schema_status(result.schema)
        except Exception:
            pass
        readiness_lifecycle.update_health(database=result.database, schema=result.schema)
        if not result.ready:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=result.detail or "Service is not ready",
            )
        return {"status": "ready", "database": "ok"}

    @application.get("/status", tags=["system"], include_in_schema=False)
    def diagnostic_status(request: Request) -> dict[str, object]:
        """Sanitized process diagnostics without secrets, tenant data or internal identifiers."""
        settings = request.app.state.settings or get_settings()
        lifecycle_snapshot = request.app.state.lifecycle.snapshot()
        state_value = str(lifecycle_snapshot["state"])
        return {
            "status": "ok" if state_value == LifecycleState.READY.value else state_value,
            "service": "ognivar-monitor-api",
            "role": "api",
            "environment": settings.app_env,
            "release": {
                "app_version": settings.app_version,
                "git_revision": settings.app_revision,
                "build_timestamp": settings.build_timestamp,
                "release_id": settings.release_id,
            },
            "lifecycle": lifecycle_snapshot,
            "components": {
                "api": "ok",
                "database": lifecycle_snapshot["database"],
                "schema": lifecycle_snapshot["schema"],
            },
        }

    def require_metrics_access(request: Request) -> None:
        settings = get_settings()
        if not settings.metrics_enabled:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Operational metrics are disabled",
                headers={"Cache-Control": "no-store"},
            )
        client_host = request.client.host if request.client is not None else None
        if not is_metrics_client_allowed(client_host, settings.metrics_allowed_hosts):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Metrics access is restricted to allowed hosts",
                headers={"Cache-Control": "no-store"},
            )
        if settings.metrics_token:
            auth_header = request.headers.get("Authorization")
            if not auth_header:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Metrics authentication required",
                    headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
                )
            if not verify_metrics_bearer_token(auth_header, settings.metrics_token):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid metrics credentials",
                    headers={"Cache-Control": "no-store"},
                )

    @application.api_route("/metrics", methods=["GET", "HEAD"], include_in_schema=False)
    def prometheus_metrics(
        request: Request,
        _access: None = Depends(require_metrics_access),
        db: Session = Depends(get_session),
    ) -> Response:
        """Expose process-local HTTP metrics and bounded queue diagnostics."""
        settings = get_settings()
        queue_registry = build_queue_diagnostics_registry(
            db, lease_seconds=settings.worker_lease_seconds
        )
        try:
            http_metrics: HttpMetrics = request.app.state.http_metrics
            lifecycle_snapshot = request.app.state.lifecycle.snapshot()
            http_metrics.set_lifecycle_state(str(lifecycle_snapshot["state"]))
            http_metrics.uptime_seconds.set(float(lifecycle_snapshot["uptime_seconds"]))
            payload = generate_latest(http_metrics.registry) + generate_latest(queue_registry)
        except Exception as exc:
            logger.warning(
                "metrics_render_failed",
                extra={"event": "metrics.render.failed", "error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Operational metrics are temporarily unavailable",
                headers={"Cache-Control": "no-store"},
            ) from exc
        headers = {"Cache-Control": "no-store", "Content-Length": str(len(payload))}
        return Response(
            content=b"" if request.method == "HEAD" else payload,
            media_type=CONTENT_TYPE_LATEST,
            headers=headers,
        )

    @application.post(
        "/api/v1/bootstrap/default-key",
        response_model=APIKeyIssuedOut,
        status_code=status.HTTP_201_CREATED,
        tags=["bootstrap"],
    )
    def bootstrap_default_key(
        db: Session = Depends(get_session),
        _bootstrap: None = Depends(require_bootstrap_key),
    ) -> APIKeyIssuedOut:
        organization = db.scalar(select(Organization).where(Organization.slug == "default"))
        if organization is None:
            raise HTTPException(status_code=404, detail="Default organization was not found")
        active_key = db.scalar(
            select(APIKey.id).where(
                APIKey.organization_id == organization.id,
                APIKey.revoked_at.is_(None),
            )
        )
        if active_key is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The default organization already has an active API key",
            )
        issued = _issue_key_response(
            db,
            organization.id,
            "Default organization owner",
            FULL_SCOPES,
        )
        record_audit_event(
            db,
            organization.id,
            "credential.default_api_key_bootstrapped",
            "api_key",
            issued.id,
            details={"name": issued.name, "scopes": issued.scopes},
        )
        db.commit()
        return issued

    @application.post(
        "/api/v1/organizations",
        response_model=OrganizationProvisionedOut,
        status_code=status.HTTP_201_CREATED,
        tags=["organizations"],
    )
    def create_organization(
        payload: OrganizationCreate,
        db: Session = Depends(get_session),
        _bootstrap: None = Depends(require_bootstrap_key),
    ) -> OrganizationProvisionedOut:
        organization = Organization(name=payload.name, slug=payload.slug)
        db.add(organization)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An organization with that slug already exists",
            ) from exc
        issued = _issue_key_response(
            db,
            organization.id,
            f"{organization.name} owner",
            FULL_SCOPES,
        )
        record_audit_event(
            db,
            organization.id,
            "organization.provisioned",
            "organization",
            organization.id,
            details={"slug": organization.slug},
        )
        record_audit_event(
            db,
            organization.id,
            "credential.initial_api_key_created",
            "api_key",
            issued.id,
            details={"name": issued.name, "scopes": issued.scopes},
        )
        db.commit()
        db.refresh(organization)
        return OrganizationProvisionedOut(
            organization=OrganizationOut.model_validate(organization),
            api_key=issued,
        )

    @application.get(
        "/api/v1/organization",
        response_model=OrganizationOut,
        tags=["organizations"],
    )
    def get_organization(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> Organization:
        organization = db.get(Organization, principal.organization_id)
        if organization is None:
            raise HTTPException(status_code=404, detail="Organization not found")
        return organization

    @application.post(
        "/api/v1/api-keys",
        response_model=APIKeyIssuedOut,
        status_code=status.HTTP_201_CREATED,
        tags=["api-keys"],
    )
    def create_api_key(
        payload: APIKeyCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("keys:manage")),
    ) -> APIKeyIssuedOut:
        scopes = payload.scopes or sorted(principal.scopes)
        if not set(scopes).issubset(principal.scopes):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="A credential cannot grant scopes it does not possess",
            )
        issued = _issue_key_response(
            db,
            principal.organization_id,
            payload.name,
            scopes,
            created_by_user_id=principal.user.id if principal.user is not None else None,
        )
        record_audit_event(
            db,
            principal.organization_id,
            "credential.api_key_created",
            "api_key",
            issued.id,
            principal=principal,
            details={"name": issued.name, "scopes": issued.scopes},
        )
        db.commit()
        return issued

    @application.get(
        "/api/v1/api-keys",
        response_model=list[APIKeyOut],
        tags=["api-keys"],
    )
    def list_api_keys(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("keys:manage")),
    ) -> list[APIKey]:
        return list(
            db.scalars(
                select(APIKey)
                .where(APIKey.organization_id == principal.organization_id)
                .order_by(APIKey.created_at.desc())
            )
        )

    @application.delete(
        "/api/v1/api-keys/{api_key_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["api-keys"],
    )
    def revoke_api_key(
        api_key_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("keys:manage")),
    ) -> Response:
        # Serialize management-key revocations per tenant so concurrent requests
        # cannot both pass the last-admin-key check and remove every recovery key.
        organization_id = db.scalar(
            select(Organization.id)
            .where(Organization.id == principal.organization_id)
            .with_for_update()
        )
        if organization_id is None:
            raise HTTPException(status_code=404, detail="Organisation not found")

        target = db.scalar(
            select(APIKey).where(
                APIKey.id == api_key_id,
                APIKey.organization_id == principal.organization_id,
            )
        )
        if target is None:
            raise HTTPException(status_code=404, detail="API key not found")
        if principal.api_key is not None and target.id == principal.api_key.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An API key cannot revoke itself",
            )
        if target.revoked_at is not None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        if "keys:manage" in target.scopes:
            active_admin_keys = list(
                db.scalars(
                    select(APIKey).where(
                        APIKey.organization_id == principal.organization_id,
                        APIKey.revoked_at.is_(None),
                    )
                )
            )
            admin_count = sum("keys:manage" in item.scopes for item in active_admin_keys)
            if admin_count <= 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="The last API key with keys:manage cannot be revoked",
                )
        target.revoked_at = datetime.now(UTC)
        record_audit_event(
            db,
            principal.organization_id,
            "credential.api_key_revoked",
            "api_key",
            target.id,
            principal=principal,
            details={"name": target.name},
        )
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.post(
        "/api/v1/services",
        response_model=ServiceOut,
        status_code=status.HTTP_201_CREATED,
        tags=["services"],
    )
    def create_service(
        payload: ServiceCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> Service:
        now = datetime.now(UTC)
        service = Service(
            organization_id=principal.organization_id,
            **payload.model_dump(),
            current_status="unknown",
            next_check_at=now,
            created_at=now,
            updated_at=now,
        )
        db.add(service)
        db.commit()
        db.refresh(service)
        return service

    @application.get(
        "/api/v1/services",
        response_model=list[ServiceOut],
        tags=["services"],
    )
    def list_services(
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> list[Service]:
        statement = (
            select(Service)
            .where(Service.organization_id == principal.organization_id)
            .order_by(Service.created_at.desc())
            .limit(limit)
        )
        return list(db.scalars(statement))

    @application.get(
        "/api/v1/reliability/overview",
        response_model=ReliabilityOverviewOut,
        tags=["reliability"],
    )
    def get_reliability_overview(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_reliability_read),
    ) -> ReliabilityOverviewOut:
        """Return tenant-wide health aggregates and a bounded active-incident preview."""
        return build_reliability_overview(db, principal.organization_id)

    @application.get(
        "/api/v1/services/{service_id}",
        response_model=ServiceOut,
        tags=["services"],
    )
    def get_service(
        service_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> Service:
        return _tenant_service(db, service_id, principal.organization_id)

    @application.patch(
        "/api/v1/services/{service_id}",
        response_model=ServiceOut,
        tags=["services"],
    )
    def update_service(
        service_id: str,
        payload: ServiceUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> Service:
        service = _tenant_service(db, service_id, principal.organization_id)
        values = payload.model_dump(exclude_unset=True)
        now = datetime.now(UTC)

        if "monitor_enabled" in values and values["monitor_enabled"] != service.monitor_enabled:
            service.consecutive_failure_count = 0
            service.consecutive_success_count = 0
            if values["monitor_enabled"]:
                service.next_check_at = now
            elif service.is_flapping:
                db.add(
                    AuditEvent(
                        organization_id=service.organization_id,
                        action="service.flapping_stopped",
                        target_type="service",
                        target_id=service.id,
                        details={"reason": "monitoring_paused"},
                        created_at=now,
                    )
                )
                service.is_flapping = False
                service.flapping_since = None

        if values.get("flapping_detection_enabled") is False and service.is_flapping:
            db.add(
                AuditEvent(
                    organization_id=service.organization_id,
                    action="service.flapping_stopped",
                    target_type="service",
                    target_id=service.id,
                    details={"reason": "detection_disabled"},
                    created_at=now,
                )
            )
            service.is_flapping = False
            service.flapping_since = None

        for field, value in values.items():
            setattr(service, field, value)
        service.updated_at = now
        db.commit()
        db.refresh(service)
        return service

    @application.post(
        "/api/v1/services/{service_id}/slos",
        response_model=ServiceLevelObjectiveOut,
        status_code=status.HTTP_201_CREATED,
        tags=["slos"],
    )
    def create_slo(
        service_id: str,
        payload: ServiceLevelObjectiveCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> ServiceLevelObjective:
        service = _tenant_service(db, service_id, principal.organization_id)
        now = datetime.now(UTC)
        objective = ServiceLevelObjective(
            organization_id=principal.organization_id,
            service_id=service.id,
            **payload.model_dump(),
            created_at=now,
            updated_at=now,
        )
        db.add(objective)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An SLO with this name already exists for the service",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "slo.created",
            "service_level_objective",
            objective.id,
            principal=principal,
            details={"service_id": service.id, "name": objective.name},
        )
        db.commit()
        db.refresh(objective)
        return objective

    @application.get("/api/v1/slos", tags=["slos"])
    def list_organization_slos(
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> list[dict]:
        rows = db.execute(
            select(ServiceLevelObjective, Service.name)
            .join(Service, Service.id == ServiceLevelObjective.service_id)
            .where(ServiceLevelObjective.organization_id == principal.organization_id)
            .order_by(ServiceLevelObjective.created_at.desc(), ServiceLevelObjective.id)
            .limit(limit)
        )
        return [_enriched_slo(db, objective, service_name) for objective, service_name in rows]

    @application.get("/api/v1/slos/{slo_id}", tags=["slos"])
    def get_organization_slo(
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> dict[str, object]:
        objective = db.scalar(
            select(ServiceLevelObjective).where(
                ServiceLevelObjective.id == slo_id,
                ServiceLevelObjective.organization_id == principal.organization_id,
            )
        )
        if objective is None:
            raise HTTPException(status_code=404, detail="SLO not found")
        service = _tenant_service(db, objective.service_id, principal.organization_id)
        return {
            "slo": _enriched_slo(db, objective, service.name),
            "service": ServiceOut.model_validate(service),
        }

    @application.get("/api/v1/slos/{slo_id}/alert-policies", tags=["slos"])
    def get_organization_slo_alert_policies(
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> dict[str, object]:
        objective = db.scalar(
            select(ServiceLevelObjective).where(
                ServiceLevelObjective.id == slo_id,
                ServiceLevelObjective.organization_id == principal.organization_id,
            )
        )
        if objective is None:
            raise HTTPException(status_code=404, detail="SLO not found")
        service = _tenant_service(db, objective.service_id, principal.organization_id)
        policies = db.scalars(
            select(SLOAlertPolicy)
            .where(
                SLOAlertPolicy.organization_id == principal.organization_id,
                SLOAlertPolicy.service_id == objective.service_id,
                SLOAlertPolicy.slo_id == objective.id,
            )
            .order_by(SLOAlertPolicy.created_at, SLOAlertPolicy.id)
        )
        serialized_policies = []
        for policy in policies:
            state = db.scalar(select(SLOAlertState).where(SLOAlertState.policy_id == policy.id))
            serialized_policies.append(
                {
                    **SLOAlertPolicyOut.model_validate(policy).model_dump(),
                    "state": (
                        "inactive"
                        if not policy.is_enabled
                        else state.status
                        if state is not None
                        else "normal"
                    ),
                    "short_burn_rate": state.short_burn_rate if state else None,
                    "long_burn_rate": state.long_burn_rate if state else None,
                    "last_evaluated_at": state.last_evaluated_at if state else None,
                    "fired_at": state.fired_at if state else None,
                    "resolved_at": state.resolved_at if state else None,
                }
            )
        return {
            "slo": _enriched_slo(db, objective, service.name),
            "policies": serialized_policies,
        }

    @application.get(
        "/api/v1/services/{service_id}/slos",
        response_model=list[ServiceLevelObjectiveOut],
        tags=["slos"],
    )
    def list_slos(
        service_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> list[ServiceLevelObjective]:
        service = _tenant_service(db, service_id, principal.organization_id)
        return list(
            db.scalars(
                select(ServiceLevelObjective)
                .where(
                    ServiceLevelObjective.organization_id == principal.organization_id,
                    ServiceLevelObjective.service_id == service.id,
                )
                .order_by(ServiceLevelObjective.created_at.desc(), ServiceLevelObjective.id)
                .limit(limit)
            )
        )

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}",
        response_model=ServiceLevelObjectiveOut,
        tags=["slos"],
    )
    def get_slo(
        service_id: str,
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> ServiceLevelObjective:
        _tenant_service(db, service_id, principal.organization_id)
        return _tenant_slo(db, service_id, slo_id, principal.organization_id)

    @application.patch(
        "/api/v1/services/{service_id}/slos/{slo_id}",
        response_model=ServiceLevelObjectiveOut,
        tags=["slos"],
    )
    def update_slo(
        service_id: str,
        slo_id: str,
        payload: ServiceLevelObjectiveUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> ServiceLevelObjective:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(
            db,
            service_id,
            slo_id,
            principal.organization_id,
            for_update=True,
        )
        changes = payload.model_dump(exclude_unset=True)
        if "window_days" in changes:
            maximum_policy_window = db.scalar(
                select(func.max(SLOAlertPolicy.long_window_seconds)).where(
                    SLOAlertPolicy.organization_id == principal.organization_id,
                    SLOAlertPolicy.service_id == service_id,
                    SLOAlertPolicy.slo_id == slo_id,
                )
            )
            if maximum_policy_window is not None and maximum_policy_window > (
                changes["window_days"] * 86_400
            ):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="The SLO window cannot be shorter than an attached alert policy window",
                )
        for field, value in changes.items():
            setattr(objective, field, value)
        objective.updated_at = datetime.now(UTC)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An SLO with this name already exists for the service",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "slo.updated",
            "service_level_objective",
            objective.id,
            principal=principal,
            details={"service_id": service_id, "fields": sorted(changes)},
        )
        db.commit()
        db.refresh(objective)
        return objective

    @application.delete(
        "/api/v1/services/{service_id}/slos/{slo_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["slos"],
    )
    def delete_slo(
        service_id: str,
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> Response:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(db, service_id, slo_id, principal.organization_id)
        record_audit_event(
            db,
            principal.organization_id,
            "slo.deleted",
            "service_level_objective",
            objective.id,
            principal=principal,
            details={"service_id": service_id, "name": objective.name},
        )
        db.delete(objective)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/sli",
        response_model=SLIResultOut,
        tags=["slos"],
    )
    def get_slo_sli(
        service_id: str,
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> SLIResultOut:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(db, service_id, slo_id, principal.organization_id)
        if not objective.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A disabled SLO cannot be evaluated",
            )
        return SLIResultOut.model_validate(
            calculate_sli(db, objective),
            from_attributes=True,
        )

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/error-budget",
        response_model=ErrorBudgetResultOut,
        tags=["slos"],
    )
    def get_slo_error_budget(
        service_id: str,
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> ErrorBudgetResultOut:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(db, service_id, slo_id, principal.organization_id)
        if not objective.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A disabled SLO cannot be evaluated",
            )
        return ErrorBudgetResultOut.model_validate(
            calculate_error_budget(db, objective),
            from_attributes=True,
        )

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/burn-rate",
        response_model=BurnRateResultOut,
        tags=["slos"],
    )
    def get_slo_burn_rate(
        service_id: str,
        slo_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> BurnRateResultOut:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(db, service_id, slo_id, principal.organization_id)
        if not objective.is_enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A disabled SLO cannot be evaluated",
            )
        result = calculate_burn_rate(db, objective)
        return BurnRateResultOut(
            objective_id=result.objective_id,
            indicator_type=result.indicator_type,
            target_percentage=result.target_percentage,
            evaluated_at=result.evaluated_at,
            windows=[
                {
                    "window_seconds": int(window.window.total_seconds()),
                    "window_start": window.window_start,
                    "window_end": window.window_end,
                    "total_checks": window.total_checks,
                    "good_checks": window.good_checks,
                    "bad_checks": window.bad_checks,
                    "error_rate_percentage": window.error_rate_percentage,
                    "allowed_error_rate_percentage": window.allowed_error_rate_percentage,
                    "burn_rate": window.burn_rate,
                    "status": window.status,
                }
                for window in result.windows
            ],
        )

    @application.post(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies",
        response_model=SLOAlertPolicyOut,
        status_code=status.HTTP_201_CREATED,
        tags=["slos"],
    )
    def create_slo_alert_policy(
        service_id: str,
        slo_id: str,
        payload: SLOAlertPolicyCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> SLOAlertPolicy:
        service = _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(
            db,
            service.id,
            slo_id,
            principal.organization_id,
            for_update=True,
        )
        if payload.long_window_seconds > objective.window_days * 86_400:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="The alert policy long window cannot exceed the SLO window",
            )

        now = datetime.now(UTC)
        policy = SLOAlertPolicy(
            organization_id=principal.organization_id,
            service_id=service.id,
            slo_id=objective.id,
            **payload.model_dump(),
            created_at=now,
            updated_at=now,
        )
        db.add(policy)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An alert policy with this name already exists for the SLO",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "slo_alert_policy.created",
            "slo_alert_policy",
            policy.id,
            principal=principal,
            details={
                "service_id": service.id,
                "slo_id": objective.id,
                "name": policy.name,
                "severity": policy.severity,
            },
        )
        db.commit()
        db.refresh(policy)
        return policy

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies",
        response_model=list[SLOAlertPolicyOut],
        tags=["slos"],
    )
    def list_slo_alert_policies(
        service_id: str,
        slo_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> list[SLOAlertPolicy]:
        service = _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(db, service.id, slo_id, principal.organization_id)
        return list(
            db.scalars(
                select(SLOAlertPolicy)
                .where(
                    SLOAlertPolicy.organization_id == principal.organization_id,
                    SLOAlertPolicy.service_id == service.id,
                    SLOAlertPolicy.slo_id == objective.id,
                )
                .order_by(SLOAlertPolicy.created_at.desc(), SLOAlertPolicy.id)
                .limit(limit)
            )
        )

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}",
        response_model=SLOAlertPolicyOut,
        tags=["slos"],
    )
    def get_slo_alert_policy(
        service_id: str,
        slo_id: str,
        policy_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> SLOAlertPolicy:
        _tenant_service(db, service_id, principal.organization_id)
        _tenant_slo(db, service_id, slo_id, principal.organization_id)
        return _tenant_slo_alert_policy(
            db,
            service_id,
            slo_id,
            policy_id,
            principal.organization_id,
        )

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}/state",
        response_model=SLOAlertStateOut,
        tags=["slos"],
    )
    def get_slo_alert_state(
        service_id: str,
        slo_id: str,
        policy_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> SLOAlertState:
        _tenant_service(db, service_id, principal.organization_id)
        _tenant_slo(db, service_id, slo_id, principal.organization_id)
        policy = _tenant_slo_alert_policy(
            db,
            service_id,
            slo_id,
            policy_id,
            principal.organization_id,
        )
        state = db.scalar(select(SLOAlertState).where(SLOAlertState.policy_id == policy.id))
        if state is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="SLO alert state not found; the policy has not been evaluated yet",
            )
        return state

    @application.get(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}/events",
        response_model=SLOAlertEventPageOut,
        tags=["slos"],
    )
    def list_slo_alert_events(
        service_id: str,
        slo_id: str,
        policy_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:read")),
    ) -> SLOAlertEventPageOut:
        _tenant_service(db, service_id, principal.organization_id)
        _tenant_slo(db, service_id, slo_id, principal.organization_id)
        policy = _tenant_slo_alert_policy(
            db,
            service_id,
            slo_id,
            policy_id,
            principal.organization_id,
        )
        total = (
            db.scalar(
                select(func.count(SLOAlertEvent.id))
                .join(SLOAlertState, SLOAlertEvent.alert_state_id == SLOAlertState.id)
                .where(SLOAlertState.policy_id == policy.id)
            )
            or 0
        )
        events = list(
            db.scalars(
                select(SLOAlertEvent)
                .join(SLOAlertState, SLOAlertEvent.alert_state_id == SLOAlertState.id)
                .where(SLOAlertState.policy_id == policy.id)
                .order_by(SLOAlertEvent.transition_number.desc())
                .offset(offset)
                .limit(limit)
            )
        )
        return SLOAlertEventPageOut(
            items=events,
            total=total,
            limit=limit,
            offset=offset,
        )

    @application.patch(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}",
        response_model=SLOAlertPolicyOut,
        tags=["slos"],
    )
    def update_slo_alert_policy(
        service_id: str,
        slo_id: str,
        policy_id: str,
        payload: SLOAlertPolicyUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> SLOAlertPolicy:
        _tenant_service(db, service_id, principal.organization_id)
        objective = _tenant_slo(
            db,
            service_id,
            slo_id,
            principal.organization_id,
            for_update=True,
        )
        policy = _tenant_slo_alert_policy(
            db,
            service_id,
            slo_id,
            policy_id,
            principal.organization_id,
        )
        changes = payload.model_dump(exclude_unset=True)
        short_window_seconds = changes.get("short_window_seconds", policy.short_window_seconds)
        long_window_seconds = changes.get("long_window_seconds", policy.long_window_seconds)
        if short_window_seconds >= long_window_seconds:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="The short window must be shorter than the long window",
            )
        if long_window_seconds > objective.window_days * 86_400:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="The alert policy long window cannot exceed the SLO window",
            )
        for field, value in changes.items():
            setattr(policy, field, value)
        policy.updated_at = datetime.now(UTC)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An alert policy with this name already exists for the SLO",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "slo_alert_policy.updated",
            "slo_alert_policy",
            policy.id,
            principal=principal,
            details={"service_id": service_id, "slo_id": slo_id, "fields": sorted(changes)},
        )
        db.commit()
        db.refresh(policy)
        return policy

    @application.delete(
        "/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["slos"],
    )
    def delete_slo_alert_policy(
        service_id: str,
        slo_id: str,
        policy_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("slos:write")),
    ) -> Response:
        _tenant_service(db, service_id, principal.organization_id)
        _tenant_slo(db, service_id, slo_id, principal.organization_id)
        policy = _tenant_slo_alert_policy(
            db,
            service_id,
            slo_id,
            policy_id,
            principal.organization_id,
        )
        record_audit_event(
            db,
            principal.organization_id,
            "slo_alert_policy.deleted",
            "slo_alert_policy",
            policy.id,
            principal=principal,
            details={
                "service_id": service_id,
                "slo_id": slo_id,
                "name": policy.name,
            },
        )
        db.delete(policy)
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.post(
        "/api/v1/services/{service_id}/checks",
        response_model=JobOut,
        status_code=status.HTTP_202_ACCEPTED,
        tags=["checks"],
    )
    def request_check(
        service_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> CheckJob:
        service = _tenant_service(db, service_id, principal.organization_id)
        job = CheckJob(service_id=service.id, status="queued", run_after=datetime.now(UTC))
        db.add(job)
        db.commit()
        db.refresh(job)
        return job

    @application.get(
        "/api/v1/services/{service_id}/checks",
        response_model=list[CheckOut],
        tags=["checks"],
    )
    def list_checks(
        service_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> list[ServiceCheck]:
        service = _tenant_service(db, service_id, principal.organization_id)
        return list(
            db.scalars(
                select(ServiceCheck)
                .where(ServiceCheck.service_id == service.id)
                .order_by(ServiceCheck.created_at.desc())
                .limit(limit)
            )
        )

    @application.get(
        "/api/v1/jobs/{job_id}",
        response_model=JobOut,
        tags=["jobs"],
    )
    def get_job(
        job_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> CheckJob:
        job = db.scalar(
            select(CheckJob)
            .join(Service, Service.id == CheckJob.service_id)
            .where(
                CheckJob.id == job_id,
                Service.organization_id == principal.organization_id,
            )
        )
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @application.get(
        "/api/v1/incidents",
        response_model=list[IncidentOut],
        tags=["incidents"],
    )
    def list_incidents(
        status_filter: str | None = Query(
            default=None,
            alias="status",
            pattern="^(open|acknowledged|resolved)$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> list[Incident]:
        statement = select(Incident).where(Incident.organization_id == principal.organization_id)
        if status_filter is not None:
            statement = statement.where(Incident.status == status_filter)
        statement = statement.order_by(Incident.started_at.desc(), Incident.id).limit(limit)
        return list(db.scalars(statement))

    @application.get(
        "/api/v1/incidents/{incident_id}",
        response_model=IncidentDetailOut,
        tags=["incidents"],
    )
    def get_incident(
        incident_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> Incident:
        incident = db.scalar(
            select(Incident)
            .options(
                selectinload(Incident.events),
                selectinload(Incident.deployments).selectinload(IncidentDeployment.deployment),
                selectinload(Incident.escalation),
            )
            .where(
                Incident.id == incident_id,
                Incident.organization_id == principal.organization_id,
            )
        )
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return incident

    @application.post(
        "/api/v1/incidents/{incident_id}/acknowledge",
        response_model=IncidentOut,
        tags=["incidents"],
    )
    def acknowledge_incident(
        incident_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> Incident:
        incident = db.scalar(
            select(Incident)
            .where(
                Incident.id == incident_id,
                Incident.organization_id == principal.organization_id,
            )
            .with_for_update()
        )
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if incident.status == "resolved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A resolved incident cannot be acknowledged",
            )
        if incident.status == "open":
            now = datetime.now(UTC)
            incident.status = "acknowledged"
            incident.acknowledged_at = now
            incident.acknowledged_by_user_id = (
                principal.user.id if principal.user is not None else None
            )
            incident.updated_at = now
            db.add(
                IncidentEvent(
                    organization_id=incident.organization_id,
                    incident_id=incident.id,
                    actor_user_id=incident.acknowledged_by_user_id,
                    event_type="acknowledged",
                    message="Incident acknowledged.",
                    details={},
                    created_at=now,
                )
            )
            cancel_incident_escalation(db, incident, now, "incident_acknowledged")
            service = db.get(Service, incident.service_id)
            if service is not None:
                enqueue_incident_event(
                    db,
                    incident,
                    service.name,
                    "incident.acknowledged",
                    now,
                )
            record_audit_event(
                db,
                incident.organization_id,
                "incident.acknowledged",
                "incident",
                incident.id,
                principal=principal,
                details={"service_id": incident.service_id},
            )
            db.commit()
            db.refresh(incident)
        return incident

    @application.post(
        "/api/v1/incidents/{incident_id}/resolve",
        response_model=IncidentOut,
        tags=["incidents"],
    )
    def resolve_incident(
        incident_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> Incident:
        incident = db.scalar(
            select(Incident)
            .where(
                Incident.id == incident_id,
                Incident.organization_id == principal.organization_id,
            )
            .with_for_update()
        )
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if incident.status == "resolved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Incident is already resolved",
            )

        now = datetime.now(UTC)
        incident.status = "resolved"
        incident.resolved_at = now
        incident.updated_at = now
        actor_user_id = principal.user.id if principal.user is not None else None
        db.add(
            IncidentEvent(
                organization_id=incident.organization_id,
                incident_id=incident.id,
                actor_user_id=actor_user_id,
                event_type="resolved",
                message="Incident resolved manually.",
                details={},
                created_at=now,
            )
        )
        cancel_incident_escalation(db, incident, now, "incident_resolved")
        service = db.get(Service, incident.service_id)
        if service is not None:
            enqueue_incident_event(
                db,
                incident,
                service.name,
                "incident.resolved",
                now,
            )
        record_audit_event(
            db,
            incident.organization_id,
            "incident.resolved",
            "incident",
            incident.id,
            principal=principal,
            details={"service_id": incident.service_id, "resolution": "manual"},
        )
        db.commit()
        db.refresh(incident)
        return incident

    @application.post(
        "/api/v1/incidents/{incident_id}/postmortem",
        response_model=PostmortemOut,
        status_code=status.HTTP_201_CREATED,
        tags=["postmortems"],
    )
    def create_postmortem(
        incident_id: str,
        payload: PostmortemCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> IncidentPostmortem:
        incident = db.scalar(
            select(Incident).where(
                Incident.id == incident_id,
                Incident.organization_id == principal.organization_id,
            )
        )
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if incident.status != "resolved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A postmortem can only be created for a resolved incident",
            )
        existing = db.scalar(
            select(IncidentPostmortem.id).where(IncidentPostmortem.incident_id == incident.id)
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A postmortem already exists for this incident",
            )

        now = datetime.now(UTC)
        postmortem = IncidentPostmortem(
            organization_id=principal.organization_id,
            incident_id=incident.id,
            **payload.model_dump(),
            status="draft",
            created_by_user_id=principal.user.id if principal.user is not None else None,
            updated_by_user_id=principal.user.id if principal.user is not None else None,
            created_at=now,
            updated_at=now,
        )
        db.add(postmortem)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A postmortem already exists for this incident",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "postmortem.created",
            "postmortem",
            postmortem.id,
            principal=principal,
            details={"incident_id": incident.id},
        )
        db.commit()
        db.refresh(postmortem)
        return postmortem

    @application.get(
        "/api/v1/incidents/{incident_id}/postmortem",
        response_model=PostmortemDetailOut,
        tags=["postmortems"],
    )
    def get_incident_postmortem(
        incident_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> PostmortemDetailOut:
        postmortem = db.scalar(
            select(IncidentPostmortem).where(
                IncidentPostmortem.incident_id == incident_id,
                IncidentPostmortem.organization_id == principal.organization_id,
            )
        )
        if postmortem is None:
            raise HTTPException(status_code=404, detail="Postmortem not found")
        return _postmortem_detail(db, postmortem)

    @application.get(
        "/api/v1/postmortems",
        response_model=list[PostmortemOut],
        tags=["postmortems"],
    )
    def list_postmortems(
        status_filter: str | None = Query(
            default=None,
            alias="status",
            pattern="^(draft|published)$",
        ),
        service_id: str | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> list[IncidentPostmortem]:
        statement = (
            select(IncidentPostmortem)
            .join(Incident, Incident.id == IncidentPostmortem.incident_id)
            .where(
                IncidentPostmortem.organization_id == principal.organization_id,
                Incident.organization_id == principal.organization_id,
            )
        )
        if status_filter is not None:
            statement = statement.where(IncidentPostmortem.status == status_filter)
        if service_id is not None:
            _tenant_service(db, service_id, principal.organization_id)
            statement = statement.where(Incident.service_id == service_id)
        statement = statement.order_by(
            IncidentPostmortem.created_at.desc(),
            IncidentPostmortem.id,
        ).limit(limit)
        return list(db.scalars(statement))

    @application.get(
        "/api/v1/postmortems/{postmortem_id}",
        response_model=PostmortemDetailOut,
        tags=["postmortems"],
    )
    def get_postmortem(
        postmortem_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:read")),
    ) -> PostmortemDetailOut:
        postmortem = _tenant_postmortem(db, postmortem_id, principal.organization_id)
        return _postmortem_detail(db, postmortem)

    @application.patch(
        "/api/v1/postmortems/{postmortem_id}",
        response_model=PostmortemOut,
        tags=["postmortems"],
    )
    def update_postmortem(
        postmortem_id: str,
        payload: PostmortemUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> IncidentPostmortem:
        postmortem = _tenant_postmortem(
            db,
            postmortem_id,
            principal.organization_id,
            for_update=True,
        )
        if postmortem.status != "draft":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Published postmortem narratives cannot be changed",
            )
        updates = payload.model_dump(exclude_unset=True)
        if "title" in updates and updates["title"] is None:
            raise HTTPException(status_code=422, detail="Postmortem title cannot be null")
        if not updates:
            return postmortem

        for field, value in updates.items():
            setattr(postmortem, field, value)
        now = datetime.now(UTC)
        postmortem.updated_at = now
        postmortem.updated_by_user_id = principal.user.id if principal.user is not None else None
        record_audit_event(
            db,
            principal.organization_id,
            "postmortem.updated",
            "postmortem",
            postmortem.id,
            principal=principal,
            details={"changed_fields": sorted(updates)},
        )
        db.commit()
        db.refresh(postmortem)
        return postmortem

    @application.post(
        "/api/v1/postmortems/{postmortem_id}/publish",
        response_model=PostmortemOut,
        tags=["postmortems"],
    )
    def publish_postmortem(
        postmortem_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> IncidentPostmortem:
        postmortem = _tenant_postmortem(
            db,
            postmortem_id,
            principal.organization_id,
            for_update=True,
        )
        if postmortem.status == "published":
            return postmortem

        required_fields = (
            "title",
            "summary",
            "impact",
            "root_cause",
            "detection",
            "resolution",
        )
        missing = [
            field for field in required_fields if not (getattr(postmortem, field) or "").strip()
        ]
        if missing:
            raise HTTPException(
                status_code=422,
                detail={"message": "Postmortem is incomplete", "missing_fields": missing},
            )

        now = datetime.now(UTC)
        postmortem.status = "published"
        postmortem.published_at = now
        postmortem.published_by_user_id = principal.user.id if principal.user is not None else None
        postmortem.updated_by_user_id = postmortem.published_by_user_id
        postmortem.updated_at = now
        record_audit_event(
            db,
            principal.organization_id,
            "postmortem.published",
            "postmortem",
            postmortem.id,
            principal=principal,
            details={"incident_id": postmortem.incident_id},
        )
        db.commit()
        db.refresh(postmortem)
        return postmortem

    @application.post(
        "/api/v1/postmortems/{postmortem_id}/actions",
        response_model=PostmortemActionOut,
        status_code=status.HTTP_201_CREATED,
        tags=["postmortems"],
    )
    def create_postmortem_action(
        postmortem_id: str,
        payload: PostmortemActionCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> PostmortemAction:
        postmortem = _tenant_postmortem(db, postmortem_id, principal.organization_id)
        if payload.assignee_user_id is not None:
            _validate_postmortem_assignee(
                db,
                payload.assignee_user_id,
                principal.organization_id,
            )

        now = datetime.now(UTC)
        action = PostmortemAction(
            organization_id=principal.organization_id,
            postmortem_id=postmortem.id,
            **payload.model_dump(),
            status="open",
            completed_at=None,
            completed_by_user_id=None,
            created_by_user_id=principal.user.id if principal.user is not None else None,
            updated_by_user_id=principal.user.id if principal.user is not None else None,
            created_at=now,
            updated_at=now,
        )
        db.add(action)
        db.flush()
        record_audit_event(
            db,
            principal.organization_id,
            "postmortem.action_created",
            "postmortem_action",
            action.id,
            principal=principal,
            details={"postmortem_id": postmortem.id},
        )
        db.commit()
        db.refresh(action)
        return action

    @application.patch(
        "/api/v1/postmortems/{postmortem_id}/actions/{action_id}",
        response_model=PostmortemActionOut,
        tags=["postmortems"],
    )
    def update_postmortem_action(
        postmortem_id: str,
        action_id: str,
        payload: PostmortemActionUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("monitor:write")),
    ) -> PostmortemAction:
        postmortem = _tenant_postmortem(
            db,
            postmortem_id,
            principal.organization_id,
        )
        action = db.scalar(
            select(PostmortemAction)
            .where(
                PostmortemAction.id == action_id,
                PostmortemAction.postmortem_id == postmortem.id,
                PostmortemAction.organization_id == principal.organization_id,
            )
            .with_for_update()
        )
        if action is None:
            raise HTTPException(status_code=404, detail="Corrective action not found")

        updates = payload.model_dump(exclude_unset=True)
        if "title" in updates and updates["title"] is None:
            raise HTTPException(status_code=422, detail="Corrective action title cannot be null")
        if "status" in updates and updates["status"] is None:
            raise HTTPException(status_code=422, detail="Corrective action status cannot be null")
        if "assignee_user_id" in updates and updates["assignee_user_id"] is not None:
            _validate_postmortem_assignee(
                db,
                updates["assignee_user_id"],
                principal.organization_id,
            )
        if not updates:
            return action

        previous_status = action.status
        for field, value in updates.items():
            setattr(action, field, value)
        now = datetime.now(UTC)
        if action.status == "completed" and (
            previous_status != "completed" or action.completed_at is None
        ):
            action.completed_at = now
            action.completed_by_user_id = principal.user.id if principal.user is not None else None
        elif previous_status == "completed" and action.status != "completed":
            action.completed_at = None
            action.completed_by_user_id = None
        action.updated_at = now
        action.updated_by_user_id = principal.user.id if principal.user is not None else None
        audit_details = {
            "postmortem_id": postmortem.id,
            "changed_fields": sorted(updates),
        }
        if "status" in updates:
            audit_details["previous_status"] = previous_status
            audit_details["status"] = action.status
        record_audit_event(
            db,
            principal.organization_id,
            "postmortem.action_updated",
            "postmortem_action",
            action.id,
            principal=principal,
            details=audit_details,
        )
        db.commit()
        db.refresh(action)
        return action

    @application.post(
        "/api/v1/webhook-endpoints",
        response_model=WebhookEndpointIssuedOut,
        status_code=status.HTTP_201_CREATED,
        tags=["notifications"],
    )
    def create_webhook_endpoint(
        payload: WebhookEndpointCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:manage")),
    ) -> WebhookEndpointIssuedOut:
        endpoint_id = str(uuid.uuid4())
        try:
            signing_secret = derive_signing_secret(endpoint_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Webhook signing is not configured",
            ) from exc
        now = datetime.now(UTC)
        endpoint = WebhookEndpoint(
            id=endpoint_id,
            organization_id=principal.organization_id,
            name=payload.name,
            url=payload.url,
            event_types=list(payload.event_types),
            enabled=True,
            created_at=now,
            updated_at=now,
        )
        db.add(endpoint)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A webhook endpoint with that name already exists",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "notification.webhook_endpoint_created",
            "webhook_endpoint",
            endpoint.id,
            principal=principal,
            details={"name": endpoint.name, "event_types": endpoint.event_types},
        )
        db.commit()
        db.refresh(endpoint)
        return WebhookEndpointIssuedOut(
            **WebhookEndpointOut.model_validate(endpoint).model_dump(),
            signing_secret=signing_secret,
        )

    @application.get(
        "/api/v1/webhook-endpoints",
        response_model=list[WebhookEndpointOut],
        tags=["notifications"],
    )
    def list_webhook_endpoints(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> list[WebhookEndpoint]:
        return list(
            db.scalars(
                select(WebhookEndpoint)
                .where(WebhookEndpoint.organization_id == principal.organization_id)
                .order_by(WebhookEndpoint.created_at.desc())
            )
        )

    @application.patch(
        "/api/v1/webhook-endpoints/{endpoint_id}",
        response_model=WebhookEndpointOut,
        tags=["notifications"],
    )
    def update_webhook_endpoint(
        endpoint_id: str,
        payload: WebhookEndpointUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:manage")),
    ) -> WebhookEndpoint:
        endpoint = db.scalar(
            select(WebhookEndpoint).where(
                WebhookEndpoint.id == endpoint_id,
                WebhookEndpoint.organization_id == principal.organization_id,
            )
        )
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Webhook endpoint not found")
        changes = payload.model_dump(exclude_unset=True)
        for field, value in changes.items():
            if value is not None:
                setattr(endpoint, field, value)
        endpoint.updated_at = datetime.now(UTC)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="A webhook endpoint with that name already exists",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "notification.webhook_endpoint_updated",
            "webhook_endpoint",
            endpoint.id,
            principal=principal,
            details={"changed_fields": sorted(changes)},
        )
        db.commit()
        db.refresh(endpoint)
        return endpoint

    @application.delete(
        "/api/v1/webhook-endpoints/{endpoint_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["notifications"],
    )
    def disable_webhook_endpoint(
        endpoint_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:manage")),
    ) -> Response:
        endpoint = db.scalar(
            select(WebhookEndpoint).where(
                WebhookEndpoint.id == endpoint_id,
                WebhookEndpoint.organization_id == principal.organization_id,
            )
        )
        if endpoint is None:
            raise HTTPException(status_code=404, detail="Webhook endpoint not found")
        endpoint.enabled = False
        endpoint.updated_at = datetime.now(UTC)
        record_audit_event(
            db,
            principal.organization_id,
            "notification.webhook_endpoint_disabled",
            "webhook_endpoint",
            endpoint.id,
            principal=principal,
            details={"name": endpoint.name},
        )
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.get(
        "/api/v1/notification-deliveries",
        response_model=list[NotificationDeliveryOut],
        tags=["notifications"],
    )
    def list_notification_deliveries(
        status_filter: str | None = Query(
            default=None,
            alias="status",
            pattern="^(queued|delivering|delivered|dead|cancelled)$",
        ),
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> list[NotificationDelivery]:
        statement = select(NotificationDelivery).where(
            NotificationDelivery.organization_id == principal.organization_id
        )
        if status_filter is not None:
            statement = statement.where(NotificationDelivery.status == status_filter)
        statement = statement.order_by(NotificationDelivery.created_at.desc()).limit(limit)
        return list(db.scalars(statement))

    @application.get(
        "/api/v1/slo-notification-deliveries",
        response_model=NotificationDeliveryPageOut,
        tags=["notifications"],
    )
    def list_slo_notification_deliveries(
        status_filter: str | None = Query(
            default=None,
            alias="status",
            pattern="^(queued|delivering|delivered|dead|cancelled)$",
        ),
        event_type: str | None = Query(default=None, pattern="^slo[.]alert[.](firing|resolved)$"),
        endpoint_id: str | None = Query(default=None, min_length=1, max_length=36),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> NotificationDeliveryPageOut:
        filters = [
            NotificationDelivery.organization_id == principal.organization_id,
            NotificationDelivery.slo_alert_event_id.is_not(None),
        ]
        if status_filter is not None:
            filters.append(NotificationDelivery.status == status_filter)
        if event_type is not None:
            filters.append(NotificationDelivery.event_type == event_type)
        if endpoint_id is not None:
            filters.append(NotificationDelivery.endpoint_id == endpoint_id)
        total = (
            db.scalar(select(func.count()).select_from(NotificationDelivery).where(*filters)) or 0
        )
        statement = (
            select(NotificationDelivery)
            .where(*filters)
            .order_by(NotificationDelivery.created_at.desc(), NotificationDelivery.id.desc())
            .offset(offset)
            .limit(limit)
        )
        return NotificationDeliveryPageOut(
            items=list(db.scalars(statement)), total=total, limit=limit, offset=offset
        )

    @application.get(
        "/api/v1/slo-notification-deliveries/analytics",
        response_model=SLODeliveryAnalyticsOut,
        tags=["notifications"],
    )
    def summarize_slo_delivery_analytics(
        event_type: str | None = Query(default=None, pattern="^slo[.]alert[.](firing|resolved)$"),
        endpoint_id: str | None = Query(default=None, min_length=1, max_length=36),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> SLODeliveryAnalyticsOut:
        filters = [
            NotificationDelivery.organization_id == principal.organization_id,
            NotificationDelivery.slo_alert_event_id.is_not(None),
        ]
        if event_type is not None:
            filters.append(NotificationDelivery.event_type == event_type)
        if endpoint_id is not None:
            filters.append(NotificationDelivery.endpoint_id == endpoint_id)

        def status_count(value: str):
            return func.sum(case((NotificationDelivery.status == value, 1), else_=0))

        row = db.execute(
            select(
                func.count(),
                status_count("queued"),
                status_count("delivering"),
                status_count("delivered"),
                status_count("dead"),
                status_count("cancelled"),
                func.sum(case((NotificationDelivery.attempt_count > 1, 1), else_=0)),
                func.sum(
                    case(
                        (
                            NotificationDelivery.attempt_count > 1,
                            NotificationDelivery.attempt_count - 1,
                        ),
                        else_=0,
                    )
                ),
                func.sum(NotificationDelivery.manual_retry_count),
            ).where(*filters)
        ).one()
        total, queued, delivering, delivered, dead, cancelled, retried, extra, manual = (
            value or 0 for value in row
        )
        terminal = delivered + dead
        return SLODeliveryAnalyticsOut(
            total=total,
            queued=queued,
            delivering=delivering,
            delivered=delivered,
            dead=dead,
            cancelled=cancelled,
            terminal=terminal,
            success_rate_percent=round(delivered * 100 / terminal, 2) if terminal else None,
            retried_deliveries=retried,
            extra_attempts=extra,
            manual_retries=manual,
        )

    @application.get(
        "/api/v1/notification-deliveries/summary",
        response_model=NotificationDeliverySummaryOut,
        tags=["notifications"],
    )
    def summarize_notification_deliveries(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> NotificationDeliverySummaryOut:
        tenant_filter = NotificationDelivery.organization_id == principal.organization_id
        rows = db.execute(
            select(NotificationDelivery.status, func.count())
            .where(tenant_filter)
            .group_by(NotificationDelivery.status)
        ).all()
        counts = {delivery_status: count for delivery_status, count in rows}
        oldest_queued_at = db.scalar(
            select(func.min(NotificationDelivery.created_at)).where(
                tenant_filter,
                NotificationDelivery.status == "queued",
            )
        )
        oldest_delivering_since = db.scalar(
            select(func.min(NotificationDelivery.locked_at)).where(
                tenant_filter,
                NotificationDelivery.status == "delivering",
            )
        )
        queued = counts.get("queued", 0)
        delivering = counts.get("delivering", 0)
        delivered = counts.get("delivered", 0)
        dead = counts.get("dead", 0)
        cancelled = counts.get("cancelled", 0)
        return NotificationDeliverySummaryOut(
            queued=queued,
            delivering=delivering,
            delivered=delivered,
            dead=dead,
            cancelled=cancelled,
            total=queued + delivering + delivered + dead + cancelled,
            oldest_queued_at=oldest_queued_at,
            oldest_delivering_since=oldest_delivering_since,
        )

    @application.get(
        "/api/v1/notification-deliveries/{delivery_id}",
        response_model=NotificationDeliveryDetailOut,
        tags=["notifications"],
    )
    def get_notification_delivery(
        delivery_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:read")),
    ) -> NotificationDelivery:
        delivery = db.scalar(
            select(NotificationDelivery).where(
                NotificationDelivery.id == delivery_id,
                NotificationDelivery.organization_id == principal.organization_id,
            )
        )
        if delivery is None:
            raise HTTPException(status_code=404, detail="Notification delivery not found")
        return delivery

    @application.post(
        "/api/v1/notification-deliveries/{delivery_id}/retry",
        response_model=NotificationDeliveryOut,
        tags=["notifications"],
    )
    def retry_notification_delivery(
        delivery_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("notifications:manage")),
    ) -> NotificationDelivery:
        delivery = db.scalar(
            select(NotificationDelivery)
            .where(
                NotificationDelivery.id == delivery_id,
                NotificationDelivery.organization_id == principal.organization_id,
            )
            .with_for_update()
        )
        if delivery is None:
            raise HTTPException(status_code=404, detail="Notification delivery not found")
        if delivery.status != "dead":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Only dead notification deliveries can be manually retried",
            )
        if delivery.manual_retry_count >= MAX_MANUAL_NOTIFICATION_RETRIES:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The manual retry limit for this delivery has been reached",
            )

        endpoint = db.scalar(
            select(WebhookEndpoint).where(
                WebhookEndpoint.id == delivery.endpoint_id,
                WebhookEndpoint.organization_id == principal.organization_id,
            )
        )
        if endpoint is None or not endpoint.enabled:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The webhook endpoint must be enabled before retrying this delivery",
            )
        if delivery.event_type not in endpoint.event_types:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="The webhook endpoint is no longer subscribed to this event",
            )

        previous_error = delivery.last_error
        now = datetime.now(UTC)
        delivery.status = "queued"
        delivery.available_at = now
        delivery.locked_at = None
        delivery.response_status_code = None
        delivery.last_error = None
        delivery.manual_retry_count += 1
        delivery.updated_at = now
        record_audit_event(
            db,
            principal.organization_id,
            "notification.delivery_manual_retry_queued",
            "notification_delivery",
            delivery.id,
            principal=principal,
            details={
                "endpoint_id": delivery.endpoint_id,
                "event_type": delivery.event_type,
                "manual_retry_count": delivery.manual_retry_count,
                "previous_error": previous_error,
            },
        )
        db.commit()
        db.refresh(delivery)
        return delivery

    @application.post(
        "/api/v1/github-integrations",
        response_model=GitHubIntegrationIssuedOut,
        status_code=status.HTTP_201_CREATED,
        tags=["github"],
    )
    def create_github_integration(
        payload: GitHubIntegrationCreate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:manage")),
    ) -> GitHubIntegrationIssuedOut:
        service = _tenant_service(db, payload.service_id, principal.organization_id)
        integration_id = str(uuid.uuid4())
        try:
            webhook_secret = derive_github_webhook_secret(integration_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GitHub integration signing is not configured",
            ) from exc
        now = datetime.now(UTC)
        integration = GitHubIntegration(
            id=integration_id,
            organization_id=principal.organization_id,
            service_id=service.id,
            repository=payload.repository,
            enabled=True,
            created_at=now,
            updated_at=now,
        )
        db.add(integration)
        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This GitHub repository is already connected to that service",
            ) from exc
        record_audit_event(
            db,
            principal.organization_id,
            "github.integration_created",
            "github_integration",
            integration.id,
            principal=principal,
            details={"service_id": service.id, "repository": integration.repository},
        )
        db.commit()
        db.refresh(integration)
        return GitHubIntegrationIssuedOut(
            **GitHubIntegrationOut.model_validate(integration).model_dump(),
            webhook_secret=webhook_secret,
        )

    @application.get(
        "/api/v1/github-integrations",
        response_model=list[GitHubIntegrationOut],
        tags=["github"],
    )
    def list_github_integrations(
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:read")),
    ) -> list[GitHubIntegration]:
        return list(
            db.scalars(
                select(GitHubIntegration)
                .where(GitHubIntegration.organization_id == principal.organization_id)
                .order_by(GitHubIntegration.created_at.desc())
            )
        )

    @application.patch(
        "/api/v1/github-integrations/{integration_id}",
        response_model=GitHubIntegrationOut,
        tags=["github"],
    )
    def update_github_integration(
        integration_id: str,
        payload: GitHubIntegrationUpdate,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:manage")),
    ) -> GitHubIntegration:
        integration = db.scalar(
            select(GitHubIntegration).where(
                GitHubIntegration.id == integration_id,
                GitHubIntegration.organization_id == principal.organization_id,
            )
        )
        if integration is None:
            raise HTTPException(status_code=404, detail="GitHub integration not found")
        integration.enabled = payload.enabled
        integration.updated_at = datetime.now(UTC)
        record_audit_event(
            db,
            principal.organization_id,
            "github.integration_updated",
            "github_integration",
            integration.id,
            principal=principal,
            details={"enabled": integration.enabled},
        )
        db.commit()
        db.refresh(integration)
        return integration

    @application.delete(
        "/api/v1/github-integrations/{integration_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        tags=["github"],
    )
    def disable_github_integration(
        integration_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:manage")),
    ) -> Response:
        integration = db.scalar(
            select(GitHubIntegration).where(
                GitHubIntegration.id == integration_id,
                GitHubIntegration.organization_id == principal.organization_id,
            )
        )
        if integration is None:
            raise HTTPException(status_code=404, detail="GitHub integration not found")
        integration.enabled = False
        integration.updated_at = datetime.now(UTC)
        record_audit_event(
            db,
            principal.organization_id,
            "github.integration_disabled",
            "github_integration",
            integration.id,
            principal=principal,
            details={"repository": integration.repository},
        )
        db.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.post(
        "/api/v1/github-integrations/{integration_id}/webhook",
        response_model=GitHubWebhookAcceptedOut,
        status_code=status.HTTP_202_ACCEPTED,
        tags=["github"],
    )
    async def receive_github_webhook(
        integration_id: str,
        request: Request,
        db: Session = Depends(get_session),
    ) -> GitHubWebhookAcceptedOut:
        body_buffer = bytearray()
        async for chunk in request.stream():
            body_buffer.extend(chunk)
            if len(body_buffer) > MAX_GITHUB_WEBHOOK_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="GitHub webhook payload exceeds the 1 MiB limit",
                )
        body = bytes(body_buffer)
        signature = request.headers.get("X-Hub-Signature-256", "")
        delivery_id = request.headers.get("X-GitHub-Delivery", "").strip()
        event_type = request.headers.get("X-GitHub-Event", "").strip()
        if (
            not delivery_id
            or len(delivery_id) > 120
            or any(ord(char) < 33 or ord(char) > 126 for char in delivery_id)
            or not event_type
            or len(event_type) > 32
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Required GitHub webhook headers are missing or invalid",
            )
        integration = db.scalar(
            select(GitHubIntegration).where(
                GitHubIntegration.id == integration_id,
                GitHubIntegration.enabled.is_(True),
            )
        )
        if integration is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="GitHub integration not found",
            )
        try:
            webhook_secret = derive_github_webhook_secret(integration.id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GitHub integration signing is not configured",
            ) from exc
        if not verify_github_signature(webhook_secret, signature, body):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid GitHub webhook signature",
            )

        # Serialize accepted events for an integration on databases that support row locks.
        integration = db.scalar(
            select(GitHubIntegration)
            .where(
                GitHubIntegration.id == integration_id,
                GitHubIntegration.enabled.is_(True),
            )
            .with_for_update()
        )
        if integration is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="GitHub integration not found",
            )
        if event_type not in {"deployment", "deployment_status"}:
            return GitHubWebhookAcceptedOut(accepted=True, duplicate=False, ignored=True)

        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="GitHub webhook payload is not valid JSON",
            ) from exc
        if not isinstance(payload, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="GitHub webhook payload must be a JSON object",
            )
        try:
            deployment_data = extract_deployment_event(event_type, payload)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        if deployment_data["repository"] != integration.repository:
            return GitHubWebhookAcceptedOut(accepted=True, duplicate=False, ignored=True)

        existing_event = db.scalar(
            select(GitHubDeploymentEvent.id).where(
                GitHubDeploymentEvent.integration_id == integration.id,
                GitHubDeploymentEvent.github_delivery_id == delivery_id,
            )
        )
        if existing_event is not None:
            return GitHubWebhookAcceptedOut(accepted=True, duplicate=True, ignored=False)

        service = db.scalar(
            select(Service)
            .where(
                Service.id == integration.service_id,
                Service.organization_id == integration.organization_id,
            )
            .with_for_update()
        )
        if service is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="GitHub integration service not found",
            )

        deployment = db.scalar(
            select(GitHubDeployment)
            .where(
                GitHubDeployment.integration_id == integration.id,
                GitHubDeployment.github_deployment_id == deployment_data["github_deployment_id"],
            )
            .with_for_update()
        )
        now = datetime.now(UTC)
        if deployment is None:
            deployment = GitHubDeployment(
                organization_id=integration.organization_id,
                service_id=integration.service_id,
                integration_id=integration.id,
                github_deployment_id=deployment_data["github_deployment_id"],
                repository=integration.repository,
                state=deployment_data["state"],
                created_at=now,
                updated_at=now,
            )
            db.add(deployment)
            db.flush()
        incoming_updated_at = deployment_data["github_updated_at"]
        stored_updated_at = deployment.github_updated_at
        if stored_updated_at is not None and stored_updated_at.tzinfo is None:
            stored_updated_at = stored_updated_at.replace(tzinfo=UTC)
        if incoming_updated_at is not None and incoming_updated_at.tzinfo is None:
            incoming_updated_at = incoming_updated_at.replace(tzinfo=UTC)
        deployment_is_current = stored_updated_at is None or (
            incoming_updated_at is not None and incoming_updated_at >= stored_updated_at
        )
        for field in (
            "sha",
            "ref",
            "environment",
            "task",
            "description",
            "creator",
            "github_created_at",
        ):
            value = deployment_data[field]
            if value is not None:
                setattr(deployment, field, value)
        if deployment_is_current:
            deployment.state = deployment_data["state"]
            for field in (
                "target_url",
                "environment_url",
                "status_description",
                "github_updated_at",
            ):
                value = deployment_data[field]
                if value is not None:
                    setattr(deployment, field, value)
        deployment.updated_at = now
        db.add(
            GitHubDeploymentEvent(
                organization_id=integration.organization_id,
                integration_id=integration.id,
                deployment_id=deployment.id,
                github_delivery_id=delivery_id,
                event_type=event_type,
                state=deployment_data["state"],
                description=deployment_data["event_description"],
                target_url=deployment_data["target_url"],
                environment_url=deployment_data["environment_url"],
                received_at=now,
            )
        )
        correlate_deployment_to_recent_incidents(db, deployment, now)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            duplicate = db.scalar(
                select(GitHubDeploymentEvent.id).where(
                    GitHubDeploymentEvent.integration_id == integration.id,
                    GitHubDeploymentEvent.github_delivery_id == delivery_id,
                )
            )
            if duplicate is not None:
                return GitHubWebhookAcceptedOut(
                    accepted=True,
                    duplicate=True,
                    ignored=False,
                )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="GitHub deployment event conflicted with another update",
            ) from exc
        return GitHubWebhookAcceptedOut(accepted=True, duplicate=False, ignored=False)

    @application.get(
        "/api/v1/deployments",
        response_model=list[GitHubDeploymentOut],
        tags=["github"],
    )
    def list_github_deployments(
        service_id: str | None = None,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:read")),
    ) -> list[GitHubDeployment]:
        statement = select(GitHubDeployment).where(
            GitHubDeployment.organization_id == principal.organization_id
        )
        if service_id is not None:
            statement = statement.where(GitHubDeployment.service_id == service_id)
        statement = statement.order_by(
            GitHubDeployment.created_at.desc(),
            GitHubDeployment.github_updated_at.desc(),
        ).limit(limit)
        return list(db.scalars(statement))

    @application.get(
        "/api/v1/deployments/{deployment_id}",
        response_model=GitHubDeploymentDetailOut,
        tags=["github"],
    )
    def get_github_deployment(
        deployment_id: str,
        db: Session = Depends(get_session),
        principal: Principal = Depends(require_scope("deployments:read")),
    ) -> GitHubDeployment:
        deployment = db.scalar(
            select(GitHubDeployment)
            .where(
                GitHubDeployment.id == deployment_id,
                GitHubDeployment.organization_id == principal.organization_id,
            )
            .options(
                selectinload(GitHubDeployment.events),
                selectinload(GitHubDeployment.incident_links).selectinload(
                    IncidentDeployment.incident
                ),
            )
        )
        if deployment is None:
            raise HTTPException(status_code=404, detail="GitHub deployment not found")
        return deployment

    frontend_dist = Path(active_settings.ognivar_frontend_dist_dir).resolve()
    frontend_index = frontend_dist / "index.html"
    if frontend_index.is_file():
        for static_directory in ("assets", "icons", "images", "fonts", "static", "media"):
            directory = frontend_dist / static_directory
            if directory.is_dir():
                application.mount(
                    f"/{static_directory}",
                    StaticFiles(directory=directory),
                    name=f"frontend-{static_directory}",
                )

        for static_file in frontend_dist.iterdir():
            if (
                not static_file.is_file()
                or static_file.is_symlink()
                or static_file.name == "index.html"
                or not re.fullmatch(r"[A-Za-z0-9._-]+", static_file.name)
                or static_file.name.startswith(".")
            ):
                continue
            route_path = f"/{static_file.name}"
            if route_path.startswith("/api") or any(
                getattr(route, "path", None) == route_path for route in application.routes
            ):
                continue

            def serve_static_file(file_path: Path = static_file) -> FileResponse:
                response = FileResponse(file_path)
                response.headers["Cache-Control"] = (
                    "public, max-age=31536000, immutable"
                    if re.search(r"(?:^|[-.])[A-Za-z0-9_-]{8,}(?:[.-]|$)", file_path.name)
                    else "no-cache"
                )
                return response

            application.api_route(
                route_path,
                methods=["GET", "HEAD"],
                include_in_schema=False,
            )(serve_static_file)

        @application.api_route(
            "/{path:path}",
            methods=["GET", "HEAD"],
            include_in_schema=False,
        )
        def serve_frontend(path: str, request: Request):
            if request.url.path.startswith("/api"):
                return JSONResponse(status_code=404, content={"detail": "Not Found"})

            response = FileResponse(frontend_index)
            response.headers["Cache-Control"] = "no-cache"
            return response

    return application


app = create_app()
