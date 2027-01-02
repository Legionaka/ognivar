import base64
import binascii
import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import Principal
from app.config import Settings, get_settings
from app.database import get_session
from app.identity import _issue_session, password_hasher, record_audit_event, require_roles
from app.models import (
    GitHubDeployment,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
    IncidentEscalation,
    IncidentEscalationPolicy,
    IncidentEscalationStep,
    IncidentEvent,
    IncidentPostmortem,
    NotificationDelivery,
    OnCallSchedule,
    OnCallScheduleMember,
    Organization,
    OrganizationMembership,
    PostmortemAction,
    PublicStatusPage,
    Service,
    ServiceCheck,
    ServiceLevelObjective,
    SLOAlertPolicy,
    SLOAlertState,
    TelemetryMetric,
    TelemetryPoint,
    TelemetrySeries,
    User,
    UserSession,
    WebhookEndpoint,
)
from app.schemas import OrganizationOut, UserOut

router = APIRouter(prefix="/api/v1", tags=["onboarding"])
DEMO_ORGANIZATION_NAME = "OGNIVAR Systems"
DEMO_ORGANIZATION_SLUG = "ognivar-systems"
DEMO_EMAIL = "demo@ognivar.example"
MAX_AVATAR_BYTES = 2 * 1024 * 1024
AVATAR_DATA_URL = re.compile(r"^data:image/(?:png|jpeg|webp|gif);base64,([A-Za-z0-9+/]*={0,2})$")
ORGANIZATION_SLUG = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


class DemoSessionRequest(BaseModel):
    role: str = "owner"

    @field_validator("role")
    @classmethod
    def valid_role(cls, value: str) -> str:
        if value not in {"owner", "admin", "member", "viewer"}:
            raise ValueError("role must be owner, admin, member, or viewer")
        return value


class BrowserSetupRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=120)
    organization_slug: str = Field(min_length=2, max_length=63)
    display_name: str = Field(min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    seed_sample_data: bool = True

    @field_validator("organization_name", "display_name")
    @classmethod
    def clean_names(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Must contain at least two non-whitespace characters")
        return value

    @field_validator("organization_slug")
    @classmethod
    def valid_slug(cls, value: str) -> str:
        if not ORGANIZATION_SLUG.fullmatch(value):
            raise ValueError("Organization slug must be lowercase letters, digits, or hyphens")
        return value

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class ProfileUpdate(BaseModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=120)
    avatar_data_url: str | None = Field(default=None, max_length=3_000_000)

    @field_validator("display_name")
    @classmethod
    def clean_display_name(cls, value: str | None) -> str | None:
        if value is None:
            raise ValueError("Display name cannot be cleared")
        cleaned = value.strip()
        if not 2 <= len(cleaned) <= 120:
            raise ValueError("Display name must contain 2 to 120 characters")
        return cleaned

    @field_validator("avatar_data_url")
    @classmethod
    def validate_avatar(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        match = AVATAR_DATA_URL.fullmatch(value)
        if match is None:
            raise ValueError("Avatar must be a base64 PNG, JPEG, WebP, or GIF data URL")
        try:
            decoded = base64.b64decode(match.group(1), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Avatar data URL contains invalid base64") from exc
        if len(decoded) > MAX_AVATAR_BYTES:
            raise ValueError("Avatar image must be no larger than 2 MB")
        return value

    @model_validator(mode="after")
    def require_update_field(self):
        if not self.model_fields_set:
            raise ValueError("At least one profile field must be provided")
        return self


def _settings(request: Request) -> Settings:
    return request.app.state.settings or get_settings()


def _is_production(settings: Settings) -> bool:
    return settings.app_env.strip().lower() in {"production", "prod"}


def _non_demo_membership_exists(db: Session) -> bool:
    return (
        db.scalar(
            select(func.count(OrganizationMembership.id))
            .join(User, User.id == OrganizationMembership.user_id)
            .where(User.is_demo.is_(False))
        )
        or 0
    ) > 0


def _non_demo_user_exists(db: Session) -> bool:
    return (db.scalar(select(func.count(User.id)).where(User.is_demo.is_(False))) or 0) > 0


def _setup_available(db: Session, settings: Settings) -> bool:
    return (
        settings.ognivar_browser_setup_enabled
        and not _is_production(settings)
        and not _non_demo_membership_exists(db)
    )


def _lock_onboarding_state(db: Session) -> None:
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:lock_name)::bigint)"),
            {"lock_name": "ognivar-browser-setup"},
        )
    elif dialect == "sqlite":
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")


def _demo_available(db: Session, settings: Settings) -> bool:
    return (
        settings.ognivar_demo_enabled
        and not _is_production(settings)
        and not _non_demo_user_exists(db)
    )


@router.get("/auth/bootstrap-status", tags=["authentication"])
def bootstrap_status(
    request: Request,
    response: Response,
    db: Session = Depends(get_session),
) -> dict[str, object]:
    settings = _settings(request)
    response.headers["Cache-Control"] = "no-store"
    return {
        "demo_available": _demo_available(db, settings),
        "needs_setup": _setup_available(db, settings),
        "requires_bootstrap_key": bool(
            settings.bootstrap_enabled and settings.ognivar_bootstrap_key.strip()
        ),
        "default_org_name": DEMO_ORGANIZATION_NAME,
        "default_org_slug": DEMO_ORGANIZATION_SLUG,
    }


def _seed_demo_workspace(db: Session, organization: Organization, owner: User) -> None:
    if db.scalar(select(Service.id).where(Service.organization_id == organization.id).limit(1)):
        return

    now = datetime.now(UTC)
    service_specs = (
        ("API Gateway", "up", True, 99.94),
        ("Customer Web", "up", True, 99.91),
        ("Payments", "down", True, 99.20),
        ("Identity", "up", True, 99.98),
        ("Search", "unknown", True, 99.85),
        ("Notification Worker", "up", True, 99.70),
        ("PostgreSQL Cluster", "up", False, 99.99),
        ("Analytics Pipeline", "down", True, 98.90),
        ("Object Storage", "up", True, 99.97),
    )
    services: list[Service] = []
    for index, (name, current_status, enabled, latency) in enumerate(service_specs):
        service = Service(
            organization_id=organization.id,
            name=name,
            url=f"https://{name.lower().replace(' ', '-')}.ognivar.example/health",
            description=f"Production {name.lower()} service.",
            monitor_interval_seconds=(30, 60, 120)[index % 3],
            timeout_seconds=5.0 + index % 4,
            monitor_enabled=enabled,
            failure_threshold=3 if index % 2 else 2,
            recovery_threshold=2,
            current_status=current_status,
            last_checked_at=now - timedelta(minutes=index * 3)
            if current_status != "unknown"
            else None,
            last_latency_ms=latency if current_status != "unknown" else None,
            next_check_at=now + timedelta(seconds=index * 30),
            created_at=now - timedelta(days=120),
            updated_at=now,
        )
        services.append(service)
        db.add(service)
    db.flush()

    for index, service in enumerate(services):
        if index == 6:
            continue
        for hours_ago in range(72, 0, -1):
            failed = (index in {2, 7} and hours_ago < 5) or (
                index in {4, 5} and hours_ago % (19 + index) == 0
            )
            latency = float(85 + (index * 23 + hours_ago * 7) % 310)
            db.add(
                ServiceCheck(
                    service_id=service.id,
                    status="down" if failed else "up",
                    status_code=503 if failed else 200,
                    latency_ms=latency,
                    error_message="Upstream timeout" if failed else None,
                    created_at=now - timedelta(hours=hours_ago),
                )
            )
    db.flush()

    incident_specs = (
        (2, "open", 1, "Elevated payment authorization failures"),
        (7, "acknowledged", 4, "Analytics ingestion backlog"),
        (5, "resolved", 28, "Notification queue saturation"),
        (1, "resolved", 52, "Customer web latency spike"),
    )
    incidents: list[Incident] = []
    for service_index, state, hours_ago, summary in incident_specs:
        started = now - timedelta(hours=hours_ago)
        incident = Incident(
            organization_id=organization.id,
            service_id=services[service_index].id,
            status=state,
            failure_count=4 if state != "open" else 2,
            started_at=started,
            last_failure_at=started + timedelta(minutes=8),
            acknowledged_at=started + timedelta(minutes=12) if state != "open" else None,
            acknowledged_by_user_id=owner.id if state != "open" else None,
            resolved_at=started + timedelta(minutes=36) if state == "resolved" else None,
            created_at=started,
            updated_at=now,
        )
        incidents.append(incident)
        db.add(incident)
        db.flush()
        db.add(
            IncidentEvent(
                organization_id=organization.id,
                incident_id=incident.id,
                actor_user_id=owner.id,
                event_type="opened",
                message=summary,
                details={},
                created_at=started,
            )
        )
        if state in {"acknowledged", "resolved"}:
            db.add(
                IncidentEvent(
                    organization_id=organization.id,
                    incident_id=incident.id,
                    actor_user_id=owner.id,
                    event_type="acknowledged",
                    message="Incident acknowledged by the on-call engineer.",
                    details={},
                    created_at=started + timedelta(minutes=12),
                )
            )
        if state == "resolved":
            db.add(
                IncidentEvent(
                    organization_id=organization.id,
                    incident_id=incident.id,
                    actor_user_id=owner.id,
                    event_type="resolved",
                    message="Mitigation verified and service recovered.",
                    details={},
                    created_at=started + timedelta(minutes=36),
                )
            )

    objectives: list[ServiceLevelObjective] = []
    for index, service in enumerate(services[:7]):
        objective = ServiceLevelObjective(
            organization_id=organization.id,
            service_id=service.id,
            name=f"{service.name} {'latency' if index in {1, 5} else 'availability'} SLO",
            description="Rolling reliability objective for the primary production path.",
            indicator_type="latency" if index in {1, 5} else "availability",
            target_percentage=Decimal("99.50") if index in {2, 5} else Decimal("99.90"),
            window_days=30 if index % 2 else 7,
            latency_threshold_ms=300 if index in {1, 5} else None,
            is_enabled=index != 4,
            created_at=now - timedelta(days=45),
            updated_at=now,
        )
        objectives.append(objective)
        db.add(objective)
    db.flush()

    for index, objective in enumerate(objectives[:4]):
        policy = SLOAlertPolicy(
            organization_id=organization.id,
            service_id=objective.service_id,
            slo_id=objective.id,
            name="Fast burn" if index % 2 == 0 else "Slow burn",
            severity="critical" if index % 2 == 0 else "warning",
            short_window_seconds=3600,
            long_window_seconds=21600,
            short_burn_rate_threshold=Decimal("14.4000"),
            long_burn_rate_threshold=Decimal("6.0000"),
            is_enabled=True,
            created_at=now - timedelta(days=30),
            updated_at=now,
        )
        db.add(policy)
        db.flush()
        firing = index == 2
        db.add(
            SLOAlertState(
                policy_id=policy.id,
                status="firing" if firing else "normal",
                short_burn_rate=Decimal("18.25000") if firing else Decimal("0.25000"),
                long_burn_rate=Decimal("7.10000") if firing else Decimal("0.10000"),
                short_total_checks=60,
                long_total_checks=360,
                last_evaluated_at=now - timedelta(minutes=5),
                next_evaluation_at=now + timedelta(minutes=1),
                fired_at=now - timedelta(minutes=22) if firing else None,
                resolved_at=None,
                transition_count=1 if firing else 0,
                created_at=now - timedelta(days=14),
                updated_at=now,
            )
        )
    db.flush()

    for index, incident in enumerate(incidents[2:]):
        published = index == 1
        postmortem = IncidentPostmortem(
            organization_id=organization.id,
            incident_id=incident.id,
            title="Service recovery review",
            summary="A short-lived production degradation was mitigated without data loss.",
            impact="A portion of requests experienced elevated latency.",
            root_cause="A dependency pool reached its configured connection limit.",
            contributing_factors="Alert thresholds did not account for the traffic increase.",
            detection="Service-level objective burn alert.",
            resolution="Capacity was restored and the pool limit was adjusted.",
            lessons_learned="Load-test dependency saturation and tune early warning thresholds.",
            status="published" if published else "draft",
            created_by_user_id=owner.id,
            updated_by_user_id=owner.id,
            published_by_user_id=owner.id if published else None,
            published_at=incident.resolved_at if published else None,
            created_at=incident.resolved_at,
            updated_at=now,
        )
        db.add(postmortem)
        db.flush()
        db.add(
            PostmortemAction(
                organization_id=organization.id,
                postmortem_id=postmortem.id,
                title="Add dependency saturation load test",
                description="Exercise pool exhaustion in the pre-release reliability suite.",
                assignee_user_id=owner.id,
                due_at=now + timedelta(days=14),
                status="open",
                created_by_user_id=owner.id,
                updated_by_user_id=owner.id,
                created_at=now,
                updated_at=now,
            )
        )

    on_call_users = [owner]
    if owner.is_demo:
        teammate = User(
            email="oncall@ognivar.example",
            display_name="Marcus Chen",
            password_hash=password_hasher.hash(secrets.token_urlsafe(24)),
            is_demo=True,
            created_at=now,
        )
        db.add(teammate)
        db.flush()
        db.add(
            OrganizationMembership(
                organization_id=organization.id,
                user_id=teammate.id,
                role="member",
                created_by_user_id=owner.id,
                created_at=now,
                updated_at=now,
            )
        )
        on_call_users.append(teammate)
    schedule = OnCallSchedule(
        organization_id=organization.id,
        name="Primary reliability rotation",
        rotation_interval_seconds=604800,
        rotation_starts_at=now - timedelta(days=5),
        enabled=True,
        created_at=now - timedelta(days=60),
        updated_at=now,
    )
    db.add(schedule)
    db.flush()
    db.add_all(
        [
            OnCallScheduleMember(
                organization_id=organization.id,
                schedule_id=schedule.id,
                user_id=owner.id,
                position=0,
                created_at=now,
            ),
        ]
    )
    if len(on_call_users) > 1:
        db.add(
            OnCallScheduleMember(
                organization_id=organization.id,
                schedule_id=schedule.id,
                user_id=on_call_users[1].id,
                position=1,
                created_at=now,
            )
        )

    endpoint = WebhookEndpoint(
        organization_id=organization.id,
        name="Reliability event sink",
        url="https://hooks.ognivar.example/incidents",
        event_types=["incident.created", "incident.acknowledged", "incident.resolved"],
        enabled=True,
        created_at=now - timedelta(days=20),
        updated_at=now,
    )
    db.add(endpoint)
    policy = IncidentEscalationPolicy(
        organization_id=organization.id,
        service_id=services[2].id,
        name="Payments primary escalation",
        enabled=True,
        created_at=now - timedelta(days=30),
        updated_at=now,
    )
    db.add(policy)
    db.flush()
    db.add(
        IncidentEscalationStep(
            organization_id=organization.id,
            policy_id=policy.id,
            schedule_id=schedule.id,
            step_number=1,
            delay_seconds=0,
        )
    )
    db.add(
        IncidentEscalation(
            organization_id=organization.id,
            incident_id=incidents[0].id,
            policy_id=policy.id,
            status="active",
            current_step_number=1,
            next_escalation_at=now + timedelta(minutes=5),
            created_at=now,
            updated_at=now,
        )
    )

    deployment_integration = GitHubIntegration(
        organization_id=organization.id,
        service_id=services[0].id,
        repository="ognivar/platform",
        enabled=True,
        created_at=now - timedelta(days=90),
        updated_at=now,
    )
    db.add(deployment_integration)
    db.flush()
    deployment = GitHubDeployment(
        organization_id=organization.id,
        service_id=services[0].id,
        integration_id=deployment_integration.id,
        github_deployment_id="demo-deployment-1042",
        repository="ognivar/platform",
        sha="a" * 40,
        ref="main",
        environment="production",
        task="deploy",
        description="Demo release with reliability improvements",
        creator="release-bot",
        state="success",
        target_url="https://github.com/ognivar/platform/actions",
        environment_url="https://platform.ognivar.example",
        status_description="Deployment completed successfully",
        github_created_at=now - timedelta(hours=8),
        github_updated_at=now - timedelta(hours=7, minutes=55),
        created_at=now - timedelta(hours=8),
        updated_at=now - timedelta(hours=7, minutes=55),
    )
    db.add(deployment)
    db.flush()
    db.add(
        IncidentDeployment(
            organization_id=organization.id,
            incident_id=incidents[3].id,
            deployment_id=deployment.id,
            correlation_type="preceding",
            correlated_at=now - timedelta(hours=7),
        )
    )

    metric = TelemetryMetric(
        organization_id=organization.id,
        service_id=services[0].id,
        name="http_request_duration_ms",
        metric_type="gauge",
        unit="ms",
        created_at=now - timedelta(days=15),
        updated_at=now,
    )
    db.add(metric)
    db.flush()
    attributes = {"region": "us-east-1", "route": "/api"}
    series = TelemetrySeries(
        metric_id=metric.id,
        attributes=attributes,
        attributes_hash=hashlib.sha256(b'{"region":"us-east-1","route":"/api"}').hexdigest(),
        created_at=now - timedelta(days=15),
        last_seen_at=now,
    )
    db.add(series)
    db.flush()
    for minutes_ago, value in ((15, 142.5), (10, 168.2), (5, 151.7), (0, 159.4)):
        db.add(
            TelemetryPoint(
                series_id=series.id,
                observed_at=now - timedelta(minutes=minutes_ago),
                value=value,
                received_at=now,
            )
        )

    db.add(
        NotificationDelivery(
            organization_id=organization.id,
            endpoint_id=endpoint.id,
            incident_id=incidents[2].id,
            event_type="incident.resolved",
            idempotency_key=f"{incidents[2].id}:incident.resolved:seed",
            payload={
                "event": "incident.resolved",
                "incident_id": incidents[2].id,
                "service_name": services[5].name,
            },
            status="delivered",
            attempt_count=1,
            available_at=now - timedelta(days=1),
            delivered_at=now - timedelta(days=1),
            created_at=now - timedelta(days=1),
            updated_at=now - timedelta(days=1),
        )
    )
    db.add(
        PublicStatusPage(
            organization_id=organization.id,
            slug="ognivar-platform",
            name="OGNIVAR Platform Status",
            description="Live service health for the OGNIVAR platform.",
            service_ids=[services[index].id for index in (0, 1, 2, 3, 5, 8)],
            enabled=True,
            created_at=now - timedelta(days=90),
            updated_at=now,
        )
    )
    db.flush()


@router.post("/auth/demo-session", tags=["authentication"])
def create_demo_session(
    payload: DemoSessionRequest,
    request: Request,
    db: Session = Depends(get_session),
) -> dict[str, object]:
    settings = _settings(request)
    if not settings.ognivar_demo_enabled or _is_production(settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo access is unavailable or disabled.",
        )
    _lock_onboarding_state(db)
    if not _demo_available(db, settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Demo access is unavailable or disabled.",
        )

    organization = db.scalar(
        select(Organization).where(Organization.slug == DEMO_ORGANIZATION_SLUG).with_for_update()
    )
    now = datetime.now(UTC)
    if organization is None:
        organization = Organization(name=DEMO_ORGANIZATION_NAME, slug=DEMO_ORGANIZATION_SLUG)
        db.add(organization)
        db.flush()
    demo_user = db.scalar(select(User).where(User.email == DEMO_EMAIL).with_for_update())
    if demo_user is None:
        demo_user = User(
            email=DEMO_EMAIL,
            display_name="Elena Novak",
            password_hash=password_hasher.hash(secrets.token_urlsafe(24)),
            is_demo=True,
            created_at=now,
        )
        db.add(demo_user)
        db.flush()
    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == organization.id,
            OrganizationMembership.user_id == demo_user.id,
        )
    )
    if membership is None:
        membership = OrganizationMembership(
            organization_id=organization.id,
            user_id=demo_user.id,
            role=payload.role,
            created_at=now,
            updated_at=now,
        )
        db.add(membership)
    else:
        membership.role = payload.role
        membership.updated_at = now

    try:
        _seed_demo_workspace(db, organization, demo_user)
        token, expires_at = _issue_session(db, demo_user, organization.id)
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="Demo workspace could not be initialized"
        ) from exc
    db.refresh(demo_user)
    db.refresh(organization)
    return {
        "token": token,
        "token_type": "Bearer",
        "expires_at": expires_at,
        "user": UserOut.model_validate(demo_user),
        "organization": OrganizationOut.model_validate(organization),
        "role": payload.role,
        "is_demo": True,
    }


def _remove_demo_identities(db: Session) -> None:
    demo_user_ids = list(db.scalars(select(User.id).where(User.is_demo.is_(True))))
    if not demo_user_ids:
        return
    db.query(OrganizationMembership).filter(
        OrganizationMembership.user_id.in_(demo_user_ids)
    ).delete(synchronize_session=False)
    db.query(UserSession).filter(UserSession.user_id.in_(demo_user_ids)).delete(
        synchronize_session=False
    )
    db.query(User).filter(User.id.in_(demo_user_ids)).delete(synchronize_session=False)


@router.post("/auth/setup", tags=["authentication"])
def browser_setup(
    payload: BrowserSetupRequest,
    request: Request,
    db: Session = Depends(get_session),
) -> dict[str, object]:
    settings = _settings(request)
    if not settings.ognivar_browser_setup_enabled or _is_production(settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Browser owner setup is disabled.",
        )
    _lock_onboarding_state(db)
    if _non_demo_membership_exists(db):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Organization is already initialized"
        )
    existing_user = db.scalar(select(User.id).where(User.email == payload.email))
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Email address is already in use"
        )

    now = datetime.now(UTC)
    try:
        organization = db.scalar(
            select(Organization)
            .where(Organization.slug == payload.organization_slug)
            .with_for_update()
        )
        if organization is None:
            organization = Organization(
                name=payload.organization_name,
                slug=payload.organization_slug,
                created_at=now,
            )
            db.add(organization)
            db.flush()
        elif db.scalar(
            select(OrganizationMembership.id).where(
                OrganizationMembership.organization_id == organization.id
            )
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Organization is already initialized",
            )
        else:
            organization.name = payload.organization_name

        user = User(
            email=payload.email,
            display_name=payload.display_name,
            password_hash=password_hasher.hash(payload.password),
            email_verified_at=now,
            is_demo=False,
            created_at=now,
        )
        db.add(user)
        db.flush()
        membership = OrganizationMembership(
            organization_id=organization.id,
            user_id=user.id,
            role="owner",
            created_by_user_id=user.id,
            created_at=now,
            updated_at=now,
        )
        db.add(membership)
        _remove_demo_identities(db)
        if payload.seed_sample_data:
            _seed_demo_workspace(db, organization, user)
        token, expires_at = _issue_session(db, user, organization.id)
        record_audit_event(
            db,
            organization.id,
            "identity.browser_setup_completed",
            "user",
            user.id,
            actor_user_id=user.id,
            details={"seed_sample_data": payload.seed_sample_data},
        )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Organization setup conflicted with an existing account or organization",
        ) from exc

    return {
        "token": token,
        "token_type": "Bearer",
        "expires_at": expires_at,
        "user": UserOut.model_validate(user),
        "organization": OrganizationOut.model_validate(organization),
        "role": "owner",
    }


@router.patch("/auth/me", tags=["authentication"])
def update_current_profile(
    payload: ProfileUpdate,
    principal: Principal = Depends(require_roles("owner", "admin", "member", "viewer")),
    db: Session = Depends(get_session),
) -> dict[str, object]:
    if principal.user is None or principal.session is None or principal.membership is None:
        raise HTTPException(status_code=403, detail="An organisation user session is required")
    if "display_name" in payload.model_fields_set:
        principal.user.display_name = payload.display_name
    if "avatar_data_url" in payload.model_fields_set:
        principal.user.avatar_data_url = payload.avatar_data_url
    record_audit_event(
        db,
        principal.organization_id,
        "identity.profile_updated",
        "user",
        principal.user.id,
        principal=principal,
        details={
            "display_name_changed": "display_name" in payload.model_fields_set,
            "avatar_changed": "avatar_data_url" in payload.model_fields_set,
        },
    )
    db.commit()
    db.refresh(principal.user)
    return {
        **UserOut.model_validate(principal.user).model_dump(),
        "role": principal.membership.role,
    }
