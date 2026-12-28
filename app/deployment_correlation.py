"""Temporal correlation between GitHub deployments and service incidents."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models import (
    GitHubDeployment,
    Incident,
    IncidentDeployment,
    IncidentEvent,
)

DEPLOYMENT_CORRELATION_WINDOW_SECONDS = 1_800
_DEPLOYMENT_CORRELATION_WINDOW = timedelta(seconds=DEPLOYMENT_CORRELATION_WINDOW_SECONDS)
_MAX_CORRELATION_CANDIDATES = 100


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _activity_times(deployment: GitHubDeployment) -> tuple[datetime, ...]:
    created = _utc(deployment.github_created_at or deployment.created_at)
    updated = _utc(deployment.github_updated_at) if deployment.github_updated_at else None
    return (created,) if updated is None or updated == created else (created, updated)


def _correlation_type(
    incident: Incident,
    deployment: GitHubDeployment,
    observed_at: datetime,
) -> str | None:
    incident_started = _utc(incident.started_at)
    incident_ended = _utc(incident.resolved_at) if incident.resolved_at else _utc(observed_at)
    times = _activity_times(deployment)

    if any(incident_started <= event_at <= incident_ended for event_at in times):
        return "during"
    if any(
        incident_started - _DEPLOYMENT_CORRELATION_WINDOW <= event_at < incident_started
        for event_at in times
    ):
        return "preceding"
    return None


def _create_correlation(
    session: Session,
    incident: Incident,
    deployment: GitHubDeployment,
    observed_at: datetime,
) -> bool:
    if (
        incident.organization_id != deployment.organization_id
        or incident.service_id != deployment.service_id
    ):
        return False

    correlation_type = _correlation_type(incident, deployment, observed_at)
    if correlation_type is None:
        return False

    existing_id = session.scalar(
        select(IncidentDeployment.id).where(
            IncidentDeployment.incident_id == incident.id,
            IncidentDeployment.deployment_id == deployment.id,
        )
    )
    if existing_id is not None:
        return False

    link = IncidentDeployment(
        organization_id=incident.organization_id,
        incident_id=incident.id,
        deployment_id=deployment.id,
        correlation_type=correlation_type,
        correlated_at=_utc(observed_at),
    )
    session.add(link)
    session.flush()
    session.add(
        IncidentEvent(
            organization_id=incident.organization_id,
            incident_id=incident.id,
            event_type="deployment_correlated",
            message=(
                "A GitHub deployment was temporally associated with this incident; "
                "this is context, not a confirmed cause."
            ),
            details={
                "deployment_link_id": link.id,
                "deployment_id": deployment.id,
                "github_deployment_id": deployment.github_deployment_id,
                "repository": deployment.repository,
                "sha": deployment.sha,
                "ref": deployment.ref,
                "environment": deployment.environment,
                "deployment_state": deployment.state,
                "correlation_type": correlation_type,
                "window_seconds": DEPLOYMENT_CORRELATION_WINDOW_SECONDS,
            },
            created_at=_utc(observed_at),
        )
    )
    return True


def correlate_recent_deployments_to_incident(
    session: Session,
    incident: Incident,
    observed_at: datetime,
) -> int:
    """Link recent deployment activity when a new incident is opened."""
    started_at = _utc(incident.started_at)
    observed_at = _utc(observed_at)
    cutoff = started_at - _DEPLOYMENT_CORRELATION_WINDOW
    candidates = list(
        session.scalars(
            select(GitHubDeployment)
            .where(
                GitHubDeployment.organization_id == incident.organization_id,
                GitHubDeployment.service_id == incident.service_id,
                or_(
                    and_(
                        GitHubDeployment.github_created_at >= cutoff,
                        GitHubDeployment.github_created_at <= observed_at,
                    ),
                    and_(
                        GitHubDeployment.github_created_at.is_(None),
                        GitHubDeployment.created_at >= cutoff,
                        GitHubDeployment.created_at <= observed_at,
                    ),
                    and_(
                        GitHubDeployment.github_updated_at >= cutoff,
                        GitHubDeployment.github_updated_at <= observed_at,
                    ),
                ),
            )
            .order_by(GitHubDeployment.created_at.desc(), GitHubDeployment.id)
            .limit(_MAX_CORRELATION_CANDIDATES)
        )
    )
    return sum(
        _create_correlation(session, incident, deployment, observed_at)
        for deployment in candidates
    )


def correlate_deployment_to_recent_incidents(
    session: Session,
    deployment: GitHubDeployment,
    observed_at: datetime,
) -> int:
    """Link an incoming deployment to matching incidents, regardless of webhook order."""
    event_times = _activity_times(deployment)
    incident_conditions = []
    for event_at in event_times:
        incident_conditions.extend(
            (
                and_(
                    Incident.started_at >= event_at,
                    Incident.started_at <= event_at + _DEPLOYMENT_CORRELATION_WINDOW,
                ),
                and_(
                    Incident.started_at <= event_at,
                    or_(Incident.resolved_at.is_(None), Incident.resolved_at >= event_at),
                ),
            )
        )

    candidates = list(
        session.scalars(
            select(Incident)
            .where(
                Incident.organization_id == deployment.organization_id,
                Incident.service_id == deployment.service_id,
                or_(*incident_conditions),
            )
            .order_by(Incident.started_at.desc(), Incident.id)
            .limit(_MAX_CORRELATION_CANDIDATES)
        )
    )
    return sum(
        _create_correlation(session, incident, deployment, observed_at)
        for incident in candidates
    )
