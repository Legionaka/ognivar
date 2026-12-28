from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.deployment_correlation import correlate_recent_deployments_to_incident
from app.models import (
    GitHubDeployment,
    GitHubIntegration,
    Incident,
    IncidentDeployment,
    IncidentEvent,
    Service,
)

ORGANIZATION_ID = "test-default-organization"


def _create_service_and_integration(session, now):
    service = Service(
        organization_id=ORGANIZATION_ID,
        name="Correlated API",
        url="https://example.test/health",
        monitor_interval_seconds=60,
        timeout_seconds=5,
        monitor_enabled=True,
        current_status="unknown",
        next_check_at=now + timedelta(minutes=1),
        created_at=now,
        updated_at=now,
    )
    session.add(service)
    session.flush()
    integration = GitHubIntegration(
        organization_id=ORGANIZATION_ID,
        service_id=service.id,
        repository="owner/repository",
        enabled=True,
        created_at=now,
        updated_at=now,
    )
    session.add(integration)
    session.flush()
    return service, integration


def test_incident_open_correlates_preceding_deployment_once(session_factory):
    now = datetime.now(UTC)
    with session_factory() as session:
        service, integration = _create_service_and_integration(session, now)
        deployment_time = now - timedelta(minutes=10)
        deployment = GitHubDeployment(
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            integration_id=integration.id,
            github_deployment_id="123",
            repository=integration.repository,
            sha="a" * 40,
            ref="refs/heads/main",
            environment="production",
            state="success",
            github_created_at=deployment_time,
            github_updated_at=deployment_time,
            created_at=deployment_time,
            updated_at=deployment_time,
        )
        incident = Incident(
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            status="open",
            failure_count=2,
            started_at=now,
            last_failure_at=now,
            created_at=now,
            updated_at=now,
        )
        session.add_all([deployment, incident])
        session.flush()

        created = correlate_recent_deployments_to_incident(session, incident, now)
        repeated = correlate_recent_deployments_to_incident(session, incident, now)
        assert created == 1
        assert repeated == 0
        session.commit()

        link = session.scalar(select(IncidentDeployment))
        assert link is not None
        assert link.incident_id == incident.id
        assert link.deployment_id == deployment.id
        assert link.organization_id == ORGANIZATION_ID
        assert link.correlation_type == "preceding"
        timeline_events = list(
            session.scalars(
                select(IncidentEvent).where(
                    IncidentEvent.incident_id == incident.id,
                    IncidentEvent.event_type == "deployment_correlated",
                )
            )
        )
        assert len(timeline_events) == 1
        assert timeline_events[0].details["correlation_type"] == "preceding"


def test_old_deployment_is_not_correlated_to_unrelated_resolved_incident(session_factory):
    now = datetime.now(UTC)
    with session_factory() as session:
        service, integration = _create_service_and_integration(session, now)
        incident = Incident(
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            status="resolved",
            failure_count=2,
            started_at=now - timedelta(hours=3),
            last_failure_at=now - timedelta(hours=2, minutes=30),
            resolved_at=now - timedelta(hours=2),
            created_at=now - timedelta(hours=3),
            updated_at=now - timedelta(hours=2),
        )
        deployment = GitHubDeployment(
            organization_id=ORGANIZATION_ID,
            service_id=service.id,
            integration_id=integration.id,
            github_deployment_id="456",
            repository=integration.repository,
            state="success",
            github_created_at=now - timedelta(minutes=5),
            github_updated_at=now - timedelta(minutes=5),
            created_at=now - timedelta(minutes=5),
            updated_at=now - timedelta(minutes=5),
        )
        session.add_all([incident, deployment])
        session.flush()

        assert correlate_recent_deployments_to_incident(session, incident, now) == 0
        assert session.scalar(select(IncidentDeployment)) is None
