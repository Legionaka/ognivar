from datetime import UTC, datetime

from fastapi import Depends, FastAPI, HTTPException, Query, status
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.config import get_settings
from app.database import get_session
from app.models import CheckJob, Service, ServiceCheck
from app.schemas import CheckOut, JobOut, ServiceCreate, ServiceOut, ServiceUpdate


PROTECTED = [Depends(require_api_key)]


def create_app() -> FastAPI:
    application = FastAPI(
        title=get_settings().app_name,
        version="0.1.0",
        description="Application health monitoring and reliability API.",
    )

    @application.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        """Process liveness; deliberately does not depend on database availability."""
        return {"status": "ok", "service": "ognivar-monitor-api"}

    @application.get("/ready", tags=["system"])
    def readiness(db: Session = Depends(get_session)) -> dict[str, str]:
        """Readiness check used by a load balancer or container health probe."""
        try:
            db.execute(text("SELECT 1"))
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Database is unavailable") from exc
        return {"status": "ready", "database": "ok"}

    @application.post(
        "/api/v1/services",
        response_model=ServiceOut,
        status_code=status.HTTP_201_CREATED,
        dependencies=PROTECTED,
        tags=["services"],
    )
    def create_service(payload: ServiceCreate, db: Session = Depends(get_session)) -> Service:
        now = datetime.now(UTC)
        service = Service(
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
        dependencies=PROTECTED,
        tags=["services"],
    )
    def list_services(
        limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_session)
    ) -> list[Service]:
        return list(db.scalars(select(Service).order_by(Service.created_at.desc()).limit(limit)))

    @application.get(
        "/api/v1/services/{service_id}",
        response_model=ServiceOut,
        dependencies=PROTECTED,
        tags=["services"],
    )
    def get_service(service_id: str, db: Session = Depends(get_session)) -> Service:
        service = db.get(Service, service_id)
        if service is None:
            raise HTTPException(status_code=404, detail="Service not found")
        return service

    @application.patch(
        "/api/v1/services/{service_id}",
        response_model=ServiceOut,
        dependencies=PROTECTED,
        tags=["services"],
    )
    def update_service(
        service_id: str, payload: ServiceUpdate, db: Session = Depends(get_session)
    ) -> Service:
        service = db.get(Service, service_id)
        if service is None:
            raise HTTPException(status_code=404, detail="Service not found")
        service.monitor_enabled = payload.monitor_enabled
        service.updated_at = datetime.now(UTC)
        if service.monitor_enabled:
            service.next_check_at = datetime.now(UTC)
        db.commit()
        db.refresh(service)
        return service

    @application.post(
        "/api/v1/services/{service_id}/checks",
        response_model=JobOut,
        status_code=status.HTTP_202_ACCEPTED,
        dependencies=PROTECTED,
        tags=["checks"],
    )
    def request_check(service_id: str, db: Session = Depends(get_session)) -> CheckJob:
        service = db.get(Service, service_id)
        if service is None:
            raise HTTPException(status_code=404, detail="Service not found")
        job = CheckJob(service_id=service_id, status="queued", run_after=datetime.now(UTC))
        db.add(job)
        db.commit()
        db.refresh(job)
        return job

    @application.get(
        "/api/v1/services/{service_id}/checks",
        response_model=list[CheckOut],
        dependencies=PROTECTED,
        tags=["checks"],
    )
    def list_checks(
        service_id: str,
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_session),
    ) -> list[ServiceCheck]:
        if db.get(Service, service_id) is None:
            raise HTTPException(status_code=404, detail="Service not found")
        return list(
            db.scalars(
                select(ServiceCheck)
                .where(ServiceCheck.service_id == service_id)
                .order_by(ServiceCheck.created_at.desc())
                .limit(limit)
            )
        )

    @application.get(
        "/api/v1/jobs/{job_id}",
        response_model=JobOut,
        dependencies=PROTECTED,
        tags=["jobs"],
    )
    def get_job(job_id: str, db: Session = Depends(get_session)) -> CheckJob:
        job = db.get(CheckJob, job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    return application


app = create_app()
