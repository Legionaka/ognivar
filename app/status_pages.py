"""Owner-managed, opt-in public status pages with privacy-safe read models."""

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictStr, field_validator, model_validator
from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import Principal
from app.database import get_session
from app.identity import record_audit_event, require_roles
from app.models import Incident, IncidentUpdate, PublicStatusPage, Service, ServiceCheck

router = APIRouter(tags=["public-status-pages"])
SLUG_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
WINDOWS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}


class PublicStatusPageCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: StrictStr = Field(min_length=2, max_length=63, pattern=SLUG_PATTERN.pattern)
    name: StrictStr = Field(min_length=2, max_length=120)
    description: StrictStr | None = Field(default=None, max_length=500)
    logo_url: StrictStr | None = Field(default=None, max_length=2048)
    service_ids: list[StrictStr] = Field(default_factory=list, max_length=100)
    enabled: bool = True

    @field_validator("slug", "name")
    @classmethod
    def trim_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value cannot be blank")
        return value

    @field_validator("description")
    @classmethod
    def trim_description(cls, value: str | None) -> str | None:
        return value.strip() or None if value is not None else None

    @field_validator("logo_url")
    @classmethod
    def validate_logo_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parsed = urlsplit(value.strip())
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("Logo URL must be HTTPS and contain no embedded credentials")
        return value.strip()

    @field_validator("service_ids")
    @classmethod
    def unique_service_ids(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Service IDs must be unique")
        return value


class PublicStatusPageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    slug: StrictStr | None = Field(
        default=None, min_length=2, max_length=63, pattern=SLUG_PATTERN.pattern
    )
    name: StrictStr | None = Field(default=None, min_length=2, max_length=120)
    description: StrictStr | None = Field(default=None, max_length=500)
    logo_url: StrictStr | None = Field(default=None, max_length=2048)
    service_ids: list[StrictStr] | None = Field(default=None, max_length=100)
    enabled: bool | None = None

    @field_validator("slug", "name")
    @classmethod
    def trim_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("Value cannot be blank")
        return value

    @field_validator("description")
    @classmethod
    def trim_optional_description(cls, value: str | None) -> str | None:
        return value.strip() or None if value is not None else None

    @field_validator("logo_url")
    @classmethod
    def validate_optional_logo_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parsed = urlsplit(value.strip())
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("Logo URL must be HTTPS and contain no embedded credentials")
        return value.strip()

    @field_validator("service_ids")
    @classmethod
    def unique_optional_service_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and len(value) != len(set(value)):
            raise ValueError("Service IDs must be unique")
        return value

    @model_validator(mode="after")
    def require_update(self):
        if not self.model_fields_set:
            raise ValueError("At least one field must be provided")
        required_fields = ("slug", "name", "enabled")
        if any(
            getattr(self, field) is None
            for field in required_fields
            if field in self.model_fields_set
        ):
            raise ValueError("Slug, name and enabled cannot be cleared")
        if "service_ids" in self.model_fields_set and self.service_ids is None:
            raise ValueError("Service IDs cannot be null")
        return self


class PublicStatusPageOut(BaseModel):
    id: str
    slug: str
    name: str
    description: str | None
    logo_url: str | None
    enabled: bool
    service_ids: list[str]
    created_at: datetime
    updated_at: datetime


class PublicStatusServiceOut(BaseModel):
    name: str
    status: Literal["up", "down", "unknown"]
    last_checked_at: datetime | None
    uptime_percentage: float | None
    total_checks: int
    good_checks: int


class PublicStatusIncidentOut(BaseModel):
    service_name: str
    status: Literal["open", "acknowledged", "resolved"]
    started_at: datetime
    resolved_at: datetime | None


class PublicStatusIncidentUpdateOut(BaseModel):
    service_name: str
    status: Literal["investigating", "identified", "monitoring", "resolved"]
    message: str
    published_at: datetime


class PublicStatusPageView(BaseModel):
    name: str
    description: str | None
    logo_url: str | None
    generated_at: datetime
    window: Literal["24h", "7d", "30d"]
    services: list[PublicStatusServiceOut]
    incidents: list[PublicStatusIncidentOut]
    updates: list[PublicStatusIncidentUpdateOut] = Field(default_factory=list)


def _page_out(page: PublicStatusPage) -> PublicStatusPageOut:
    return PublicStatusPageOut(
        id=page.id,
        slug=page.slug,
        name=page.name,
        description=page.description,
        logo_url=page.logo_url,
        enabled=page.enabled,
        service_ids=page.service_ids or [],
        created_at=page.created_at,
        updated_at=page.updated_at,
    )


def _managed_page(db: Session, page_id: str, organization_id: str) -> PublicStatusPage:
    page = db.scalar(
        select(PublicStatusPage).where(
            PublicStatusPage.id == page_id,
            PublicStatusPage.organization_id == organization_id,
        )
    )
    if page is None:
        raise HTTPException(status_code=404, detail="Status page not found")
    return page


def _validate_services(db: Session, organization_id: str, service_ids: list[str]) -> None:
    if not service_ids:
        return
    owned_ids = set(
        db.scalars(
            select(Service.id).where(
                Service.organization_id == organization_id,
                Service.id.in_(service_ids),
            )
        )
    )
    if owned_ids != set(service_ids):
        raise HTTPException(status_code=404, detail="One or more services were not found")


@router.get("/api/v1/status-pages", response_model=list[PublicStatusPageOut])
def list_status_pages(
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_roles("owner", "admin")),
) -> list[PublicStatusPageOut]:
    pages = db.scalars(
        select(PublicStatusPage)
        .where(PublicStatusPage.organization_id == principal.organization_id)
        .order_by(PublicStatusPage.created_at.desc())
    )
    return [_page_out(page) for page in pages]


@router.post("/api/v1/status-pages", response_model=PublicStatusPageOut, status_code=201)
def create_status_page(
    payload: PublicStatusPageCreate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_roles("owner", "admin")),
) -> PublicStatusPageOut:
    _validate_services(db, principal.organization_id, payload.service_ids)
    page = PublicStatusPage(
        id=str(uuid.uuid4()),
        organization_id=principal.organization_id,
        slug=payload.slug,
        name=payload.name,
        description=payload.description,
        logo_url=payload.logo_url,
        service_ids=payload.service_ids,
        enabled=payload.enabled,
    )
    db.add(page)
    record_audit_event(
        db,
        principal.organization_id,
        "status_page.created",
        "status_page",
        page.id,
        principal=principal,
        details={"slug": page.slug, "service_count": len(page.service_ids)},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Status page slug is already in use") from exc
    db.refresh(page)
    return _page_out(page)


@router.patch("/api/v1/status-pages/{page_id}", response_model=PublicStatusPageOut)
def update_status_page(
    page_id: str,
    payload: PublicStatusPageUpdate,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_roles("owner", "admin")),
) -> PublicStatusPageOut:
    page = _managed_page(db, page_id, principal.organization_id)
    values = payload.model_dump(exclude_unset=True)
    if "service_ids" in values:
        _validate_services(db, principal.organization_id, values["service_ids"])
    for key, value in values.items():
        setattr(page, key, value)
    page.updated_at = datetime.now(UTC)
    record_audit_event(
        db,
        principal.organization_id,
        "status_page.updated",
        "status_page",
        page.id,
        principal=principal,
        details={"slug": page.slug, "service_count": len(page.service_ids or [])},
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Status page slug is already in use") from exc
    db.refresh(page)
    return _page_out(page)


@router.delete("/api/v1/status-pages/{page_id}", status_code=204)
def delete_status_page(
    page_id: str,
    db: Session = Depends(get_session),
    principal: Principal = Depends(require_roles("owner", "admin")),
) -> None:
    page = _managed_page(db, page_id, principal.organization_id)
    record_audit_event(
        db,
        principal.organization_id,
        "status_page.deleted",
        "status_page",
        page.id,
        principal=principal,
        details={"slug": page.slug},
    )
    db.delete(page)
    db.commit()


@router.get("/api/v1/public/status-pages/{slug}", response_model=PublicStatusPageView)
def get_public_status_page(
    slug: str,
    window: Literal["24h", "7d", "30d"] = Query(default="24h"),
    db: Session = Depends(get_session),
) -> PublicStatusPageView:
    page = db.scalar(
        select(PublicStatusPage).where(
            PublicStatusPage.slug == slug,
            PublicStatusPage.enabled.is_(True),
        )
    )
    if page is None:
        raise HTTPException(status_code=404, detail="Status page not found")

    now = datetime.now(UTC)
    service_ids = page.service_ids or []
    services = []
    if service_ids:
        services = list(
            db.scalars(
                select(Service)
                .where(
                    Service.organization_id == page.organization_id,
                    Service.id.in_(service_ids),
                )
                .order_by(Service.created_at, Service.id)
            )
        )

    cutoff = now - WINDOWS[window]
    counts = {}
    if service_ids:
        rows = db.execute(
            select(
                ServiceCheck.service_id,
                func.count(ServiceCheck.id),
                func.coalesce(
                    func.sum(case((ServiceCheck.status == "up", 1), else_=0)),
                    0,
                ),
            )
            .join(Service, Service.id == ServiceCheck.service_id)
            .where(
                Service.organization_id == page.organization_id,
                ServiceCheck.service_id.in_(service_ids),
                ServiceCheck.created_at >= cutoff,
                ServiceCheck.created_at <= now,
            )
            .group_by(ServiceCheck.service_id)
        )
        counts = {service_id: (int(total), int(good)) for service_id, total, good in rows}

    public_services = []
    for service in services:
        total, good = counts.get(service.id, (0, 0))
        current_status = (
            service.current_status
            if service.monitor_enabled and service.current_status in {"up", "down"}
            else "unknown"
        )
        public_services.append(
            PublicStatusServiceOut(
                name=service.name,
                status=current_status,
                last_checked_at=service.last_checked_at,
                uptime_percentage=round(good * 100 / total, 3) if total else None,
                total_checks=total,
                good_checks=good,
            )
        )

    incidents = []
    public_updates = []
    if service_ids:
        rows = db.execute(
            select(Incident, Service.name)
            .join(Service, Service.id == Incident.service_id)
            .where(
                Incident.organization_id == page.organization_id,
                Service.organization_id == page.organization_id,
                Incident.service_id.in_(service_ids),
                (Incident.status.in_(("open", "acknowledged")))
                | (
                    (Incident.status == "resolved")
                    & (Incident.resolved_at >= now - timedelta(days=30))
                ),
            )
            .order_by(Incident.started_at.desc())
            .limit(50)
        )
        incidents = [
            PublicStatusIncidentOut(
                service_name=service_name,
                status=incident.status,
                started_at=incident.started_at,
                resolved_at=incident.resolved_at,
            )
            for incident, service_name in rows
        ]
        update_rows = db.execute(
            select(IncidentUpdate, Service.name)
            .join(Incident, Incident.id == IncidentUpdate.incident_id)
            .join(Service, Service.id == Incident.service_id)
            .where(
                IncidentUpdate.organization_id == page.organization_id,
                Incident.organization_id == page.organization_id,
                Service.organization_id == page.organization_id,
                Incident.service_id.in_(service_ids),
                IncidentUpdate.published_at <= now,
                (Incident.status.in_(("open", "acknowledged")))
                | (
                    (Incident.status == "resolved")
                    & (Incident.resolved_at >= now - timedelta(days=30))
                ),
            )
            .order_by(IncidentUpdate.published_at.desc(), IncidentUpdate.id.desc())
            .limit(100)
        )
        public_updates = [
            PublicStatusIncidentUpdateOut(
                service_name=service_name,
                status=update.status,
                message=update.message,
                published_at=update.published_at,
            )
            for update, service_name in update_rows
        ]

    return PublicStatusPageView(
        name=page.name,
        description=page.description,
        logo_url=page.logo_url,
        generated_at=now,
        window=window,
        services=public_services,
        incidents=incidents,
        updates=public_updates,
    )
