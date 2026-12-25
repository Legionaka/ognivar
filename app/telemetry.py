import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, cast

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, delete, func, or_, select, text, tuple_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.auth import Principal, require_scope
from app.config import get_settings
from app.database import get_session
from app.models import Service, TelemetryMetric, TelemetryPoint, TelemetrySeries
from app.schemas import (
    TelemetryBatchCreate,
    TelemetryIngestOut,
    TelemetryMetricOut,
    TelemetryMetricType,
    TelemetryPointCreate,
    TelemetryPointOut,
    TelemetryPointsOut,
)

router = APIRouter(prefix="/api/v1", tags=["telemetry"])

TelemetryDBSession = Annotated[Session, Depends(get_session)]
TelemetryWritePrincipal = Annotated[Principal, Depends(require_scope("telemetry:write"))]
TelemetryReadPrincipal = Annotated[Principal, Depends(require_scope("telemetry:read"))]

MAX_METRICS_PER_SERVICE = 100
MAX_SERIES_PER_METRIC = 100
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_QUERY_RANGE = timedelta(days=31)
DEFAULT_QUERY_LIMIT = 500
MAX_QUERY_LIMIT = 1000


def _tenant_service(
    db: Session,
    service_id: str,
    organization_id: str,
    *,
    for_update: bool = False,
) -> Service:
    statement = select(Service).where(
        Service.id == service_id,
        Service.organization_id == organization_id,
    )
    if for_update:
        statement = statement.with_for_update()
    service = db.scalar(statement)
    if service is None:
        raise HTTPException(status_code=404, detail="Service not found")
    return service


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _attributes_hash(attributes: dict[str, str]) -> str:
    canonical = json.dumps(attributes, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _cursor_encode(metric_id: str, observed_at: datetime, point_id: str) -> str:
    payload = {
        "metric_id": metric_id,
        "observed_at": _as_utc(observed_at).isoformat(),
        "id": point_id,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return encoded.decode("ascii").rstrip("=")


def _cursor_decode(cursor: str, metric_id: str) -> tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        observed_at = datetime.fromisoformat(payload["observed_at"])
        point_id = payload["id"]
        if (
            payload["metric_id"] != metric_id
            or not isinstance(point_id, str)
            or observed_at.tzinfo is None
            or observed_at.utcoffset() is None
        ):
            raise ValueError("Invalid cursor")
        return observed_at.astimezone(UTC), point_id
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Invalid telemetry pagination cursor") from exc


def ingest_telemetry_batch(
    db: Session,
    organization_id: str,
    service_id: str,
    payload: TelemetryBatchCreate,
) -> TelemetryIngestOut:
    now = datetime.now(UTC)
    retention_days = get_settings().telemetry_retention_days
    oldest_allowed = now - timedelta(days=retention_days)

    try:
        _tenant_service(db, service_id, organization_id, for_update=True)

        definitions: dict[str, tuple[str, str | None]] = {}
        for point in payload.points:
            if point.observed_at > now + MAX_FUTURE_SKEW:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "future_timestamp",
                        "message": "Observation time is too far in the future",
                    },
                )
            if point.observed_at < oldest_allowed:
                raise HTTPException(
                    status_code=422,
                    detail={
                        "code": "sample_outside_retention",
                        "message": "Observation time is older than telemetry retention",
                    },
                )
            definition = (point.metric_type, point.unit)
            previous = definitions.setdefault(point.name, definition)
            if previous != definition:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "metric_definition_conflict",
                        "message": (
                            "A metric name has conflicting type or unit definitions in this batch"
                        ),
                    },
                )

        metric_names = sorted(definitions)
        metrics = list(
            db.scalars(
                select(TelemetryMetric)
                .where(
                    TelemetryMetric.organization_id == organization_id,
                    TelemetryMetric.service_id == service_id,
                    TelemetryMetric.name.in_(metric_names),
                )
                .order_by(TelemetryMetric.name)
                .with_for_update()
            )
        )
        metrics_by_name = {metric.name: metric for metric in metrics}
        missing_names = [name for name in metric_names if name not in metrics_by_name]

        if missing_names:
            metric_count = (
                db.scalar(
                    select(func.count(TelemetryMetric.id)).where(
                        TelemetryMetric.organization_id == organization_id,
                        TelemetryMetric.service_id == service_id,
                    )
                )
                or 0
            )
            if metric_count + len(missing_names) > MAX_METRICS_PER_SERVICE:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "metric_limit_reached",
                        "message": (
                            f"A service may define at most {MAX_METRICS_PER_SERVICE} metrics"
                        ),
                    },
                )

            for name in missing_names:
                metric_type, unit = definitions[name]
                metric = TelemetryMetric(
                    organization_id=organization_id,
                    service_id=service_id,
                    name=name,
                    metric_type=metric_type,
                    unit=unit,
                    created_at=now,
                    updated_at=now,
                )
                db.add(metric)
                metrics_by_name[name] = metric
            db.flush()

        metrics_created = len(missing_names)
        for name, metric in metrics_by_name.items():
            if (metric.metric_type, metric.unit) != definitions[name]:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "metric_definition_conflict",
                        "message": (
                            f"Metric '{name}' is already registered with a different type or unit"
                        ),
                    },
                )

        metric_ids = [metric.id for metric in metrics_by_name.values()]
        existing_series = list(
            db.scalars(
                select(TelemetrySeries)
                .where(TelemetrySeries.metric_id.in_(metric_ids))
                .order_by(TelemetrySeries.metric_id, TelemetrySeries.attributes_hash)
                .with_for_update()
            )
        )
        series_by_key = {
            (series.metric_id, series.attributes_hash): series for series in existing_series
        }
        series_counts: dict[str, int] = {}
        for series in existing_series:
            series_counts[series.metric_id] = series_counts.get(series.metric_id, 0) + 1

        requested_series: dict[tuple[str, str], dict[str, str]] = {}
        for point in payload.points:
            metric_id = metrics_by_name[point.name].id
            attributes_hash = _attributes_hash(point.attributes)
            requested_series.setdefault((metric_id, attributes_hash), point.attributes)

        new_series_keys = [key for key in requested_series if key not in series_by_key]
        new_series_counts: dict[str, int] = {}
        for metric_id, _ in new_series_keys:
            new_series_counts[metric_id] = new_series_counts.get(metric_id, 0) + 1
        for metric_id, count in new_series_counts.items():
            if series_counts.get(metric_id, 0) + count > MAX_SERIES_PER_METRIC:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "series_limit_reached",
                        "message": (
                            f"A metric may define at most {MAX_SERIES_PER_METRIC} attribute series"
                        ),
                    },
                )

        for metric_id, attributes_hash in new_series_keys:
            series = TelemetrySeries(
                metric_id=metric_id,
                attributes=requested_series[(metric_id, attributes_hash)],
                attributes_hash=attributes_hash,
                created_at=now,
                last_seen_at=now,
            )
            db.add(series)
            series_by_key[(metric_id, attributes_hash)] = series
        if new_series_keys:
            db.flush()
        series_by_id = {series.id: series for series in series_by_key.values()}
        new_series_ids = {series_by_key[key].id for key in new_series_keys}

        series_latest: dict[str, datetime] = {}
        unique_points: dict[tuple[str, datetime], tuple[float, TelemetryPointCreate]] = {}
        duplicates = 0
        for point in payload.points:
            metric_id = metrics_by_name[point.name].id
            series_id = series_by_key[(metric_id, _attributes_hash(point.attributes))].id
            key = (series_id, point.observed_at)
            previous = unique_points.get(key)
            if previous is not None:
                if previous[0] != point.value:
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "code": "sample_conflict",
                            "message": (
                                "The batch contains different values for one series timestamp"
                            ),
                        },
                    )
                duplicates += 1
            else:
                unique_points[key] = (point.value, point)
            latest = series_latest.get(series_id)
            if latest is None or point.observed_at > latest:
                series_latest[series_id] = point.observed_at

        existing_points = list(
            db.scalars(
                select(TelemetryPoint)
                .where(
                    tuple_(TelemetryPoint.series_id, TelemetryPoint.observed_at).in_(
                        list(unique_points)
                    )
                )
                .with_for_update()
            )
        )
        existing_by_key = {
            (point.series_id, _as_utc(point.observed_at)): point for point in existing_points
        }
        accepted = 0
        for key, (value, _source) in unique_points.items():
            existing = existing_by_key.get(key)
            if existing is not None:
                if existing.value != value:
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "code": "sample_conflict",
                            "message": "A different value already exists for this series timestamp",
                        },
                    )
                duplicates += 1
                continue
            db.add(
                TelemetryPoint(
                    series_id=key[0],
                    observed_at=key[1],
                    value=value,
                    received_at=now,
                )
            )
            accepted += 1

        for series_id, observed_at in series_latest.items():
            series = series_by_id[series_id]
            last_seen_at = _as_utc(series.last_seen_at)
            if series_id in new_series_ids or observed_at > last_seen_at:
                series.last_seen_at = observed_at

        db.flush()
        db.commit()
        return TelemetryIngestOut(
            accepted=accepted,
            duplicates=duplicates,
            metrics_created=metrics_created,
            series_created=len(new_series_keys),
            received_at=now,
        )
    except HTTPException:
        db.rollback()
        raise
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail={
                "code": "telemetry_write_conflict",
                "message": "Telemetry batch conflicted with a concurrent write",
            },
        ) from exc


@router.post(
    "/services/{service_id}/telemetry",
    response_model=TelemetryIngestOut,
    tags=["telemetry"],
)
def ingest_service_telemetry(
    service_id: str,
    payload: TelemetryBatchCreate,
    db: TelemetryDBSession,
    principal: TelemetryWritePrincipal,
) -> TelemetryIngestOut:
    return ingest_telemetry_batch(db, principal.organization_id, service_id, payload)


@router.get(
    "/services/{service_id}/telemetry/metrics",
    response_model=list[TelemetryMetricOut],
    tags=["telemetry"],
)
def list_service_telemetry_metrics(
    service_id: str,
    db: TelemetryDBSession,
    principal: TelemetryReadPrincipal,
) -> list[TelemetryMetricOut]:
    _tenant_service(db, service_id, principal.organization_id)
    rows = db.execute(
        select(
            TelemetryMetric,
            func.count(func.distinct(TelemetrySeries.id)).label("series_count"),
            func.min(TelemetryPoint.observed_at).label("first_sample_at"),
            func.max(TelemetryPoint.observed_at).label("last_sample_at"),
        )
        .outerjoin(TelemetrySeries, TelemetrySeries.metric_id == TelemetryMetric.id)
        .outerjoin(TelemetryPoint, TelemetryPoint.series_id == TelemetrySeries.id)
        .where(
            TelemetryMetric.organization_id == principal.organization_id,
            TelemetryMetric.service_id == service_id,
        )
        .group_by(TelemetryMetric.id)
        .order_by(TelemetryMetric.name)
    ).all()
    return [
        TelemetryMetricOut(
            id=metric.id,
            name=metric.name,
            type=cast(TelemetryMetricType, metric.metric_type),
            unit=metric.unit,
            created_at=_as_utc(metric.created_at),
            updated_at=_as_utc(metric.updated_at),
            series_count=series_count,
            first_sample_at=_as_utc(first_sample_at) if first_sample_at else None,
            last_sample_at=_as_utc(last_sample_at) if last_sample_at else None,
        )
        for metric, series_count, first_sample_at, last_sample_at in rows
    ]


@router.get(
    "/services/{service_id}/telemetry/points",
    response_model=TelemetryPointsOut,
    tags=["telemetry"],
)
def query_service_telemetry_points(
    service_id: str,
    db: TelemetryDBSession,
    principal: TelemetryReadPrincipal,
    metric_name: Annotated[str, Query(min_length=1, max_length=128)],
    start: Annotated[datetime, Query()],
    end: Annotated[datetime, Query()],
    limit: Annotated[int, Query(ge=1, le=MAX_QUERY_LIMIT)] = DEFAULT_QUERY_LIMIT,
    cursor: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
) -> TelemetryPointsOut:
    _tenant_service(db, service_id, principal.organization_id)
    now = datetime.now(UTC)
    retention_days = get_settings().telemetry_retention_days
    if start.tzinfo is None or start.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Query start must include a timezone")
    if end.tzinfo is None or end.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Query end must include a timezone")
    start = start.astimezone(UTC)
    end = end.astimezone(UTC)
    if start >= end:
        raise HTTPException(status_code=422, detail="Query start must precede query end")
    if end - start > MAX_QUERY_RANGE:
        raise HTTPException(
            status_code=422,
            detail="Telemetry query range cannot exceed 31 days",
        )
    if start < now - timedelta(days=retention_days) or end > now + MAX_FUTURE_SKEW:
        raise HTTPException(
            status_code=422,
            detail="Telemetry query range is outside supported time bounds",
        )

    metric = db.scalar(
        select(TelemetryMetric).where(
            TelemetryMetric.organization_id == principal.organization_id,
            TelemetryMetric.service_id == service_id,
            TelemetryMetric.name == metric_name,
        )
    )
    if metric is None:
        raise HTTPException(status_code=404, detail="Telemetry metric not found")

    statement = (
        select(TelemetryPoint, TelemetrySeries)
        .join(TelemetrySeries, TelemetrySeries.id == TelemetryPoint.series_id)
        .where(
            TelemetrySeries.metric_id == metric.id,
            TelemetryPoint.observed_at >= start,
            TelemetryPoint.observed_at < end,
        )
    )
    if cursor is not None:
        cursor_time, cursor_id = _cursor_decode(cursor, metric.id)
        statement = statement.where(
            or_(
                TelemetryPoint.observed_at > cursor_time,
                and_(
                    TelemetryPoint.observed_at == cursor_time,
                    TelemetryPoint.id > cursor_id,
                ),
            )
        )
    rows = db.execute(
        statement.order_by(TelemetryPoint.observed_at, TelemetryPoint.id).limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = None
    if has_more and page:
        last_point = page[-1][0]
        next_cursor = _cursor_encode(metric.id, last_point.observed_at, last_point.id)
    return TelemetryPointsOut(
        points=[
            TelemetryPointOut(
                id=point.id,
                metric_id=metric.id,
                series_id=series.id,
                metric_name=metric.name,
                type=cast(TelemetryMetricType, metric.metric_type),
                unit=metric.unit,
                attributes=series.attributes,
                observed_at=_as_utc(point.observed_at),
                value=point.value,
                received_at=_as_utc(point.received_at),
            )
            for point, series in page
        ],
        next_cursor=next_cursor,
    )


def prune_expired_telemetry(
    session_factory: sessionmaker,
    *,
    retention_days: int = 90,
    batch_size: int = 1000,
    now: datetime | None = None,
) -> int:
    if not 1 <= retention_days <= 365:
        raise ValueError("Telemetry retention must be between 1 and 365 days")
    if batch_size < 1:
        raise ValueError("Telemetry cleanup batch size must be positive")

    cutoff = (now or datetime.now(UTC)) - timedelta(days=retention_days)
    with session_factory() as session:
        # Lock and statement timeouts bound contention and scan time; the worker
        # retries a failed pass rather than starving a busy service.
        if session.bind is not None and session.bind.dialect.name == "postgresql":
            session.execute(text("SET LOCAL lock_timeout = '2s'"))
            session.execute(text("SET LOCAL statement_timeout = '10s'"))

        tenant_service_join = and_(
            TelemetryMetric.service_id == Service.id,
            TelemetryMetric.organization_id == Service.organization_id,
        )
        expired_candidates = session.execute(
            select(TelemetryPoint.id, TelemetryMetric.service_id)
            .join(TelemetrySeries, TelemetrySeries.id == TelemetryPoint.series_id)
            .join(TelemetryMetric, TelemetryMetric.id == TelemetrySeries.metric_id)
            .join(Service, tenant_service_join)
            .where(TelemetryPoint.observed_at < cutoff)
            .order_by(TelemetryPoint.observed_at, TelemetryPoint.id)
            .limit(batch_size)
        ).all()
        orphan_series_candidates = session.execute(
            select(TelemetrySeries.id, TelemetryMetric.service_id)
            .join(TelemetryMetric, TelemetryMetric.id == TelemetrySeries.metric_id)
            .join(Service, tenant_service_join)
            .where(
                ~select(TelemetryPoint.id)
                .where(TelemetryPoint.series_id == TelemetrySeries.id)
                .exists(),
            )
            .order_by(TelemetrySeries.created_at, TelemetrySeries.id)
            .limit(batch_size)
        ).all()
        orphan_metric_candidates = session.execute(
            select(TelemetryMetric.id, TelemetryMetric.service_id)
            .join(Service, tenant_service_join)
            .where(
                ~select(TelemetrySeries.id)
                .where(TelemetrySeries.metric_id == TelemetryMetric.id)
                .exists(),
            )
            .order_by(TelemetryMetric.created_at, TelemetryMetric.id)
            .limit(batch_size)
        ).all()

        candidate_service_ids = list(
            dict.fromkeys(
                service_id
                for _record_id, service_id in (
                    expired_candidates + orphan_series_candidates + orphan_metric_candidates
                )
            )
        )[:batch_size]
        # Discover oldest cleanup work first; then lock each parent exactly once
        # in a stable order before reading or deleting any telemetry child row.
        locked_service_ids = (
            set(
                session.scalars(
                    select(Service.id)
                    .where(Service.id.in_(candidate_service_ids))
                    .order_by(Service.id)
                    .with_for_update()
                )
            )
            if candidate_service_ids
            else set()
        )

        expired_candidate_ids = [
            point_id
            for point_id, service_id in expired_candidates
            if service_id in locked_service_ids
        ]
        expired_ids = (
            list(
                session.scalars(
                    select(TelemetryPoint.id)
                    .join(TelemetrySeries, TelemetrySeries.id == TelemetryPoint.series_id)
                    .join(TelemetryMetric, TelemetryMetric.id == TelemetrySeries.metric_id)
                    .join(Service, tenant_service_join)
                    .where(
                        TelemetryPoint.id.in_(expired_candidate_ids),
                        TelemetryPoint.observed_at < cutoff,
                    )
                    .order_by(TelemetryPoint.observed_at, TelemetryPoint.id)
                    .limit(batch_size)
                )
            )
            if expired_candidate_ids and locked_service_ids
            else []
        )
        deleted = 0
        if expired_ids:
            result = session.execute(
                delete(TelemetryPoint).where(
                    TelemetryPoint.id.in_(expired_ids),
                    TelemetryPoint.observed_at < cutoff,
                )
            )
            deleted = result.rowcount or 0

        orphan_series_ids = (
            list(
                session.scalars(
                    select(TelemetrySeries.id)
                    .join(TelemetryMetric, TelemetryMetric.id == TelemetrySeries.metric_id)
                    .join(Service, tenant_service_join)
                    .where(
                        TelemetryMetric.service_id.in_(locked_service_ids),
                        ~select(TelemetryPoint.id)
                        .where(TelemetryPoint.series_id == TelemetrySeries.id)
                        .exists(),
                    )
                    .order_by(TelemetrySeries.created_at, TelemetrySeries.id)
                    .limit(batch_size)
                )
            )
            if locked_service_ids
            else []
        )
        if orphan_series_ids:
            session.execute(
                delete(TelemetrySeries).where(
                    TelemetrySeries.id.in_(orphan_series_ids),
                    ~select(TelemetryPoint.id)
                    .where(TelemetryPoint.series_id == TelemetrySeries.id)
                    .exists(),
                )
            )

        orphan_metric_ids = (
            list(
                session.scalars(
                    select(TelemetryMetric.id)
                    .join(Service, tenant_service_join)
                    .where(
                        TelemetryMetric.service_id.in_(locked_service_ids),
                        ~select(TelemetrySeries.id)
                        .where(TelemetrySeries.metric_id == TelemetryMetric.id)
                        .exists(),
                    )
                    .order_by(TelemetryMetric.created_at, TelemetryMetric.id)
                    .limit(batch_size)
                )
            )
            if locked_service_ids
            else []
        )
        if orphan_metric_ids:
            session.execute(
                delete(TelemetryMetric).where(
                    TelemetryMetric.id.in_(orphan_metric_ids),
                    ~select(TelemetrySeries.id)
                    .where(TelemetrySeries.metric_id == TelemetryMetric.id)
                    .exists(),
                )
            )

        session.commit()
        return deleted
