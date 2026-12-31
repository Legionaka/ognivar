# Telemetry ingestion — data model and API contract

**Status:** Implemented backend contract.  
**Schema:** Alembic revision `0009_telemetry_ingestion` (after `0008_incident_postmortems`).

This document records the bounded telemetry ingestion and raw-data query contract. SLO configuration, probe-based SLI/error-budget/burn-rate calculations and SLO alerting are implemented in separate backend services and documented in `docs/slo.md`. Histogram aggregation, dashboard UI, an external telemetry collector and production deployment are outside this telemetry API's scope.

## 1. Goals and boundaries

The initial release must provide a secure path for services and trusted agents to submit numeric telemetry and for authorised organisation members to query it.

The design should:

- Persist timestamped numeric samples in PostgreSQL.
- Separate metric definitions, attribute series, and samples.
- Support gauges and cumulative counters.
- Scope every read and write to the authenticated organisation and a service owned by that organisation.
- Bound batch size, metric count, series cardinality, attribute size, query range, and retention.
- Make retries safe against duplicate samples.
- Preserve timestamped samples and counter-reset information for downstream consumers; current probe-based SLO calculations use service-check history, not telemetry samples.
- Avoid adding Redis, TimescaleDB, a message broker, or a separate metrics database before measured workload justifies them.

This is a first-party JSON API, not a claim of Prometheus remote-write or OpenTelemetry OTLP compatibility. An OTLP/Prometheus adapter can be added later without changing the canonical storage contract.

## 2. Metric semantics

The first release supports two metric types:

| Type | Meaning | Rules |
|---|---|---|
| `gauge` | A value observed at a point in time, such as queue depth or temperature | May increase or decrease; any finite numeric value is allowed |
| `counter` | A monotonically increasing cumulative total, such as total requests or errors | Must be finite and non-negative; a decrease between samples is retained as a counter reset, not rewritten |

Counter samples are cumulative totals, not interval deltas. Any future telemetry-native increase or rate calculation must account for counter resets. The implemented SLO engine uses historical service checks and does not derive SLI results from these telemetry samples.

Histogram/distribution metrics, exemplars, summaries, traces, logs, and arbitrary nested values are out of scope for this release.

A metric's name, type, and unit form its stable definition within one service. The first accepted sample creates the definition. Later samples using the same metric name must use the same type and unit; a mismatch returns 409 rather than silently changing its meaning.

Metric names use `[A-Za-z][A-Za-z0-9_.-]*`, maximum 128 characters. Units are optional strings up to 32 characters and must remain consistent for a metric. Units are descriptive and are not converted automatically.

## 3. Data model

Migration `0009_telemetry_ingestion` creates three tables.

### 3.1 `telemetry_metrics`

One stable metric definition per service and metric name.

| Column | Type / constraint | Meaning |
|---|---|---|
| `id` | `String(36)`, primary key | Metric ID |
| `organization_id` | FK `organizations.id`, not null, cascade | Tenant owner |
| `service_id` | FK `services.id`, not null, cascade | Owning service |
| `name` | `String(128)`, not null | Metric name |
| `metric_type` | `String(16)`, check: `gauge` / `counter` | Metric semantics |
| `unit` | `String(32)`, nullable | Display / calculation unit |
| `created_at` | timezone-aware datetime, not null | First registration time |
| `updated_at` | timezone-aware datetime, not null | Last metadata update |

Constraints and indexes:
- Unique `(organization_id, service_id, name)`.
- Check constraint on `metric_type`.

Metric definitions are created by the ingestion path; no separate metric-creation endpoint is exposed in this release.

### 3.2 `telemetry_series`

One attribute combination for a metric. A series represents a metric name plus a stable set of low-cardinality attributes.

| Column | Type / constraint | Meaning |
|---|---|---|
| `id` | `String(36)`, primary key | Series ID |
| `metric_id` | FK `telemetry_metrics.id`, not null, cascade | Parent metric |
| `attributes` | JSON object, not null, default empty object | Dimensions for this series |
| `attributes_hash` | `String(64)`, not null | SHA-256 of canonical, key-sorted JSON |
| `created_at` | timezone-aware datetime, not null | Series creation time |
| `last_seen_at` | timezone-aware datetime, not null | Latest accepted sample time |

Constraints and indexes:
- Unique `(metric_id, attributes_hash)`.
- Index on `metric_id`.

Attribute keys use `[A-Za-z][A-Za-z0-9_.-]*`, maximum 64 characters. Values are strings, maximum 128 characters. A point may contain at most 10 attributes. An empty attribute object is a valid series. Canonical JSON hashing must be deterministic across key ordering.

Attributes are dimensions, not a general-purpose metadata store. Do not put credentials, tokens, personal data, request IDs, session IDs, raw URLs, or other sensitive/high-cardinality values in them.

### 3.3 `telemetry_points`

Append-only numeric samples.

| Column | Type / constraint | Meaning |
|---|---|---|
| `id` | `String(36)`, primary key | Sample ID |
| `series_id` | FK `telemetry_series.id`, not null, cascade | Series receiving the sample |
| `observed_at` | timezone-aware datetime, not null | Source observation time, stored in UTC |
| `value` | double precision, not null | Finite numeric value |
| `received_at` | timezone-aware datetime, not null | Server receipt time |

Constraints and indexes:
- Unique `(series_id, observed_at)`; a series has at most one sample at a timestamp.
- Index on `observed_at` to support bounded retention deletion.
- The unique series/time index supports time-range reads.

Organisation and service ownership are resolved through `telemetry_series` → `telemetry_metrics`; do not accept either identifier from the request body. Every API query joins through the metric and constrains both `organization_id` and `service_id`.

### 3.4 Cardinality limits

Initial hard limits:

- Maximum 100 metric definitions per service.
- Maximum 100 attribute series per metric.
- Maximum 10 attributes per series.
- Maximum 500 points per ingestion request.
- Maximum 128 characters for each attribute value.

The server must serialize creation for a metric sufficiently to enforce its series limit under concurrent requests. Exceeding a metric or series limit returns 409 with a stable error code. Limits should be constants first; configuration can be added after operational measurements.

## 4. Ingestion API

Base path: `/api/v1`.

### 4.1 Batch ingestion

| Method | Path | Permission | Purpose | Success |
|---|---|---|---|---|
| POST | `/services/{service_id}/telemetry` | `telemetry:write` | Ingest a bounded batch of samples for one service | 200 |

Example request:

```json
{
  "points": [
    {
      "name": "http.server.request.count",
      "type": "counter",
      "unit": "{request}",
      "value": 1250,
      "observed_at": "2026-12-25T00:10:00Z",
      "attributes": {
        "method": "GET",
        "status_code": "200"
      }
    },
    {
      "name": "worker.queue.depth",
      "type": "gauge",
      "unit": "{job}",
      "value": 7,
      "observed_at": "2026-12-25T00:10:00Z",
      "attributes": {
        "queue": "default"
      }
    }
  ]
}
```

Request rules:

- `points` must contain between 1 and 500 entries.
- Each point must provide `name`, `type`, finite `value`, and timezone-aware `observed_at`.
- `unit` is optional; `attributes` defaults to an empty object.
- Counter values must be non-negative.
- Timestamps are normalised to UTC.
- Samples more than five minutes in the future or older than the configured retention window are rejected.
- Unknown fields are rejected. The body cannot supply `organization_id`, `service_id`, metric IDs, series IDs, or receipt timestamps.
- A batch is atomic. Any invalid point, metric-definition conflict, or conflicting duplicate rejects the batch without partially inserting its new samples.
- A duplicate sample with the same series, timestamp, and value is ignored and counted as a duplicate. A sample with the same series and timestamp but a different value returns 409.
- The same duplicate rules apply to duplicates within one request. Identical repeats count once; conflicting values reject the batch.
- Creation/lookup of metric definitions and series is race-safe. Concurrent identical submissions must not create duplicate definitions, series, or samples.

Successful response:

```json
{
  "accepted": 2,
  "duplicates": 0,
  "metrics_created": 2,
  "series_created": 2,
  "received_at": "2026-12-25T00:10:01Z"
}
```

The response counts are batch totals. `accepted` means newly persisted samples; `duplicates` means identical samples already present. Metric and series counts indicate newly created catalog records.

Telemetry samples are high-volume operational data. Do not create one audit-event row per sample. Do not log request bodies, attribute values, or secrets. Existing API credential usage tracking remains in force.

### 4.2 List metric definitions

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/services/{service_id}/telemetry/metrics` | `telemetry:read` | List the service's metric definitions |

Return only metrics belonging to the authenticated organisation and requested service. Include metric ID, name, type, unit, creation/update timestamps, series count, and first/last sample timestamps where available. A service with no telemetry returns an empty list.

### 4.3 Query raw samples

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/services/{service_id}/telemetry/points` | `telemetry:read` | Query raw samples for one metric |

Required query parameters:
- `metric_name`: exact metric name.
- `start`: inclusive timezone-aware start timestamp.
- `end`: exclusive timezone-aware end timestamp.

Optional query parameters:
- `limit`: default 500, maximum 1,000.
- `cursor`: unsigned keyset-pagination cursor; pass it back unchanged.

Rules:
- Require `start < end`.
- Limit one query to a maximum 31-day range.
- Both timestamps must be timezone-aware and are normalised to UTC.
- Return samples in stable ascending `observed_at`, then ID order.
- Use keyset pagination; do not rely on unbounded offset pagination.
- The cursor is an unsigned pagination position, not an authorization credential or integrity-protected token. Treat it as opaque and pass it back unchanged. The server independently scopes the service and metric to the authenticated organisation and rejects cursors for another metric. Altering the timestamp or point ID changes only the caller's page boundary and may cause that caller to skip or repeat samples.
- Return the series attributes with each point.
- The metric, service, series, and organisation are all tenant-scoped.
- No aggregation, interpolation, downsampling, or percentile calculation is performed in this endpoint.

## 5. Authentication and tenant isolation

Add dedicated API-key scopes:

- `telemetry:read`
- `telemetry:write`

Role mapping:
- Owner/Admin: both telemetry scopes.
- Member: both telemetry scopes.
- Viewer: telemetry read only.

Migration `0009_telemetry_ingestion` must backfill both scopes onto existing broad/full-access API keys, following the compatibility approach used by migrations 0005 and 0007. Narrowly scoped keys must not receive telemetry permissions automatically. Update `API_KEY_SCOPES`, `ROLE_SCOPES`, and the Pydantic `APIKeyScope` literal.

The service ID in the URL is resolved with the existing tenant-scoped service helper. Every metric and point lookup must constrain the metric's `organization_id` and `service_id`. Never trust a tenant or service identifier in a body field. Foreign-tenant or missing resources return 404.

## 6. Retention and time bounds

Initial retention is 90 days, controlled by `TELEMETRY_RETENTION_DAYS`. The setting must be validated to a safe range of 7–365 days.

- The API rejects samples older than the current retention window.
- A bounded maintenance task in the existing worker removes expired points in batches; it must not attempt an unbounded table delete in one transaction.
- After point deletion, remove series with no remaining points and metric definitions with no remaining series so cardinality slots are reclaimed.
- Retention deletion must use the `observed_at` index and remain safe if a worker stops and restarts.
- Retention must never delete non-telemetry tables or data.
- The configured retention window is also the maximum supported historical query window; individual queries remain capped at 31 days.

The worker maintenance operation must be covered by tests for batch limits, repeated execution, and safe recovery. The one-shot worker must not perform an unbounded cleanup.

## 7. Error semantics

| Condition | HTTP |
|---|---:|
| Service is missing or belongs to another organisation | 404 |
| Metric is missing or belongs to another organisation | 404 |
| Invalid name, type, unit, attribute, value, timestamp, or batch size | 422 |
| Metric name reused with a different type or unit | 409 |
| Same series/timestamp submitted with a different value | 409 |
| Metric or series cardinality limit reached | 409 |
| Query time range exceeds 31 days or start is not before end | 422 |
| Missing permission | 403 |
| Missing or invalid authentication | Existing authentication response |

Use stable, non-sensitive error codes/details. Do not disclose whether foreign-tenant services, metrics, or series exist.

## 8. Migration and verification

Migration `0009_telemetry_ingestion` follows `0008_incident_postmortems` and:

1. Creates `telemetry_metrics`, `telemetry_series`, and `telemetry_points`.
2. Adds the check, uniqueness, foreign-key, and lookup/retention indexes above.
3. Backfills telemetry read/write scopes onto existing broad API keys only.
4. Downgrade removes the new scopes and drops the telemetry tables in dependency order.

The implementation is in `app/telemetry.py` with request/response schemas in `app/schemas.py`; the existing worker performs bounded retention cleanup. The migration is part of the linear Alembic history and is covered by the repository's migration and PostgreSQL 17 CI checks.

Apply this migration in a deployed environment only through the controlled release procedure: verify a recoverable backup, review the migration, run the dedicated migration job once, and confirm the resulting Alembic revision. Do not run schema changes automatically during API startup or as an ad-hoc production action.

## 9. Explicitly out of scope

- The separate probe-based SLO, error-budget and burn-rate APIs are implemented using historical service checks, not raw telemetry samples; see `docs/slo.md`.
- Histograms, distributions, exemplars, tracing, and logs.
- Prometheus remote-write or OpenTelemetry OTLP compatibility.
- Alert rules and telemetry-triggered incident creation.
- First-party dashboard UI; public status pages are implemented as JSON APIs and documented in `docs/public-status-pages.md`.
- Metric deletion or mutation APIs.
- Production deployment or production migrations.
- A separate time-series database, Redis, or a message broker.

Future telemetry work can add reset-aware counter aggregation, histograms/distributions and OTLP/Prometheus adapters. SLI/SLO targets, availability/latency calculations and error-budget reporting are already implemented separately against service-check history, not raw telemetry samples.
