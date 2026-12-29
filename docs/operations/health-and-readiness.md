# Health and readiness

**Status:** Contracts are implemented and covered by automated tests. Infrastructure probes, load-balancer configuration and alert routing must be configured and verified in the target environment.

## Endpoints

| Endpoint | Purpose | Healthy contract | Failure behavior |
|---|---|---|---|
| `GET /health` | Process liveness | HTTP 200 `{"status":"ok","service":"ognivar-monitor-api"}` | Does not depend on database or schema; returns 200 while the process can serve requests. |
| `GET /ready` | Readiness for LB/ingress | HTTP 200 `{"status":"ready","database":"ok"}` | HTTP 503 with generic detail when lifecycle is not ready, database probe fails or enabled schema check is incompatible. Also records readiness metrics timestamp/status. |
| `GET /status` | Sanitized diagnostics | HTTP 200 JSON with service, role, environment, release metadata, lifecycle snapshot and component states | Deliberately unauthenticated and hidden from OpenAPI; contains no secrets, tenant IDs, database URLs, hostnames, stack traces or keys. Restrict at ingress if required. |
| `GET /metrics` | Prometheus scrape | Existing host allowlist and optional bearer token; HTTP 200 text exposition | 401 missing token, 403 denied, 503 metrics disabled or diagnostics failure. |

Readiness checks the lifecycle state first (must be `ready`), then runs bounded database probing (`SELECT 1` with PostgreSQL `statement_timeout` derived from `OGNIVAR_READINESS_TIMEOUT_SECONDS`). When `OGNIVAR_SCHEMA_COMPATIBILITY_CHECK` is enabled, it also compares the database Alembic revision with the single repository head and returns 503 when upgrade-required, unversioned, unknown, multiple, or inspection failed. When disabled, readiness schema is `not_checked`; production validation requires the check to remain enabled.

`/health` deliberately ignores transient database failures so a load balancer can distinguish process death from dependency unavailability. Readiness is fail-closed for incompatible schema.

## Lifecycle states

API and worker processes track `starting`, `ready`, `draining`, `stopped`, `failed`:

- **API startup:** validate settings and runtime configuration → configure JSON logging → log release metadata → run bounded database/schema probe → initialize state/readiness → mark `ready`. Invalid configuration, probe failure or cancellation marks `failed`, records sanitized startup failure metrics/logs, disposes the engine and aborts startup without serving requests.
- **API shutdown:** mark `draining`, stop accepting non-probe requests (HTTP 503 for non-exempt paths), wait up to `OGNIVAR_SHUTDOWN_GRACE_SECONDS` for in-flight requests, dispose the database engine, mark `stopped`, update metrics and log completion. Exempt endpoints remain `/health`, `/ready`, `/status`, `/metrics` for probe/observability.
- **Worker startup:** validate configuration and probe database/schema before processing work; failure exits nonzero with sanitized `worker.startup.failed` logs and no readiness.
- **Worker shutdown:** cancellation stops acquisition, finishes or aborts current bounded work safely, skips new backup/schedule work, completes session cleanup and disposes the engine; interrupted cycles are recorded as `cancelled` rather than success. Duplicate scheduled work is prevented by existing database lease/advisory locking.

No import-time network or database connection occurs; engine/session creation is lazy. API does not create tables or run migrations implicitly.

## Diagnostic status contract

`/status` JSON top-level keys:

- `status`: `ok` when lifecycle ready, otherwise lifecycle state.
- `service`: `ognivar-monitor-api`; `role`: `api`; `environment`: configured environment name.
- `release`: `app_version`, `git_revision`, `build_timestamp`, `release_id` — explicit `unavailable` when not supplied, never fabricated.
- `lifecycle`: `state`, `role`, `failure_code`, `in_flight_requests`, `started_at`, `uptime_seconds`, `database`, `schema`, `health_checked_at`.
- `components`: `api`, `database`, `schema` state names only.

It intentionally excludes stack traces, exception text, settings values, credentials, tenant/service/incident identifiers, MFA material and internal hostnames.

## Metrics added for deployment observability

API process metrics:

- `ognivar_api_startup_total{outcome}` and `ognivar_api_startup_duration_seconds{outcome}` (`success`, `failure`).
- `ognivar_api_lifecycle_state{state}` and `ognivar_api_ready`.
- `ognivar_api_uptime_seconds`.
- `ognivar_database_schema_compatible` (`1` current or schema check disabled, `0` incompatible/failed) alongside existing `ognivar_database_ready` and last-checked timestamp.

Worker process metrics:

- `ognivar_worker_startup_total{outcome}`.
- `ognivar_worker_lifecycle_state{state}` and `ognivar_worker_ready`.
- `ognivar_worker_uptime_seconds`.
- Existing cycle/job/health/backup metrics; interrupted cycles increment `ognivar_worker_cycles_total{outcome="cancelled"}`.

Metric labels are bounded state/outcome names; no tenant IDs, URLs, secrets, exception strings or per-request identifiers are added. Metrics remain process-local and do not aggregate replicas. Smoke results are reported in the smoke CLI output, not stored in a server metric.

## Alert rules and validation

`monitoring/alerts/ognivar-alerts.yml` keeps four groups and adds lifecycle/startup/schema alerts: `OgnivarApiNotReady`, `OgnivarApiStartupFailed`, `OgnivarApiSchemaIncompatible`, `OgnivarWorkerNotReady`, `OgnivarWorkerStartupFailed` alongside existing API/worker/queue/backup alerts (25 rules total). Rules are validated with `promtool check config`, `promtool check rules` and `promtool test rules` in CI and locally. Tests prove rule evaluation only; alert delivery to an on-call provider is not tested by this repository.

Runbooks for new alerts are in [operations runbook](../operations-runbook.md#api-not-ready), [schema incompatibility](../operations-runbook.md#schema-incompatible) and [worker not ready](../operations-runbook.md#worker-not-ready).

## Operator checks and limits

- Configure liveness to `/health` and readiness to `/ready`; do not use `/status` as a liveness probe.
- Probe timeout should exceed `OGNIVAR_READINESS_TIMEOUT_SECONDS` plus modest overhead (for example 10s for default 5s).
- Readiness/schema checks execute on each probe/request; keep probe intervals and database pool capacity appropriate for replica count.
- The API image defines a default `/ready` healthcheck (`timeout=8`, Compose timeout 10s around the default 5s readiness probe); worker and migration services disable the inherited HTTP check because they serve no HTTP endpoint. Keep the client/Compose timeouts above `OGNIVAR_READINESS_TIMEOUT_SECONDS` if raised.
- Bounded probes reduce hangs but cannot guarantee database responsiveness under all network failures; external timeouts and connection limits remain necessary.
- This document does not claim live load-balancer integration or production alert delivery.
