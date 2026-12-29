# Deployment troubleshooting

**Status:** Operational guidance for repository contracts. Sanitized logs/status are designed not to expose secrets; never add secret values, database URLs, tokens or raw stack traces to tickets/logs.

## Startup and configuration failures

API startup logs `api.startup.failed` with `error_code`, `role`, `lifecycle` and sanitized `error_type`; worker logs `worker.startup.failed`. Common codes:

- `configuration_invalid`: run `python -m app.runtime_config --role <role> --environment production --json`. Fix reported setting names; do not disable production validation or schema checks to work around failures. Check placeholders (`replace-with`, `changeme`, development passwords), missing passwords, remote DB TLS mode and pooled migration URLs.
- `database_unavailable`: verify injected `DATABASE_URL`/`DATABASE_URL_UNPOOLED`, network reachability, TLS CA/sslmode and database availability. `/health` remains 200 while `/ready` returns 503; `OgnivarApiReadinessFailing`/target alerts indicate scrape/DB state.
- `schema_upgrade_required`, `schema_unversioned`, `schema_unknown_revision`, `schema_multiple_heads`, `schema_inspection_failed`: database schema does not equal expected single head. Run `python -m app.migrations preflight --json`, complete controlled migration, then restart API/worker. Do not start API workers on incompatible schema.
- `migration` preflight exits: `0` current, `10` upgrade required (including an empty fresh database reported as `fresh_database`), `11` multiple heads, `12` unknown/unversioned non-empty revision, `13` connection failure, `14` config/Alembic failure. Apply exits add `16` advisory lock timeout, `17` migration failure, `18` post-verify failed. Error output is sanitized (`error_type` only). `python -m app.migrations offline` emits PostgreSQL-oriented SQL and requires a PostgreSQL migration URL; SQLite URLs fail rather than producing misleading SQL.
- Worker startup failures cause nonzero exit/restart loop and missing metrics target or `OgnivarWorkerNotReady`/`OgnivarWorkerStartupFailed`; inspect sanitized `worker.startup.failed` logs. Do not mark worker ready before initialization.

## Readiness and liveness

- `/health` 200 = process alive; database may be down.
- `/ready` 503 detail is generic (`Service is not ready`, `Database is unavailable`, `Database schema is not compatible`). Check `/status` for `lifecycle.state`, `components.database` and `components.schema`.
- Draining API intentionally returns 503 for non-probe requests and `/ready`; load balancer should stop routing before termination. `ognivar_api_ready` drops to 0 and `OgnivarApiNotReady` can fire if an instance remains draining longer than the alert window.
- Schema check disabled (`not_checked`) is allowed only outside production; production validation rejects `schema_check_disabled`. Smoke diagnostics rejects `not_checked` when environment is production.
- Ensure probe timeout exceeds `OGNIVAR_READINESS_TIMEOUT_SECONDS`; Compose API healthcheck allows 8s client timeout with 10s Compose timeout around the default 5s readiness timeout — adjust if raising readiness timeout/DB latency.

## Worker issues

- Check worker lifecycle metrics (`ognivar_worker_ready`, `ognivar_worker_lifecycle_state`) and `ognivar_worker_startup_total`; worker logs `worker.started`, `worker.startup.failed`, `worker.cycle.failed`, `worker.cycle.cancelled`, `worker.shutdown.requested`, `worker.shutdown.completed`.
- Graceful shutdown sets stop event, finishes/aborts current work safely, releases leases/locks and disposes engine; interrupted cycles are `cancelled` not success. Allow at least Compose `stop_grace_period` 45s (or longer for slow work); do not force-kill unless necessary.
- Existing durable queue leases/advisory locks prevent duplicate scheduled backups across workers; verify one worker scheduler active before adding replicas.
- Backup scheduling errors log sanitized `backup.scheduling.failed` with cooldown; inspect backup configuration and state volume permissions (read-only root with writable volume `/var/lib/ognivar/backups`).

## Container and Compose issues

- Validate without deploying: copy `.env.example` to `.env` and `.env.neon.example` to `.env.neon` for config checks only; `docker compose config --quiet`, `docker compose --profile monitoring config --quiet`, `docker compose --env-file .env.neon -f docker-compose.neon.yml config --quiet`.
- Containers run as UID 10001, read-only root, dropped capabilities, `no-new-privileges`. Ensure mounted backup volume remains writable; `/tmp` is tmpfs.
- Compose `migrate` must complete successfully before API/worker start; inspect `docker compose logs migrate` on failure. It uses `python -m app.migrations apply` and advisory locking.
- API published on loopback only; use SSH tunnel/reverse proxy for local checks. Worker metrics port is not published. Do not add Docker socket or privileged mode.
- Signal/grace: exec-form commands and `init: true` preserve SIGTERM; `STOPSIGNAL SIGTERM`; stop grace 45s API/worker, 120s migrate. If `OGNIVAR_SHUTDOWN_GRACE_SECONDS` > 40, adjust Compose stop grace.

## Smoke and release verification

- `python -m app.smoke --base-url <origin>` requires explicit origin; non-local HTTP is rejected and loopback HTTP requires `--allow-local-http`. TLS verification cannot be disabled. Redirects are rejected rather than followed. Timeouts/invalid JSON are reported generically without response bodies/secrets.
- Required failures: liveness, readiness, diagnostics (`/status` release fields, ready lifecycle, database ok, schema current) and auth protection (unauthenticated `/api/v1/services` must return 401). Optional `--check-metrics` expects 401/403 and reports skipped when not requested; optional failures also make smoke exit 1.
- `python -m app.release_tooling verify-runtime` compares `/status.release` with expected version/revision/release ID; mismatch exits 1 with `mismatched_fields`.
- Release metadata showing `unavailable`: inject `OGNIVAR_APP_REVISION`, `OGNIVAR_BUILD_TIMESTAMP` and `OGNIVAR_RELEASE_ID` at build/deploy; runtime never reads `.git` in production container. Invalid build timestamp fails settings loading (`OGNIVAR_BUILD_TIMESTAMP must include a timezone offset`).

## Metrics and alerts

- New alerts and answers: `OgnivarApiNotReady` (lifecycle not ready while scrapeable), `OgnivarApiStartupFailed` (API startup failure counter), `OgnivarApiSchemaIncompatible` (database ready but schema incompatible), `OgnivarWorkerNotReady` (worker lifecycle not ready while scrapeable), `OgnivarWorkerStartupFailed` (worker startup failure counter), plus existing DB readiness/stale/missing, worker heartbeat/cycle/job failures, backup and queue alerts. See [operations runbook](../operations-runbook.md#api-not-ready), [schema incompatible](../operations-runbook.md#schema-incompatible) and [worker not ready](../operations-runbook.md#worker-not-ready).
- Metrics are process-local and authenticated/restricted. Validate rule syntax/tests with `promtool` using the repository commands; alert delivery remains external.

## Related documents

- [Production configuration](production-configuration.md)
- [Production deployment](production-deployment.md)
- [Health and readiness](health-and-readiness.md)
- [Rollback and forward recovery](rollback-and-forward-recovery.md)
- [Operations runbook](../operations-runbook.md)
