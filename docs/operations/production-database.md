# Production database and controlled migrations

**Status:** Configuration/connectivity preflight and migration control are implemented and tested without external production access. Live database roles, TLS/CA trust, schema execution, backup restore and provider limits remain operator-owned.

## Database connection contract

OGNIVAR uses PostgreSQL with Psycopg 3 (`postgresql+psycopg`). URL normalization (`app.config.normalize_database_url`) maps generic PostgreSQL URLs to Psycopg 3 and hardens Neon URLs (`*.neon.tech`) with `sslmode=verify-full`, the readable CA bundle (`sslrootcert`) and `channel_binding=require`. TLS verification is never disabled or downgraded by the preflight tooling.

Role separation:

- **api / worker:** runtime `DATABASE_URL` (may be a pooled Neon PgBouncer endpoint).
- **migration / backup:** direct `DATABASE_URL_UNPOOLED` (or configured backup source env). Neon `-pooler` hostnames are rejected for migrations and direct backup connectivity.
- **operations:** read-only diagnostics using the runtime URL; operator CLIs must never apply schema changes.

Connection settings are bounded: `DATABASE_CONNECT_TIMEOUT_SECONDS` (1–60s, applied as `connect_timeout`), `OGNIVAR_READINESS_TIMEOUT_SECONDS` (1–30s, applied as PostgreSQL `statement_timeout` for readiness/preflight), `DATABASE_POOL_SIZE` (1–50), `DATABASE_MAX_OVERFLOW` (0–50), `DATABASE_POOL_TIMEOUT_SECONDS` (up to 120s) and `DATABASE_POOL_RECYCLE_SECONDS` (1–86400s). Direct/local engines use `pool_pre_ping=True` and a bounded QueuePool; Neon pooled endpoints use `NullPool` to avoid double pooling in front of PgBouncer. API, worker, migration and backup jobs have separate connection budgets; total provider connection limits must be validated in the target environment. Engines are disposed during graceful shutdown (`dispose_engine`).

## Database preflight without external connections

`app.database_preflight` is read-only. Configuration-only mode opens no connection; connectivity mode requires explicit `--check-connection` authorization. Reports never include raw URLs, usernames, passwords or hostnames—only sanitized categories (local/loopback/remote), TLS mode/verification classification, pool/connection budget metadata, schema status and latency. `mutations_performed` is always `false`.

```bash
# Configuration-only; no network/database connection
uv run python -m app.database_preflight --role api --environment production --json

# Explicitly authorized read-only connectivity + schema inspection (never use against
# production unless authorized for that target)
uv run python -m app.database_preflight --role migration --environment production \
  --check-connection --timeout-seconds 5 --json

# Connectivity without schema inspection
uv run python -m app.database_preflight --role api --environment production \
  --check-connection --skip-schema --json
```

Exit codes: `0` current/compatible, `10` upgrade required (reported as preflight result), `11` multiple heads/revisions, `12` unknown/unversioned schema, `13` connection failure, `1` invalid configuration. Connectivity failure reports `database_connection_failed` with a sanitized `error_type` and bounded diagnostics. Invalid configuration skips connection attempts. Preflight never applies migrations, creates tables, changes roles, seeds data or disables TLS.

CI unit tests never require Docker/network/secrets/PostgreSQL: connectivity failure paths are mocked and configuration tests use synthetic URLs. PostgreSQL-gated read-only integration tests run only when `OGNIVAR_TEST_POSTGRES_URL` is set (CI provides a disposable PostgreSQL 17 service) and verify schema/table state is unchanged.

## Controlled migration deployment contract

1. **Backup decision:** confirm no schema change is pending or take/verify a separate encrypted backup/snapshot stored off-host. Record the decision and backup reference. For a fresh database, record the explicit absence of prior data.
2. **Configuration validation:** run role-specific configuration and secret validation for `migration` using the direct URL, plus `app.deployment_preflight --role migration --mode config-only --json`. Confirm single repository head and release identity.
3. **Read-only preflight:** run `python -m app.migrations preflight --json` (or `python -m app.database_preflight --role migration --check-connection --json`) and inspect current revision, expected target/head, `upgrade_required`, `fresh_database`/`current`/`unknown`/`unavailable` classification and exit code. Never proceed on multiple heads (`11`), unknown/unversioned history (`12`), connection failure (`13`) or invalid config (`1`/`14`).
4. **Approval and execution:** with explicit operator approval, run the dedicated migration job once: `python -m app.migrations apply --lock-timeout-seconds 30 --json` (Compose `migrate` command `python -m app.migrations apply`). `apply` takes a PostgreSQL advisory lock (`pg_try_advisory_lock`), re-checks state under the lock, refuses concurrent/multi-head/unknown upgrades, uses bounded lock timeout and never downgrades. API and worker never run migrations or create tables at startup; Compose uses `depends_on: service_completed_successfully` only as startup ordering.
5. **Post-verification:** `apply` verifies the resulting database revision equals the single repository head (`post_verify_failed` exit `18`), reports sanitized current/target revisions, and returns exit `16` on lock timeout, `17` on migration failure. Re-run read-only preflight/verify and inspect sanitized logs/evidence.
6. **Rollout:** deploy API first, verify `/health`, `/ready` and `/status` schema compatibility, then deploy worker and verify readiness/metrics. Run smoke and release verification (see [controlled launch](controlled-launch.md)).
7. **Failure handling:** do not start workloads or retry blindly on failure. Use [production rollback](production-rollback.md): default to forward-fix; avoid destructive downgrade; restore only to an isolated target via the guarded recovery procedure.

The current repository head is `0023_browser_onboarding`, chained from `0022_mfa_lifecycle_maintenance`; it adds nullable avatar data and a non-null demo-user marker. Treat this as a schema upgrade: capture the backup decision, run read-only preflight, apply under the migration job's advisory lock, and verify the resulting single head before rollout. Older release-evidence sections that name revision 0022 describe the historical M8.0 snapshot.

## Migration control behavior

- **Current/fresh:** preflight returns current (`0`) or fresh/upgrade required (`10`) with repository heads and expected action; `apply` preserves the head when no schema change is needed.
- **Upgrade:** `apply` runs Alembic `upgrade head` under the advisory lock and post-verifies the exact revision.
- **Multiple heads / unknown / unavailable / invalid:** fail closed with deterministic exits (`11`/`12`/`13`/`14`), no schema mutation, and sanitized remediation. Multi-head databases are never auto-merged.
- **Concurrency:** advisory lock prevents two migration jobs from applying simultaneously; lock timeout returns `16`. No distributed migration scheduler exists.
- **Downgrade:** no automatic destructive downgrade command is exposed by deployment tooling. Historical Alembic downgrade functions are for development/testing only and require review, backup, isolated test and approval if ever used manually.
- **Forward-fix:** preferred when schema changes are not backward-compatible with the previous release; prepare/verify corrective migration on an isolated copy, preflight/apply, then rollout and verify.

## Related documents

- [Controlled launch](controlled-launch.md)
- [Production deployment](production-deployment.md)
- [Production rollback](production-rollback.md)
- [Production backups](production-backups.md)
- [Deployment troubleshooting](deployment-troubleshooting.md)
