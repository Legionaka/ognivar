# Production deployment

**Status:** Deployment sequence and tooling are implemented and locally rehearsable. The repository does not deploy to production, does not publish images, and does not include a production inventory.

## Supported deployment patterns

The repository supports these patterns as building blocks; infrastructure provisioning and network policy remain operator responsibilities:

1. **Single-host Docker Compose with external secrets:** `docker-compose.yml` or `docker-compose.neon.yml` on a hardened host. API binds to host loopback by default; put a reverse proxy in front of it. PostgreSQL is not published by default in local Compose; Neon Compose has no local database.
2. **Managed PostgreSQL:** provide a direct migration URL only to the migration job and a pooled/runtime URL to API/worker, with TLS and least-privilege roles. The local Compose `db` service is for development and rehearsal only.
3. **Neon:** `docker-compose.neon.yml` uses the pooled runtime URL for API/worker and the direct URL only for the migration container. Set `.env.neon` from `.env.neon.example`, replace all placeholders and inject secrets externally.
4. **Separated API and worker:** run API replicas behind a proxy/LB and at least one worker process; both start only after the migration job completes successfully. Workers have no public listener and optional worker metrics port should stay private.
5. **Dedicated migration job:** run `python -m app.migrations preflight` then `python -m app.migrations apply` once per release under a PostgreSQL advisory lock. Compose `migrate` uses this controlled command; no API replica runs migrations or creates tables implicitly.
6. **External secret injection:** inject environment variables from the hosting secret store at deploy time. The repository consumes environment variables only; it has no vendor secret-manager integration and never logs secret values.
7. **External backups/object storage:** local volume or S3-compatible storage per [disaster recovery](../disaster-recovery.md). Configure backup encryption keys separately from MFA keys.
8. **Reverse proxy / load balancer:** terminate TLS, overwrite forwarded headers, restrict `/metrics`, preserve raw webhook bodies and use `/health` for liveness and `/ready` for readiness. Health checks are not a substitute for ingress controls.

## Release sequence

Use an immutable image digest or tag built from the exact reviewed commit. Record every command result as release evidence; do not treat a green CI run as deployment approval.

1. **Release preparation:** confirm CI is green on the exact commit; review diff, migration status and release notes; record `python -m app.release_tooling manifest`.
2. **Build image candidate (authorized environment only):** `python -m app.release_tooling build-image --tag <registry>/ognivar:<version>-<sha>` or CI build. This builds locally; it does not push. Verify labels/build args contain the expected revision.
3. **Validate configuration per role:** run `python -m app.runtime_config --role <role> --environment production --summary --json` for `api`, `worker`, `migration`, `backup` and `operations` using the target environment's injected values (redacted output only).
4. **Backup decision and execution:** take/verify a provider snapshot or `python -m app.backup create` before any migration; confirm the backup artifact is verified and stored off-host. Skip only if preflight proves no migration is pending for a non-schema change, and record that decision.
5. **Migration preflight (read-only):** `python -m app.migrations preflight --json`. Exit `0` = current; `10` = upgrade required; `11` multiple heads; `12` unknown/unversioned; `13` connection failure; `14` configuration error. Inspect current/head revisions.
6. **Migration execution:** when preflight reports upgrade required, run `python -m app.migrations apply --lock-timeout-seconds 30 --json` once from the dedicated migration job/operator. It re-preflights under a PostgreSQL advisory lock, applies to `head`, verifies current, and never downgrades. Exit `16` lock timeout, `17` migration failure, `18` post-verify failure. Do not start API/worker on incompatible schema. Offline SQL generation (`python -m app.migrations offline`) requires a PostgreSQL migration URL (not SQLite), because the migration history uses PostgreSQL-specific and Alembic batch operations.
7. **API rollout:** start/replace API instances only after migration completion. Confirm `/health` returns 200 and `/ready` returns 200 on every instance; inspect sanitized JSON logs for `api.startup.completed` with release metadata.
8. **Readiness verification:** verify `/status` shows ready lifecycle, database ok and schema current (or explicitly `not_checked` only where schema checking is disabled outside production). Run `python -m app.release_tooling verify-runtime --base-url <origin> --expected-revision <sha> --expected-release-id <id> --json`.
9. **Worker rollout:** start/replace workers after schema compatibility is confirmed. Confirm `worker.startup.completed` log, worker metrics `ognivar_worker_ready 1`, and fresh successful cycles. Do not start workers before migrations because they process durable queues against the expected schema.
10. **Smoke checks:** `python -m app.smoke --base-url <explicit-origin> --check-metrics --json` (loopback development requires `--allow-local-http`). Required failures exit nonzero; optional skipped checks are explicitly reported. Smoke is non-mutating.
11. **Monitoring verification:** confirm Prometheus scrapes API/worker targets, new lifecycle/startup/schema/readiness rules load, and alerts route to an owned destination. Alert delivery is external and not proven by this repository.
12. **Rollback / forward-fix decision:** if readiness, errors or smoke fail, stop rollout and follow [rollback and forward recovery](rollback-and-forward-recovery.md). Prefer rollback only when the previous image is compatible with the current schema; otherwise use forward-fix or isolated backup restore.
13. **Release closure:** record image digest, release manifest, configuration validation results, backup reference, migration preflight/apply result, smoke report, runtime verification and operator. Update production-readiness gates.

## Compose and container behavior

- Images run as non-root UID 10001, install locked runtime dependencies, include PostgreSQL client tools for backup/restore, and use exec-form commands with `STOPSIGNAL SIGTERM`.
- Compose API/worker/migrate services use `init: true`, read-only root filesystems with `/tmp` tmpfs, dropped capabilities, `no-new-privileges`, loopback-only API publication and 45s/120s stop grace periods aligned with shutdown behavior.
- `depends_on: service_completed_successfully` on `migrate` controls startup order only; application readiness still verifies database/schema compatibility. Worker does not depend on API health.
- Compose files are deployment building blocks, not a complete hardened production perimeter. Off-host backups, secret injection, TLS ingress, private networks, monitoring and host patching remain external.

## Failure matrix

| Failure | Detection | Safe response |
|---|---|---|
| Configuration invalid | `runtime_config` exit 1; `api.startup.failed`/`worker.startup.failed` with `configuration_invalid` | Fix injected settings; do not bypass validation or disable schema checks in production. |
| Migration preflight upgrade required | exit 10 | Take/verify backup, execute controlled `migrations apply`, then start workloads. |
| Multiple/unknown/unversioned revision | exit 11/12; API startup `schema_*` failure; `/ready` 503 | Stop rollout; inspect database history/manual recovery; never run uncontrolled upgrades or downgrades. |
| Database unreachable/TLS failure | preflight exit 13; API/worker startup `database_unavailable`; `/ready` 503 | Restore network/TLS/credentials; liveness `/health` stays 200. |
| Migration lock timeout | exit 16 | Check another migration job/operator running; do not run concurrent upgrades. |
| Migration failed/post-verify failed | exit 17/18 | Stop rollout; inspect sanitized logs; forward-fix or restore backup to isolated database per recovery plan. |
| Schema incompatible at runtime | `/ready` 503; `OgnivarApiSchemaIncompatible`/readiness alerts | Complete compatible migration or roll back application only if documented compatible. |
| Worker startup/dependency failure | container restart/exit; `worker.startup.failed` log; metrics target missing/not-ready alerts | Fix configuration/connectivity before restarting; queued work remains durable. |
| Smoke required failure | smoke exit 1; report indicates failing check | Remove instance from ingress; investigate readiness/diagnostics/auth; do not use `--insecure`. |
| Shutdown drain timeout | `api.shutdown.completed` status `drain_timeout`; process exits after grace | Inspect long requests; increase grace/Compose stop grace only with operational review. |

## Related documents

- [Production configuration](production-configuration.md)
- [Release management](release-management.md)
- [Rollback and forward recovery](rollback-and-forward-recovery.md)
- [Deployment troubleshooting](deployment-troubleshooting.md)
- [Release acceptance checklist](release-acceptance-checklist.md)
- [Disaster recovery](../disaster-recovery.md)
