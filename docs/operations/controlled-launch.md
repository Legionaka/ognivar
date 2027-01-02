# Controlled production launch

**Status:** Launch runbook and conservative readiness gate only. The repository never deploys to production, creates infrastructure, publishes images, applies migrations against external databases, triggers production alerts or grants production acceptance automatically.

## Launch principles

- Use an immutable image digest built from the tested commit with truthful release metadata/labels and locked production dependencies.
- Run each role with separately validated environment configuration and least-privilege secrets; staging and production stay isolated from development/test.
- Take/verify a backup or record an explicit no-schema-change decision before migrations. `app.migrations apply` is the only controlled schema execution path; API/worker never run migrations at startup.
- Deploy API only after migration success and schema compatibility; deploy worker after schema/API readiness. Verify runtime release identity, smoke, monitoring observation and evidence.
- The launch readiness gate is conservative: missing/external evidence stays `NOT_VERIFIED`, warnings are never promoted to PASS, stale/mismatched-release evidence blocks, local rehearsal cannot count as production evidence, and operator approval is recorded separately. The gate never emits `PRODUCTION_READY`.

## Preconditions

1. CI is green on the exact commit; review diff, migration status and known limitations.
2. Target environment has isolated PostgreSQL/Neon database, least-privilege credentials/direct migration URL, TLS/CA trust, encrypted off-host backup storage, TLS ingress, private metrics scraping and external monitoring/alerts routing.
3. Secrets are injected from the approved secret store; ownership for rotation/recovery/rollback is assigned.
4. Release candidate validated locally: `python -m app.release_artifacts --environment production --role api --expected-version <v> --expected-revision <sha> --tested-commit <sha> --json` and deployment manifest built/compared (`python -m app.deployment_manifest --json`).
5. Staging/rehearsal completed on the same image/config class with synthetic data, including migration, smoke, backup/restore rehearsal and rollback compatibility assessment.

## Launch sequence

1. **Inventory and configuration validation (read-only):**
   ```bash
   uv run python -m app.environment_inventory --role api --environment production --summary --json
   uv run python -m app.runtime_config --role api --environment production --summary --json
   uv run python -m app.secret_contract --role api --environment production --json
   uv run python -m app.deployment_preflight --role api --environment production --mode config-only --json
   ```
   Repeat role validation for `worker`, `migration`, `backup` and `operations` as applicable. Config-only preflight reports external DB/schema/backup checks as `NOT_VERIFIED` (exit `3`); it never silently passes.

2. **Release/candidate verification (local; no publish/deploy):**
   ```bash
   uv run python -m app.deployment_manifest --environment production --role api --json
   uv run python -m app.deployment_preflight --role api --environment production --mode config-only \
     --manifest manifest.json --image registry.example/ognivar-monitor@sha256:<digest> \
     --expected-version <v> --expected-revision <sha> --expected-release-id <id> --json
   ```
   Publication to a registry, registry authentication, deployment and post-deploy actions are separate authorized operator steps. The repository does not push images or deploy workloads.

3. **Backup decision:** confirm current schema and whether any migration is pending. If pending or uncertain, take/verify a backup off-host and record its identifier/key ID/timestamp; if no schema change is pending, record the explicit decision and evidence. See [production database](production-database.md) and [production backups](production-backups.md).

4. **Read-only migration preflight:** run with the direct migration URL:
   ```bash
   uv run python -m app.migrations preflight --json
   ```
   Review current revision, single repository head (`0023_browser_onboarding`; `0022_mfa_lifecycle_maintenance` was the M8.0 head), classification and exit code (`0` current, `10` upgrade required, `11` multiple heads, `12` unknown, `13` connection failure, `14` invalid config). Stop on `11`/`12`/`13`/`14` or unexpected revisions.

5. **Controlled migration execution (authorized operator only):** when upgrade required, run once from the dedicated migration job with approval:
   ```bash
   uv run python -m app.migrations apply --lock-timeout-seconds 30 --json
   ```
   It acquires the PostgreSQL advisory lock, rechecks state, applies to head, post-verifies revision and never downgrades. Stop on exit `16` lock timeout, `17` failure or `18` post-verify failure; follow [production rollback](production-rollback.md) (forward-fix default) rather than starting incompatible workloads.

6. **Deploy API:** start the new immutable image API role (`python -m app.migrations` migration already completed; production Compose `api` depends on `service_completed_successfully`). Verify each instance `/health` = 200 and `/ready` = 200, schema compatible/current, sanitized startup logs and release identity. Do not route traffic to failing instances.

7. **Deploy worker:** start/replace the dedicated worker role after schema compatibility is confirmed (`worker` also depends on migration completion in Compose). Verify startup logs, worker ready/healthy metric, fresh cycles and no duplicate/concurrent migration/scheduler assumptions. Worker replicas: keep a single active scheduler/backup worker per state/lock scope; there is no distributed scheduling or leader election, so do not scale scheduler workers across unsynchronized volumes. API replicas may scale behind ingress/LB only after external session/rate-limit/DB-pool budgets are sized; Compose topology is not HA.

8. **Runtime release verification:**
   ```bash
   uv run python -m app.release_tooling verify-runtime --base-url https://monitor.example.test \
     --expected-revision <sha> --expected-release-id <id> --json
   ```
   Confirm `/status` release fields, environment, lifecycle `ready`, database/schema components.

9. **Non-mutating smoke:** explicit target, TLS verification enforced, no redirects, bounded timeouts:
   ```bash
   uv run python -m app.smoke --base-url https://monitor.example.test \
     --expected-version <v> --expected-revision <sha> --expected-release-id <id> \
     --expected-environment production --check-metrics \
     --metrics-token-env OGNIVAR_METRICS_TOKEN --json
   ```
   Required checks include `/health`, `/ready`, `/status`, release/environment identity, database/schema compatibility, auth boundary and metrics auth boundary. Authenticated API/metrics checks are explicitly enabled with synthetic/approved target credentials read from env vars and never printed. Do not use `--allow-local-http` or insecure options for production. Optional skipped checks remain explicit; required failures exit nonzero and stop launch.

10. **Monitoring observation:** confirm Prometheus scrapes API/worker over private networking with token auth, alert rules loaded (4 groups/25 rules), no unexpected firing alerts, logs/metrics sanitized, and alert routing/delivery/acknowledgement tested externally. See [production monitoring](production-monitoring.md).

11. **Evidence capture and launch gate:** record sanitized evidence per category using [release evidence](release-evidence.md) and [production acceptance checklist](production-acceptance-checklist.md), then evaluate:
    ```bash
    uv run python -m app.launch_readiness --template --environment production --role api > evidence.json
    # Fill verified evidence references/timestamps/release (never secrets), then:
    uv run python -m app.launch_readiness --evidence evidence.json --environment production --role api \
      --expected-version <v> --expected-revision <sha> --expected-release-id <id> --json
    ```
    Decisions/exits: `BLOCKED` (`1`), `READY_FOR_REHEARSAL` (`10`), `READY_FOR_OPERATOR_REVIEW` (`20`), `PRODUCTION_ACCEPTANCE_PENDING` (`30`). All 15 categories PASS still yields `PRODUCTION_ACCEPTANCE_PENDING` with `production_ready=false` and `production_acceptance_granted=false`; explicit external operator acceptance/change record is separate. Unknown/unsupported evidence remains `NOT_VERIFIED`; stale (>72h default) or release-mismatched evidence blocks; warnings are not promoted. Local rehearsal scope is downgraded and never counts as production evidence.

## Abort and rollback conditions

Stop rollout and follow [production rollback](production-rollback.md) if configuration/secret validation fails, migration preflight is unknown/multi-head/connection-failing, migration lock/failure/post-verify fails, `/ready` or schema compatibility fails, release identity/environment mismatches, smoke required checks fail, auth/MFA/tenant isolation regresses, monitoring shows critical readiness/error alerts, or evidence is stale/mismatched/unverifiable. Prefer forward-fix where previous schema compatibility is unproven; do not run destructive downgrade or production restore from rehearsal tooling.

## External dependencies (must be verified by operators)

Registry build/publish/scanning/provenance and immutable digest retention; deployed image digests; managed PostgreSQL/Neon roles/TLS/limits; secret store injection/rotation/audit; DNS/TLS/ingress/forwarded headers/rate limits/egress firewall; off-host backup/S3/PITR; central logging/Prometheus/Alertmanager routing/delivery/acknowledgement; capacity/performance/load; approved change record and on-call readiness. Until recorded with target evidence, these remain **NOT VERIFIED** and production launch acceptance remains pending.
