# Release evidence

**Status:** Evidence schema, generation tooling and conservative evaluation are implemented. Production evidence must be produced by authorized operators against the real target release; repository-generated evidence is local/repository scope only.

## Principles

- Evidence is tied to a specific release identity: `app_version`, immutable `git_revision` (full commit when available), `build_timestamp`, `release_id`, image digest/immutable reference and source/artifact checksums.
- Evidence is sanitized: record setting names/flags, statuses, revisions, method/command summaries, artifact checksums, counts, latencies and safe references. Never record credentials, database URLs, tokens, keys, raw headers, customer data or secret-bearing URLs.
- Local rehearsals use `evidence_scope=local_rehearsal` (or similar local scope) and are downgraded by the launch gate; they never count as production evidence. Production/external scope must be recorded only from actual target-environment checks.
- Evidence expires: the launch gate defaults to a 72-hour maximum age (`--max-age-hours` can tighten/adjust); stale or release-mismatched evidence blocks. Keep timestamps in UTC ISO-8601 with timezone/`Z`.
- Store evidence in an approved restricted location/change record with access control and retention; do not commit secrets or production data to Git.

## Release identity and candidate validation

```bash
# Deterministic sanitized deployment manifest (no secrets/hosts/local absolute paths)
uv run python -m app.deployment_manifest --environment production --role api \
  --image registry.example/ognivar-monitor@sha256:<digest> --json > manifest.json
uv run python -m app.deployment_manifest --validate manifest.json --json
uv run python -m app.deployment_manifest --compare expected.json observed.json --json

# Local candidate validation: source/checksums/labels/role commands/schema/deps/tools
uv run python -m app.release_artifacts --environment production --role api \
  --expected-version <v> --expected-revision <sha> --tested-commit <sha> \
  --artifact manifest.json --output candidate-evidence.json --json
```

`app.release_artifacts` reports `publication_performed=false`, `deployment_performed=false` and `evidence_scope=local_candidate_preparation_only`. It validates Dockerfile build args/labels against truthful metadata, locked production dependencies, required tools, role commands, single repository head and optional artifact checksums; it does not authenticate to registries, build/push images, deploy or run post-deploy checks. Registry scanning, provenance/SBOM, retention and immutable digest handling remain external release pipeline controls.

## Evidence categories and templates

Use `python -m app.launch_readiness --template --environment production --role api` to create the 15-category evidence skeleton. Each category entry includes `status`, `evidence_scope`, `reference` (safe path/ID), `observed_at` and optional release metadata/approval metadata. See [production acceptance checklist](production-acceptance-checklist.md) for the category list and decision rules.

Suggested artifact references by category:

| Category | Safe evidence examples |
|---|---|
| `source_ci` | CI run ID, commit SHA, test/lint/head-check summary, workflow file revision |
| `configuration` | Sanitized runtime config validation summaries per role/environment, inventory/missing report |
| `secrets` | Secret contract validation counts/status, rotation/owner record reference (no values) |
| `release_artifact` | Candidate evidence ID, source/artifact SHA-256 checksums, immutable image digest, label/build-arg verification |
| `database` | Sanitized connectivity/profile/schema/latency preflight report, role/TLS policy reference |
| `migration` | Preflight/apply/post-verify report IDs, current/target revisions, backup reference/decision |
| `runtime` | Container config/inspect summary, smoke report ID, verify-runtime output, readiness/shutdown logs (sanitized) |
| `network` | Ingress/TLS/forwarded-header/firewall allowlist test record (sanitized) |
| `monitoring` | Promtool results, Prometheus target/rule load summary, routing/delivery/ack drill reference |
| `backup` | Backup readiness report, artifact ID/key ID/timestamp (no keys), storage/retention validation reference |
| `recovery` | Isolated restore rehearsal report, RPO/RTO/checks/limitations reference |
| `security` | Focused review/test report, secret/dependency scan outputs (no credentials) |
| `rollback` | Compatibility assessment, isolated rollback rehearsal report (exact image/revision pair), owner/decision record |
| `operator_approval` | `approved_by`, `approved_at`, `approval_reference` (change/ticket ID) |
| `post_deploy_verification` | Post-deploy smoke/verify-runtime/monitoring observation summary, deviations and operator closure |

## Evaluation and record retention

```bash
uv run python -m app.launch_readiness --evidence evidence.json --environment production --role api \
  --expected-version <v> --expected-revision <sha> --expected-release-id <id> --json
```

- Unknown/missing statuses become `NOT_VERIFIED`; unknown scope does not count as production evidence; local rehearsal is downgraded.
- Mandatory FAIL, stale evidence or release mismatch blocks (`exit 1`). Missing external categories prevent `PRODUCTION_ACCEPTANCE_PENDING` (`exit 10`/`20`). All 15 PASS with production evidence yields `PRODUCTION_ACCEPTANCE_PENDING` (`exit 30`) and still requires separate operator acceptance (`production_ready=false`).
- Safe references are validated; secret-looking values or URLs with query/tokens are redacted and approval metadata with unsafe content is rejected. Never place secrets in evidence fields—redaction is defense in depth, not permission to include sensitive data.
- Retain sanitized evidence with the change/release record according to organizational policy; retain immutable artifacts/checksums/approval references for audit and rollback decisions.

## Isolated rehearsal evidence limits

Milestone 8.0 local rehearsals (Scenarios A–H) use local Docker, disposable PostgreSQL 17, synthetic credentials/records/storage and local monitoring. They demonstrate tooling/contracts and failure handling only; they do not prove production performance, HA, external network/TLS/DNS, registry scanning/provenance, secret-manager integration, provider PITR, alert delivery/acknowledgement, customer-data recovery or production acceptance. Record exact commands, versions, durations, results and limitations; never fabricate production evidence.

### Milestone 8.0 local rehearsal record (2026-12-30, pre-commit)

**Evidence status:** This is **pre-commit** local rehearsal evidence. The image was built from the M8.0 working tree on base revision `a25bb7c717d5d5e049ae12308e563ace71baaf09` before the final M8.0 commit `37c7447b30d52c862550234da42807eb7555d147`; it must not be read as verifying that final commit. Post-commit rehearsal is **PENDING** until an authorized operator rebuilds/re-runs the scenarios against the final commit and records the result. Corrected M8.0 CI evidence for `37c7447` is recorded in [../verification.md](../verification.md).

**Scope and versions:** all results are `local_rehearsal` scope, not production evidence. Local tools: Docker 29.8.2, Docker Compose v5.6.0, Python 3.12.16, PostgreSQL 17.12 server/client, FastAPI 0.169.1, SQLAlchemy 2.1.10, psycopg 3.3.11, httpx 0.29.0, pytest 9.2.0, Prometheus/promtool v3.2.1, single Alembic head `0022_mfa_lifecycle_maintenance`. Disposable infrastructure: isolated network `ognivar-m8-net`, PostgreSQL container `ognivar-m8-pg` published only on loopback `127.0.0.1:55432`, synthetic database/credentials/backup key, and local rehearsal image `ognivar-monitor:milestone-8-0-rehearsal` (`sha256:f150822c85e5735b232c0f12f7f90d44c689b5c73f1f310802201855bf62cdb4`). The image was built from the M8.0 working tree on base revision `a25bb7c717d5d5e049ae12308e563ace71baaf09` with synthetic release identity `0.3.0` / `rehearsal-a25bb7c` / build timestamp `2026-12-30T14:17:10Z`; final commit/CI evidence must be generated after commit. No cloud infrastructure, registry push, external database, customer data, production secret, DNS, alert or destructive recovery was touched.

- **Scenario A — fresh provisioning and controlled start:** fresh `ognivar_rehearsal` database: read-only migrations preflight exit 10 (`fresh_database`, head `0022_mfa_lifecycle_maintenance`); controlled apply exit 0 (~10s); post-apply preflight exit 0 (`current`); read-only database preflight exit 0 (`valid=true`, `mutations_performed=false`, connection PASS 417.2ms, schema current). Production Compose topology started with immutable local image and synthetic env file (~13s): migration completed before API/worker; API `/health`, `/ready`, `/status` returned 200 with expected release identity/environment/schema; default synthetic bootstrap key returned 201 once and disabled bootstrap returned 403. Extended smoke passed all 7 checks (including authenticated API and metrics auth; `/api/v1/services` list-response handling was fixed and covered by regression test); host `/metrics` returned 403. Containers ran as `appuser` UID/GID 10001 with read-only rootfs, `/tmp` tmpfs, `init`, `cap_drop: ALL`, `no-new-privileges`; only API loopback port was published; worker had no published ports. Stop took ~3s; API exit 143 (SIGTERM) and worker exit 0, neither OOM-killed.
- **Scenario B — database dependency failure:** synthetic database URL targeting unreachable port 5999: migrations preflight and apply exited 13 (`connection_failed`); database preflight exited 13 (`valid=false`, connection FAIL, `mutations_performed=false`); deployment preflight exited 1 (`FAIL`, `fully_verified=false`, `mutations_performed=false`); API container failed startup with exit 3 without exposing credentials.
- **Scenario C — release identity and runtime verification:** expected vs mismatched manifest comparison exited 1 with differences `git_revision` and `release_id`; `verify-runtime` matched exit 0 (`verified=true`), mismatched exit 1 (`verified=false`, `mismatched_fields=[git_revision, release_id]`); smoke against mismatched runtime identity exited 1 with required `diagnostics` failure.
- **Scenario D — invalid production configuration:** synthetic bad env (TLS disabled, placeholder DB password, DEBUG logging, bootstrap enabled without key, placeholder webhook key, schema compatibility disabled): `runtime_config` exited 1 with `database_tls_required`, `placeholder_secret`, `debug_logging_in_production`, `bootstrap_key_missing`, `schema_check_disabled`; `secret_contract` exited 1; config-only deployment preflight exited 1 (`FAIL`); API startup exited 3; outputs/logs contained no secret values.
- **Scenario E — concurrent migration execution:** fresh `ognivar_concurrency` database; two concurrent migration containers both exited 0 in ~14s: one applied (`applied=true`), one observed current after lock (`applied=false`); final revision `0022_mfa_lifecycle_maintenance` with one `alembic_version` row and 44 public tables.
- **Scenario F — backup and restore rehearsal:** production Compose backup service created encrypted synthetic backup `ognivar-backup-20261230T145153Z-9a2447f14782.dump` (149664 bytes, SHA-256 `d35ff2a1a7c1e57cacf5e1ae1dd193403423f8336c92cc21be9e6bc10bb75458`, key ID `6b015e031dbf4601`, PG 17.12) exit 0 (~17s); `backup verify` valid (`valid=true`); wrong-key verify exited 2 (`backup_encryption_key_unavailable`, `archive_not_checked`). `backup_readiness` exited 1 `NOT_VERIFIED` with all configuration/storage/tool checks PASS and only `backup.last_known_status` NOT_VERIFIED because no scheduler state file existed; not promoted. Restore to new isolated `ognivar_restore_rehearsal` exited 0 (JSON total 10.16s), validation/schema match valid. A synthetic marker table/row was then inserted, second encrypted backup `ognivar-backup-20261230T145559Z-ad5f20f70e85.dump` (150628 bytes, SHA-256 `f22ddd834d2303ae1dabbec9d5b2c1bad38d0d5ce1561184492a4a27606ee2ce`) created, and restore to `ognivar_restore_marker` exited 0 (JSON total 9.70s) with counts organizations=1/api_keys=1/audit_events=1 and marker row `m8-rehearsal-synthetic` verified; `production_recovery_verified=false`.
- **Scenario G — rollback compatibility rehearsal:** previous image `ognivar-monitor:ci` (`sha256:87d5365a81e4c138512d6081fd2e6160b5e93949f71811126e859b94c6566f11`, no OCI release labels, lacks `/status`) run against `ognivar_restore_marker`: `/health` 200, `/ready` 200, `/api/v1/services` unauthenticated 401, `/status` 404 as expected; stop exit 143 no OOM; DB revision/tables/marker/counts unchanged. Current rehearsal image started against the same DB: `/health`/`/ready`/`/status` 200 with expected release/schema, required smoke and optional `metrics_protection`/authenticated API passed (optional authenticated-metrics returned 403 due loopback-published source not in metrics allowlist; not promoted); stop exit 143 no OOM; DB unchanged. See [production rollback](production-rollback.md#isolated-rehearsal-report) for pair details/limits.
- **Scenario H — launch readiness gate:** actual `app.launch_readiness` CLI on synthetic fixtures: all 15 production-scope PASS fixtures -> `PRODUCTION_ACCEPTANCE_PENDING` exit 30 with `production_ready=false` and `production_acceptance_granted=false` (synthetic fixtures test gate logic only, not production acceptance); local-scope fixtures -> `READY_FOR_REHEARSAL` exit 10 with 15 categories downgraded; missing all categories -> `BLOCKED` exit 1; one `FAIL` -> `BLOCKED` exit 1; stale (>72h) -> `BLOCKED` exit 1 (`evidence.timestamp`, categories stale); release mismatch -> `BLOCKED` exit 1 (`evidence.release` `git_revision`); one local-scope category inside production evidence -> `READY_FOR_OPERATOR_REVIEW` exit 20 with that category downgraded. `PRODUCTION_READY` was never emitted.

**Additional local checks/limitations:** Ruff lint/format, full local test suite, production contract/docs assertions, local/Neon/production Compose validation, `promtool` config/rules/unit tests (4 groups/25 rules), local image build/labels/healthcheck/smoke checks are recorded in the verification matrix in [../verification.md](../verification.md). They do not replace target production checks: registry scanning/provenance/retention, managed DB roles/TLS/limits, external secret manager, DNS/TLS ingress/firewall/egress, off-host S3/PITR, production-scale recovery, Prometheus/Alertmanager routing/delivery/acknowledgement, load/HA testing and explicit operator acceptance remain **NOT VERIFIED** until an authorized operator records target evidence. Post-commit rehearsal remains **PENDING**.
