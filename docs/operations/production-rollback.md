# Production rollback and forward recovery

**Status:** Recovery policy, tooling and isolated rehearsal evidence only. Automatic destructive rollback/downgrade is intentionally not implemented. Production rollback, data restore and provider DR remain authorized operator actions not performed by this repository.

## Policy: default to forward-fix

- **Default:** forward-fix (fix forward with a compatible application/config change or reviewed corrective migration).
- **Application/worker rollback:** only when a retained immutable image is demonstrably compatible with the current database schema, data and configuration/keys; roll API and worker consistently.
- **Configuration rollback:** revert environment/secret versions through the external secret store with controlled restart only when compatible with encrypted data and current schema.
- **Database downgrade:** not automated and not a routine rollback. Never run `alembic downgrade` automatically; historical downgrade functions are for development/testing only.
- **Backup restore / disaster recovery:** only for corruption, destructive failure or unacceptable recovery point, targeting a new isolated database first; never routine rollback and never against production from rehearsal tooling.
- **MFA/security boundary:** rolling back to pre-MFA code while MFA-enabled users exist bypasses MFA enforcement; do not use old code as an MFA bypass. Keep current/previous encryption key material compatible with stored envelopes and backups.

No destructive recovery, production restore, downgrade, DNS switch or alert is triggered by repository code or CI.

## Recovery option matrix

| Option | Preconditions | Data/compatibility risks | Approval / owner | Verification / abort | Evidence |
|---|---|---|---|---|---|
| **Application/worker rollback** | Previous immutable digest retained and matches release manifest; schema/current revision compatible with previous code; config/secrets/key ring compatible; queue/lease/backup-state compatible; worker/API rolled together. | Old code may not know new tables/columns/semantics or new security controls (MFA); old image may lack `/status`/newer diagnostics. No schema change. | Release owner + operator approval; rollback decision documented. | Verify `/health`/`/ready`/`/status` (or release-appropriate diagnostics), smoke/verify-runtime, logs/metrics; abort if schema/readiness/auth fails and switch to forward-fix/isolated recovery. | Before/after digest, revision pair, compatibility note, commands/results/timestamps, operator. |
| **Config rollback** | Previous env values/secret versions available; compatible with current schema/data encryption keys; no placeholder values. | Wrong/old DB URL or keys can break auth/decryption/backup decrypt; controlled restart required. | Operator + security/secret owner when keys affected. | Role validation, `/ready`, startup logs, smoke; abort on configuration/decryption failure. | Sanitized config diff/flags, key IDs (never values), approver, results. |
| **Database forward-fix** | Corrective migration reviewed; expected current/target revisions; backup decision/backup; isolated test/restore rehearsal. | Schema/data rewrite can be destructive if flawed; prefer backward-compatible migrations and phased rollout. | Migration + release owner approval; backup reference. | Preflight, advisory-locked apply, post-verify revision, API then worker rollout, smoke; abort on lock/failure/post-verify mismatch. | Migration IDs, preflight/apply exits, revisions, backup ref, smoke results. |
| **Database downgrade** | Explicitly documented, tested data-preserving downgrade for exact migration pair; backup; isolated rehearsal. | High: may drop/transform data, disable constraints/enforcement or MFA; no automatic tooling. | Explicit change approval with data-risk acceptance; DBA/operator. | Isolated rehearsal and post-downgrade data checks; abort on data loss/unexpected state. | Reviewed downgrade revision pair, backup, rehearsal/approval record. |
| **Backup restore / DR** | Verified encrypted backup/artifact, matching backup/MFA keys, isolated target confirmed, storage/access and RPO/RTO accepted; provider PITR separate. | Data loss after recovery point; repeated external webhook/email/queue side effects; tenant/credential reconciliation; losing MFA key material causes MFA 503. | Incident/recovery owner + operator authorization. | Restore only isolated first, verify manifest/checksums, schema/MFA/worker/API recovery smoke, reconcile side effects before promotion; abort on verification mismatch. | Backup ID/key ID/timestamp, restore target scope, verification/smoke, RPO/RTO, approvals, deviations. |

## Application/worker rollback procedure

1. **Stop rollout and preserve evidence:** halt new instance replacement, record current image digests/release manifest, `/status`, smoke, logs, metrics and failing symptoms (sanitized).
2. **Confirm rollback compatibility:** compare current Alembic revision and every migration between previous/current releases; verify previous code tolerates current schema/data and security controls; confirm config/secret/key ring compatibility (MFA, identity/HMAC, webhook/GitHub signing, backup keys); confirm worker queue/lease/backup state compatibility.
3. **Choose rollback vs forward-fix:** if any compatibility/security property is unproven, choose forward-fix or isolated restore. Never roll back across an unproven schema/security boundary.
4. **Roll back consistently:** route traffic/stop instances as appropriate, run the previous retained immutable image with compatible config/secrets, roll API and worker together (workers must not process against incompatible schema assumptions), and ensure migration container is not rerun with older code unintentionally.
5. **Verify:** `/health`, `/ready`; `/status` if supported by that release (older images may not expose it—do not force newer diagnostics); `python -m app.smoke ...` using tooling aligned to the release; `python -m app.release_tooling verify-runtime ...` when `/status` contract exists; logs/metrics; auth/tenant/MFA smoke as applicable. Confirm data/schema unchanged.
6. **Abort/forward-fix triggers:** readiness/schema failure, MFA/auth breakage, data mismatch, worker failures, inability to prove compatibility. Escalate to forward-fix or isolated recovery; do not improvise destructive downgrade.
7. **Close:** record decision, owner, revision pair, commands/results, timestamps and follow-up. Keep old credentials/images until stability is confirmed, then retire per policy.

## Configuration rollback notes

- Revert env variables and secret versions through the external secret provider, then restart affected roles in a controlled order. Validate with `runtime_config`, `secret_contract`, `deployment_preflight` (config-only) and `/ready`/smoke.
- Do not revert to placeholder/development values or disable schema checks/TLS to "make it work". Keep key IDs current/previous so encrypted MFA secrets and backups remain decryptable.
- Production Compose should be re-rendered from the approved env file and immutable image digest; record sanitized before/after configuration flags and approver.

## Database downgrade and forward-fix guidance

- `app.migrations apply` has no downgrade command and refuses concurrent/multi-head/unknown upgrades. It applies to head under a PostgreSQL advisory lock and post-verifies the exact revision.
- Prefer forward-fix: prepare a corrective migration/release, validate on an isolated copy with synthetic/sanitized data and backup, run preflight/backup/approval, apply under lock, then roll API/worker and verify. Record expected current/target revisions and why rollback was unsafe.
- If a downgrade is ever unavoidable, require review of the exact migration pair, backup, isolated rehearsal, data-risk acceptance and explicit operator approval; never use downgrade to bypass MFA or as an automatic deployment step.

## Backup restore is not routine rollback

Follow [production backups](production-backups.md) and [disaster recovery](../disaster-recovery.md). Restore only to a new isolated target with `--confirm-isolated-target`, matching backup/MFA keys and separate storage; verify manifest/encryption/checksums, run recovery validation/smoke, reconcile queued/external side effects and tenant credentials, then obtain authorization before any production promotion. Rehearsal tooling must never target production.

## Isolated rehearsal report

### Milestone 7.9 local rehearsal

The Milestone 7.9 local rehearsal started the previous `origin/main` image against a fresh isolated PostgreSQL 17 database migrated to `0022_mfa_lifecycle_maintenance` with synthetic records: `/health` and `/ready` returned 200, API-key/session authentication and tenant-scoped service access worked, a bounded worker one-shot cycle exited successfully, and synthetic data/schema revision remained intact. Previous images may not expose `/status` (404), so newer smoke/verify-runtime diagnostics must not be forced against them. Milestone 8.0 adds no schema migration, so this pair is representative only for the tested previous/current compatibility and not for older schema-changing releases, production timing, customer data, provider DR or external side effects.

### Milestone 8.0 local rollback rehearsal (2026-12-30, pre-commit synthetic evidence only)

**Evidence status:** This is **pre-commit** local rehearsal evidence performed against base revision `a25bb7c717d5d5e049ae12308e563ace71baaf09` before the final M8.0 commit `37c7447b30d52c862550234da42807eb7555d147`. It must not be read as verifying that final commit. Post-commit rehearsal is **PENDING** until the final image/revision pair is rebuilt and the scenarios are re-run and recorded. Corrected M8.0 CI evidence for `37c7447` is in [../verification.md](../verification.md).

- **Image/revision pair:** previous local CI image `ognivar-monitor:ci` (`sha256:87d5365a81e4c138512d6081fd2e6160b5e93949f71811126e859b94c6566f11`, built 2026-12-29T18:15:59Z, `appuser` UID/GID 10001, no OCI release labels, lacks `/status`, `app.release`, `app.smoke` and `app.migrations`; revision metadata unavailable). Current local rehearsal image `ognivar-monitor:milestone-8-0-rehearsal` (`sha256:f150822c85e5735b232c0f12f7f90d44c689b5c73f1f310802201855bf62cdb4`, labels version `0.3.0`, revision `a25bb7c717d5d5e049ae12308e563ace71baaf09`, build timestamp `2026-12-30T14:17:10Z`, release ID `rehearsal-a25bb7c`; built locally from the Milestone 8.0 working tree on base `a25bb7c` before the M8.0 commit, so this is pre-commit evidence and final committed/CI release evidence must be regenerated).
- **Disposable database:** isolated PostgreSQL 17.12 database `ognivar_restore_marker`, restored from a synthetic encrypted backup at head `0022_mfa_lifecycle_maintenance` (45 public tables), containing synthetic marker row `m8-rehearsal-synthetic` and counts organizations=1, api_keys=1, audit_events=1. Both images ran on an isolated Docker network with synthetic credentials, `appuser` UID/GID 10001, read-only rootfs, `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges` and `init`; only a loopback port was published.
- **Previous image result:** `/health` 200, `/ready` 200, unauthenticated `/api/v1/services` 401, and `/status` 404 as expected for that older image (no `/status` endpoint). No migration command or downgrade was run with the old image. After stop (`SIGTERM`, exit 143, no OOM), Alembic revision remained `0022_mfa_lifecycle_maintenance`, table count remained 45, the synthetic marker row and all counts were unchanged.
- **Current image result against the same database:** `/health` 200, `/ready` 200, `/status` 200 with expected release metadata and schema `current`; required smoke checks (`liveness`, `readiness`, `diagnostics`, `auth_protection`) and optional `metrics_protection` passed; authenticated API check returned 200. The optional authenticated-metrics check returned 403 in this loopback-published synthetic run because the request source address was not in `OGNIVAR_METRICS_ALLOWED_HOSTS` (host allowlist is intended for the internal scraper source; this check was not promoted). Stop was `SIGTERM`, exit 143, no OOM; revision, table count, marker row and counts remained unchanged.
- **Limits/decision:** this pre-commit rehearsal validates only the tested image pair against a synthetic head-0022 database and proves no automatic downgrade/destructive restore was performed. It does not prove compatibility with older schema-changing releases, production RPO/RTO/timing, customer data, MFA/tenant data recovery, provider DR or external side effects, and it does not verify final commit `37c7447`. Production rollback remains an authorized operator decision with recorded evidence and forward-fix as default. Post-commit rehearsal is **PENDING**.

See [release evidence](release-evidence.md) for the complete Milestone 8.0 local Scenario A–H record, tools/versions, commands/results and limitations.

## Related documents

- [Controlled launch](controlled-launch.md)
- [Production deployment](production-deployment.md)
- [Production database](production-database.md)
- [Production backups](production-backups.md)
- [Disaster recovery](../disaster-recovery.md)
- [Operations runbook](../operations-runbook.md#rollback)
