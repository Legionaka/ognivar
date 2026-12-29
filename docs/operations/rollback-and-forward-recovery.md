# Rollback and forward recovery

**Status:** Application rollback, database downgrade, forward-fix and backup restore are distinct operations. Only application rollback compatibility review, controlled migration execution/forward-fix workflow and isolated backup restore/rehearsal tooling are exercised in this repository; automatic downgrade is intentionally not implemented.

## Recovery options

| Option | Use when | Requirements / limits |
|---|---|---|
| **Application rollback** | Previous immutable image is available, config/secrets remain compatible, and previous release supports the current database schema and stored data. | Documented compatibility proof for every migration since previous release; workers rolled back consistently; crypto/auth/MFA behavior compatible. Does not change DB schema/data. |
| **Database downgrade** | Only if a migration explicitly documents a tested, data-preserving downgrade and operators approve the change. | Not automated. `app.migrations apply` has no downgrade command. Downgrades may drop/transform data or disable enforcement (for example pre-M7.5 code ignores MFA tables); never use downgrade as routine rollback or MFA bypass. |
| **Forward-fix** | Schema change is not backward-compatible, rollback would be unsafe, or failure is in schema/data migration. | Preferred over unsafe downgrade. Prepare compatible corrective migration/release, verify on isolated copy, preflight/apply, then rollout and smoke. |
| **Backup restore / disaster recovery** | Data corruption, destructive schema/data change, failed migration, or database unavailable with unacceptable recovery point. | Separate DR procedure with data loss, RPO/RTO, external side effects (webhooks/emails/queues), duplicate processing, credential/key matching and tenant impact. Never routine app rollback; never restore over production from rehearsal tooling. |

## Application rollback preflight

Before rolling back an API/worker image:

1. Confirm immutable previous digest is retained and matches recorded release manifest.
2. Compare current Alembic revision and every migration between old/new releases. Confirm old code tolerates current schema and data (no missing columns/tables, no changed semantics it ignores unsafely).
3. Confirm configuration variables/secrets still compatible (including `OGNIVAR_MFA_ENCRYPTION_KEY` key ring, identity token key, webhook/GitHub signing keys and backup encryption keys). Do not reuse old code to bypass MFA enforcement or new security controls.
4. Confirm worker rollback compatibility with queue rows/leases and backup state/ledger; stop/restart workers consistently with API.
5. Confirm `/ready` schema compatibility check succeeds on old image (old image may predate this check; verify manually and via `/status`/logs).
6. Roll back load-balancer routing/instances, verify `/health`, `/ready`, `/status`, smoke, logs and metrics, then record decision and evidence. `/status`, `verify-runtime` and M7.9 smoke diagnostics are newer contracts: a previous image may not expose `/status`; do not require new-release smoke diagnostics against an older image without aligning verification tooling to that release, or prefer forward-fix when the new observability contract is required.

If any step is unproven, choose forward-fix or isolated restore instead.

## Schema compatibility notes

- Alembic head is `0022_mfa_lifecycle_maintenance` (no migration added by Milestone 7.9). `0022` adds only a partial index; `0021` creates MFA tables.
- Rolling back to a pre-M7.5 application while MFA-enabled users exist bypasses MFA enforcement because older code ignores MFA tables and issues password-only sessions. Treat as security-impacting; do not use as MFA bypass.
- Rolling application code back across schema changes is only safe when compatibility is demonstrated for that exact migration pair; this repository does not claim general rolling-upgrade or zero-downtime safety.
- `app.migrations preflight` checks exact head compatibility for the current release. Older images must be validated separately.

## Database downgrade policy

The repository does not expose destructive downgrade automation. Alembic migration files include historical downgrade functions for development/testing, but operators must not run `alembic downgrade` automatically during deployment/rollback. A downgrade is a schema/data change requiring review, backup, isolated test and explicit approval; if data loss is possible, use restore or forward-fix instead.

## Backup restore is not routine rollback

Backup restore targets a new isolated database and has data-loss/external side-effect consequences. Follow [disaster recovery](../disaster-recovery.md) and the guarded CLI (`python -m app.backup rehearse/restore`) with `--confirm-isolated-target`, matching backup/MFA encryption keys and separate storage. Restoring database without matching MFA key material makes MFA operations fail closed with 503. Plan for duplicate external deliveries/queued work after restore (idempotency exists but side effects after the restore point may repeat) and credential/tenant review. A local isolated restore rehearsal proves tooling only, not production recovery.

## What was exercised

Repository tests/rehearsals cover controlled migration apply/forward-fix paths on isolated PostgreSQL, preflight classification, application rollback rehearsal only where schema compatibility is demonstrable, isolated encrypted backup create/verify/restore/rehearsal and no automatic startup migrations. The M7.9 local rehearsal ran the previous `origin/main` image against a fresh isolated database migrated to head `0022_mfa_lifecycle_maintenance` with synthetic records: `/health` and `/ready` returned 200, API key/session authentication and tenant-scoped service access worked, a bounded worker one-shot cycle exited successfully, and synthetic data/schema revision remained intact. The previous image does not expose `/status` (404), so M7.9 smoke/verify-runtime diagnostics cannot be required against that image without matching tooling; M7.9 added no migration, and this does not prove rollback compatibility across older schema-changing releases or a production rollback. Production rollback timing, customer-data restore, provider PITR and external side-effect reconciliation remain production acceptance activities not claimed here.

## Related documents

- [Production deployment](production-deployment.md)
- [Release management](release-management.md)
- [Disaster recovery](../disaster-recovery.md)
- [Operations runbook](../operations-runbook.md#rollback)
