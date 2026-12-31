# Production backups and recovery readiness

**Status:** Backup/readiness tooling is integrated with Milestone 7.7/7.8 local/S3-compatible backup infrastructure and validated with synthetic local file systems and mocks. No live object storage, production database, provider snapshot, PITR, upload/delete, retention apply or restore is performed by the repository or CI.

## Scope and safety boundaries

OGNIVAR application backups are logical PostgreSQL dumps created by `pg_dump`/`pg_restore` tooling, optionally encrypted with streaming AES-256-GCM and stored locally or in S3-compatible object storage. They are distinct from provider-managed snapshots/PITR:

- **Application logical backup:** portable/dump-verifiable, encrypted with OGNIVAR backup keys, manifest/ledger/state tracked, useful for isolated restore and verification; it covers what the dump contains at that point in time.
- **Provider snapshot / PITR / DR:** external database-provider capability (for example Neon branch/PITR or managed PostgreSQL snapshots). OGNIVAR does not configure, trigger, verify or claim provider PITR, retention, replication or point-in-time recovery. Operators must document provider RPO/RTO and test restoration separately.

Backup readiness tooling never uploads, deletes, rotates keys, applies retention, restores or touches live storage. It inspects configuration, encryption key completeness, command availability, local storage path metadata, state/ledger files and recovery prerequisites, reporting external reachability as **NOT VERIFIED** rather than success. Use synthetic/local data for rehearsal and record local evidence as `local_rehearsal`; never promote rehearsal results to production acceptance.

## Backup configuration and keys

Configuration is validated by `app.backup_config.load_backup_settings()` and role-aware runtime/secret validation (`backup` role and scheduled-backup `worker` role):

- Storage backend: `local` (`OGNIVAR_BACKUP_DIR`, default local volume `/var/lib/ognivar/backups` in Compose) or `s3` (`OGNIVAR_BACKUP_S3_ENDPOINT`, bucket, region, prefix, credentials; HTTPS endpoint required, optional session token).
- Encryption: `OGNIVAR_BACKUP_ENCRYPTION_KEY` required for production backup operations and any S3 backend; optional `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` for key rotation with distinct key IDs. Keys are independent of `OGNIVAR_MFA_ENCRYPTION_KEY` and must never be reused.
- State/ledger/lock: stored under `OGNIVAR_BACKUP_STATE_DIR` (inside the backup volume by default) to track last attempt/success/failure, encryption key ID, retention audit and schedule lock.
- Scheduling: `OGNIVAR_BACKUP_SCHEDULE_ENABLED` runs inside the worker with a direct backup source URL selected by `OGNIVAR_BACKUP_SOURCE_ENV` (default `DATABASE_URL_UNPOOLED`; a dedicated least-privilege direct URL such as `OGNIVAR_BACKUP_SOURCE_DATABASE_URL` can be named there). It is disabled by default, never reuses pooled runtime URLs, and backup workloads may use either the migration direct URL or another dedicated direct source URL configured through that indirection.
- Required commands: PostgreSQL 17-compatible `pg_dump` and `pg_restore` (configured via `OGNIVAR_PG_DUMP`/`OGNIVAR_PG_RESTORE` when not on `PATH`). The runtime image includes PostgreSQL client tools; version compatibility must be verified in the target.

## Readiness assessment CLI

```bash
# Configuration-only review; no storage/command/path probing beyond safe metadata checks
uv run python -m app.backup_readiness --environment production --config-only --json

# Repository/host readiness review (local path metadata, command availability, state/ledger)
uv run python -m app.backup_readiness --environment production --json
```

Report classifications:

- `READY` / `READY_WITH_WARNINGS` (exit `0`): required configuration/key completeness, local storage path, commands and known state are acceptable; warnings indicate stale success, unreadable status, non-fatal configuration or unverified external reachability.
- `NOT_VERIFIED` (exit `1`): required evidence is external/not checked (for example `--config-only`, S3 reachability, last-known status absent in a fresh environment); not acceptance.
- `BLOCKED` (exit `1`): missing required encryption key/credentials, missing directory/commands, recorded failure state or other mandatory readiness failure.
- Invalid usage returns exit `2`.

Report sections include sanitized configuration/encryption/storage completeness, `backup.pg_dump`/`backup.pg_restore` command checks, local storage path exists/writable status, S3 reachability `NOT_VERIFIED`, last-known state (status, last success/attempt timestamps, consecutive failures, `last_error_code`, staleness) and recovery prerequisite readiness. Secrets, credentials, object URLs and absolute sensitive paths are not emitted.

`app.deployment_preflight --check-backup` / `--mode full-local-staging` incorporates backup readiness; in `config-only` mode external backup checks remain `NOT_VERIFIED` and make the preflight exit `3` rather than silently passing.

## Operational backup procedure

1. **Choose and validate storage:** local volume for single-host rehearsal/small deployments with off-host copy plan, or live-validated encrypted S3-compatible storage. Validate endpoint TLS, bucket policy, retention and access credentials externally. Keep state/ledger volume persistent and backed up/consistent.
2. **Validate key material:** inject current backup encryption key (and previous key during rotation) from the secret store; confirm encryption required and backup key distinct from MFA key. Plan key custody separately from database restore access.
3. **Create:** use `python -m app.backup create` (one-shot; `docker compose --profile backup run --rm backup` in production Compose) or the worker scheduler when deliberately enabled. Use a direct PostgreSQL URL/source env and synthetic timeout bounds. Record backup identifier, timestamp, encryption key ID and storage location (sanitized).
4. **Verify:** run `python -m app.backup verify` against the artifact; verify manifest/checksum/encryption metadata without restoring over any database. Record result.
5. **Rehearse restore:** restore only to a new isolated database with `--confirm-isolated-target` and matching keys, run recovery validation/smoke (`python -m app.backup rehearse` / `restore-drill.sh` in local isolated environments). Never point rehearsal/restore at production. Remember matching MFA key material is required for MFA operations after restore; duplicate external notifications/webhooks after restore point must be reconciled.
6. **Retention:** run dry-run first (`python -m app.backup retention ...`), review protected newest/known-good/key-available artifacts, then apply only with explicit approval in the target storage. Deletions are audited in state records; repository never runs production deletion.
7. **Monitor:** verify backup metrics/alerts (`OgnivarBackupConsecutiveFailures`, `OgnivarBackupStale`, `OgnivarBackupRetentionFailures`, `OgnivarBackupSecurityOrStorageFailures`) are emitted and routed externally. State staleness is not proof of recovery readiness.

## Production acceptance requirements (external)

- [ ] Off-host/durable encrypted storage validated with target credentials, retention/lifecycle and restore access tested.
- [ ] Backup schedule and last successful encrypted backup verified in target; failure/stale alerts routed and acknowledged.
- [ ] Production-scale isolated restore rehearsal with matching backup and MFA keys, measured RPO/RTO and documented data/side-effect reconciliation.
- [ ] Provider PITR/snapshot capability (if used) documented and tested separately; do not label logical backups as PITR.
- [ ] Key rotation/retirement and backup decryption procedures assigned to owners and evidenced.

These remain **NOT VERIFIED** until performed by an authorized operator with target access; see [production acceptance checklist](production-acceptance-checklist.md).
