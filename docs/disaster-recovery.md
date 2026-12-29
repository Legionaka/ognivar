# Disaster recovery: backup, restoration and recovery validation

This document is the operator guide for OGNIVAR Monitor production backup infrastructure: pluggable storage, scheduled backups, authenticated encryption, conservative retention, integrity verification, isolated restoration, recovery rehearsals and operational monitoring. It describes repository tooling and procedures; it does not certify any deployed environment or replace provider disaster-recovery features.

## Safety baseline

The tooling and procedures in this repository enforce these boundaries:

- Never restore into, overwrite or run destructive tests against the production database.
- Never use production data, credentials, MFA secrets or user recovery codes for automated tests or rehearsals. Use disposable databases and synthetic credentials only.
- Never print or commit database URLs, passwords, MFA encryption keys, backup encryption keys, S3 credentials, tokens, backup archives, dumps or `.env` files.
- Never disable PostgreSQL TLS verification; `sslmode=disable` is rejected.
- Never expose a public backup or restore API endpoint. Backups are created by the worker scheduler or explicit operator CLI commands only.
- Never restore automatically during API or worker startup. Restore is an explicit operator action; the tool never runs Alembic migrations automatically after a restore.
- Never call an artifact recoverable until it has been verified and actually restored into an isolated target with matching MFA key material. An integrity check alone is not a restore rehearsal.
- Never delete backups automatically without an explicit retention policy and its safety checks. Retention is dry-run by default and requires explicit apply configuration.
- Never store backup encryption keys with the encrypted backup data. Backup encryption keys are separate from MFA encryption keys, application signing keys and database credentials.
- Never claim production readiness from mocked or local tests alone. Live object storage, provider PITR/snapshots, encrypted off-host storage, live Neon project recovery and a production-scale restore rehearsal remain environment-specific prerequisites.

## Recovery objectives and evidence levels

These are engineering targets used to design and rehearse procedures, not achieved guarantees or customer service-level commitments.

| Objective | Engineering target | How it is measured |
|---|---|---|
| RPO (operator-managed logical backups) | 24 hours | Keep `OGNIVAR_BACKUP_SCHEDULE_ENABLED=true`, the interval at or below 24 hours (default 1440 minutes) and the worker running. Record the manifest `created_at`, `ognivar_backup_last_success_timestamp_seconds` and backup age. Provider PITR/snapshots may provide a shorter RPO if enabled and verified separately. |
| RTO (isolated rehearsal on a small dataset) | 60 minutes | Measure `restore_result.restore_duration_seconds`, `restore_result.total_elapsed_seconds` and `total_recovery_duration_seconds` in the `rehearse` readiness report, plus operator preparation, cutover and approval time. |
| Restore rehearsal cadence | At least monthly, and after significant persistence, authentication, MFA or backup-infrastructure changes | Retain the sanitized JSON readiness report, operator, date, backup identifier, application revision, schema compatibility decision and observed results. |

RPO and RTO depend on infrastructure and dataset size; do not quote a guaranteed figure from repository tests. Key factors include database size and change rate, backup interval and job duration, network bandwidth to storage, storage upload/verification latency, worker availability, PostgreSQL client/server versions, restore target provisioning time, key-custody response time, validation time and operator decision/cutover time.

Evidence is reported at these levels and must not be conflated:

- **Local automated evidence:** Unit and integration tests use SQLite/mocked tools or a disposable PostgreSQL 17 container with synthetic data and test-only keys. They validate code paths, safety guards, encryption/decryption, storage abstractions, scheduling/state/locking, retention and rehearsal reports. Milestone 7.7 local measurements on a small synthetic dataset observed restore durations of roughly 1.9–3.3 seconds and total command durations of roughly 8–10 seconds; those are not production RTO measurements.
- **CI evidence:** GitHub Actions installs PostgreSQL 17 client tools, runs unit/integration tests against its PostgreSQL 17 service with synthetic CI credentials, validates CLI interfaces, Compose configuration, Prometheus rules and the Docker runtime image including `pg_dump`/`pg_restore`. CI does not have production secrets, does not access live object storage and does not validate a live Neon project.
- **External/production evidence:** Must be produced in the target hosting environment with the real backup destination, real storage access controls, provider PITR/snapshots, real dataset size, matching MFA and backup encryption key material from the secret manager, and an approved maintenance/rehearsal window. None of that is claimed by this repository.

## Components

- `app/backup.py` — operator CLI: `create`, `verify`, `restore`, `rehearse`, `smoke`, `retention`, plus backup creation/verification/restore/rehearsal/retention logic.
- `app/backup_common.py` — shared exit codes and sanitized error types.
- `app/backup_config.py` — validated `BackupSettings` and environment loading; never echoes secret values.
- `app/backup_crypto.py` — streaming AES-256-GCM backup encryption, key parsing/ring and one-way key identifiers.
- `app/backup_storage.py` — storage abstraction with local filesystem and S3-compatible HTTPS backends.
- `app/backup_service.py` — worker-integrated scheduling, locking, state/ledger persistence, failure classification, retention hook and alert cooldown.
- `app/recovery_validation.py` — post-restore database, MFA, worker and in-process API validation.
- `app/metrics.py` and `app/worker.py` — backup metrics and bounded worker scheduler integration.
- `monitoring/alerts/ognivar-alerts.yml` and `monitoring/tests/ognivar-alerts.test.yml` — Prometheus backup alert rules and synthetic tests.
- `Dockerfile`, `docker-compose.yml`, `docker-compose.neon.yml` — PostgreSQL client tools, writable backup directory and named backup volume wiring.
- `scripts/backup-postgres.sh` and `scripts/restore-drill.sh` — thin wrappers delegating to the guarded CLI without putting URLs in process arguments.
- Tests: `tests/test_backup_unit.py`, `tests/test_backup_infrastructure.py`, `tests/test_backup_service.py`, `tests/test_backup_operations.py`, `tests/test_disaster_recovery_postgres.py` and worker/metrics tests.

Run the CLI from the repository environment:

```bash
uv run python -m app.backup --help
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Success (created, verified, restored, validated, rehearsal passed, or retention dry-run/apply completed without deletion errors). |
| `1` | General tool/configuration/operation error (for example invalid configuration, missing source configuration, failed `pg_dump`/upload, incompatible tools, invalid retention policy, retention deletion error). |
| `2` | Integrity or encryption verification failed (invalid/missing/corrupt artifact or manifest, checksum/size mismatch, missing/unavailable key, authentication failure, unreadable archive, incompatible tooling). |
| `3` | Unsafe or unapproved restore/rehearsal/smoke target, missing/invalid isolation acknowledgement, target identity collision, nonempty target, or schema revision mismatch requiring an explicit operator decision. |
| `4` | `pg_restore` failed or timed out. |
| `5` | Post-restore recovery validation or rehearsal readiness checks failed. |
| `130` | Interrupted by operator signal; temporary partial artifacts were cleaned up. |

## Configuration

Backup configuration is loaded by `load_backup_settings()` at backup CLI/service/worker-scheduler initialization and validated fail-closed. The API process does not require backup configuration to start. Invalid values raise a clear sanitized error; they never include secret values. Secrets are read only from environment variables (typically injected by a deployment secret manager) and are never accepted as command-line arguments. Validation applies equally to direct `BackupSettings` construction: paths/endpoints/bucket/region/prefix/source-env names must be strings, timeouts must be finite positive numbers, intervals/keep counts/cooldown must be integers, and all values must stay within the documented bounds.

| Variable | Default | Secret | Purpose / validation |
|---|---|---|---|
| `OGNIVAR_BACKUP_STORAGE_BACKEND` | `local` | No | `local` or `s3`. `s3` requires encryption. |
| `OGNIVAR_BACKUP_DIR` | `./backups` | No | Local backup directory (and default state parent). Must be non-empty without control characters; symlinks are rejected at use. |
| `OGNIVAR_BACKUP_S3_ENDPOINT` | empty | No | Absolute HTTPS endpoint URL without credentials, query or fragment. Required for `s3`. |
| `OGNIVAR_BACKUP_S3_BUCKET` | empty | No | S3-compatible bucket name. Required for `s3`. |
| `OGNIVAR_BACKUP_S3_REGION` | `us-east-1` | No | SigV4 region identifier. |
| `OGNIVAR_BACKUP_S3_PREFIX` | `ognivar` | No | Safe object prefix segments; empty means bucket root. |
| `OGNIVAR_BACKUP_S3_ACCESS_KEY` | empty | Yes | S3 access key; required for `s3`. |
| `OGNIVAR_BACKUP_S3_SECRET_KEY` | empty | Yes | S3 secret key; required for `s3`. |
| `OGNIVAR_BACKUP_S3_SESSION_TOKEN` | empty | Yes | Optional S3 session token. |
| `OGNIVAR_BACKUP_S3_TIMEOUT_SECONDS` | `60` | No | S3 network timeout; floats `> 0` and `<= 600`. |
| `OGNIVAR_BACKUP_ENCRYPTION_REQUIRED` | `false` | No | When true, local backups also refuse to run without a current backup encryption key. Object storage always requires encryption. |
| `OGNIVAR_BACKUP_ENCRYPTION_KEY` | empty | Yes | Current 32-byte backup key (base64, base64url or 64 hex characters). Never reuse an MFA key. |
| `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` | empty | Yes | One optional previous backup key for decrypting/verifying existing backups during rotation. Requires a current key and must be distinct. |
| `OGNIVAR_BACKUP_SCHEDULE_ENABLED` | `false` | No | Enables worker-scheduled backups. Disabled by default. |
| `OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES` | `1440` | No | Scheduled interval, integer `1`–`10080` minutes. |
| `OGNIVAR_BACKUP_SOURCE_ENV` | `DATABASE_URL_UNPOOLED` | No | Environment variable name containing the direct PostgreSQL source URL. Must be an environment-variable identifier. |
| `OGNIVAR_BACKUP_TIMEOUT_SECONDS` | `300` | No | Backup/restore subprocess timeout; `> 0` and `<= 3600`. |
| `OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST` | `3` | No | Minimum newest valid backups protected, integer `1`–`1000`. |
| `OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS` | `24` | No | Minimum age before deletion; `0`–`87600`. |
| `OGNIVAR_BACKUP_RETENTION_APPLY` | `false` | No | When true, scheduled backup runs apply retention after a successful backup. CLI retention still requires `--apply`; dry-run remains the default. |
| `OGNIVAR_BACKUP_STATE_DIR` | derived | No | Persistent scheduler state directory. Local default: `<backup_dir>/.ognivar-backup-state`; non-local default: `./backup-state`. Configure a persistent path/volume for production. |
| `OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS` | `3600` | No | Minimum interval between sanitized backup alert log events, integer `0`–`86400`. |
| `OGNIVAR_PG_DUMP` / `OGNIVAR_PG_RESTORE` | tool lookup | No | Optional explicit PostgreSQL client tool paths. Must match/exceed server major version and be compatible with each other. |
| `OGNIVAR_APP_REVISION` | git revision | No | Optional informational application revision recorded in the manifest. |

The local development default (`local`, `./backups`, no cloud credentials, scheduling/retention-apply disabled) works without external infrastructure. `.env.example` contains safe empty placeholders and comments for every variable; `.env.neon.example` contains a dedicated direct backup source placeholder (`OGNIVAR_BACKUP_SOURCE_DATABASE_URL`) and leaves it blank while scheduling is disabled. Never commit real keys, credentials, `.env` files, dumps or archives.

Generate a backup encryption key using a cryptographically secure source and load it directly into the secret manager/environment without putting it in shell history, source control, tickets or logs. One local generation helper is:

```bash
uv run python -c "from app.backup_crypto import generate_backup_encryption_key; print(generate_backup_encryption_key())"
```

Run this only in a protected terminal and avoid capturing the output in shared logs. Prefer your secret manager's generator where available. For Compose, create a synthetic local key only in the untracked `.env` when testing scheduled/encrypted backups.

## Architecture and storage

### Storage abstraction

Backup objects are named `ognivar-backup-YYYYMMDDTHHMMSSZ-<12 hex>.dump` with sibling `<artifact>.manifest.json`. Object names and prefixes are validated to reject path separators, `.`/`..` traversal, symlinks and unexpected names. The local backup root itself is also rejected if it is a symlink for every storage operation, not only during publication. Incomplete/partial local staging files use a distinct private `.partial` name that never matches the artifact/manifest patterns, so interrupted writes cannot become valid backups.

**Local filesystem backend (`local`)** requires no external credentials. It creates a real, non-symlink directory with restrictive permissions where supported, writes private temporary files (`0600`), flushes and atomically publishes the artifact/manifest pair without overwriting existing paths, and verifies published size/SHA-256. On POSIX it uses hard-link publication and on Windows rename semantics; failures roll back newly published objects. Plaintext encrypted-local backups are staged in an OS private temporary directory, encrypted there, and only the ciphertext plus non-secret manifest are copied to private same-filesystem temporary files for atomic publication; plaintext never touches the backup destination. Temporary plaintext and ciphertext staging files/directories are removed on success, failure and interruption. Local backups do not protect against host, disk, ransomware or site loss and are not off-host storage.

**S3-compatible backend (`s3`)** uses only standard-library HTTPS with path-style requests and AWS Signature Version 4, so no paid object-storage dependency or SDK is required. It supports an HTTPS endpoint, bucket, region, prefix, access key/secret key and optional session token. Artifacts are encrypted before upload (required), uploaded by streaming from a private temporary file, and verified after upload fail-closed: HEAD checks require expected sizes and manifest presence; `x-amz-checksum-sha256` is compared with the expected SHA-256 when supplied, and plain single-part MD5 ETags are compared when an expected MD5 is available. When a provider returns an opaque/multipart/non-MD5 ETag, omits the SHA-256 checksum header, or a verification has no expected MD5 (for example retention revalidation), the client streams the published object back to a private temporary file and recomputes size/SHA-256 (and MD5 where expected) instead of assuming the upload was correct; opaque-ETag manifests are likewise read back and checked by MD5 when an expected manifest MD5 is available. Any size/checksum mismatch or missing/unverifiable checksum proof makes verification invalid and does not allow overwrite. Existing objects are not overwritten; manifest/artifact upload failure triggers best-effort rollback deletion. Listing is paginated with bounded pages/size. Errors are sanitized and never include credentials.

Object-storage limitations: the two objects (artifact and manifest) cannot be published with a single local-filesystem atomic rename; upload interruption before verification fails closed and triggers cleanup attempts, but a crash between uploads can leave one unpaired object. Retention/rehearsal treat incomplete or unverifiable pairs as invalid candidates and preserve them rather than deleting them as valid backups. The client does not implement multipart upload, presigned URLs, server-side replication, lifecycle rules, KMS-specific APIs or bucket policy management; provider-side encryption at rest and lifecycle rules can be layered on top. S3 support is verified with an in-process fault-injecting HTTP test double; it has **not** been tested against a live AWS S3, MinIO, R2 or other provider in this repository. Validate endpoint compatibility, TLS, credentials/permissions, upload/HEAD/list/delete behavior, checksum headers and provider lifecycle settings in the target environment before production use.

### Backup format and manifests

The tool creates a PostgreSQL custom-format logical backup using `pg_dump --format=custom --no-owner --no-acl --no-password --lock-wait-timeout=60000`. It uses a direct PostgreSQL endpoint only (Neon pooler rejected), requires `pg_dump` at least as new as the server and `pg_restore` at least as new as `pg_dump`. PostgreSQL 17 is the repository's supported test/production major version.

Creation writes a private partial file (`0600`), flushes it, records size and SHA-256, checks `pg_restore --list`, optionally encrypts it, writes the manifest privately, publishes/upload the pair without overwriting, verifies the published object(s), and for encrypted local backups verifies the final artifact with the key ring. On failure or interruption, temporary and newly published files are cleaned up.

Manifest format version `1` (unencrypted) contains only non-secret metadata:

```json
{
  "manifest_format_version": 1,
  "tool_version": "7.8.0",
  "created_at": "2026-01-01T00:00:00Z",
  "postgresql_server_version": "17.6",
  "postgresql_server_major": 17,
  "backup_client_version": "17.6",
  "backup_client_major": 17,
  "archive_format": "pg_dump_custom",
  "artifact_file_name": "ognivar-backup-...dump",
  "artifact_byte_size": 123456,
  "artifact_sha256": "<64 hex>",
  "source_database_identity_sha256": "<64 hex>",
  "application_revision": "<git revision or null>",
  "alembic_revision": "0022_mfa_lifecycle_maintenance",
  "verification_status": "verified"
}
```

Encrypted artifacts use manifest format version `2`, which adds `encryption_format`, `encryption_cipher`, `encryption_key_id` (a one-way identifier, not key material), `encrypted_plaintext_byte_size` and `encrypted_plaintext_sha256`. Manifests never contain database URLs, hostnames, usernames, passwords, S3 credentials, encryption keys, environment variables, user data, table contents or authentication records. `source_database_identity_sha256` is a one-way digest used only to reject restoring a backup into the database it came from.

### Encryption and key lifecycle

When a current backup key is configured (or required), the plaintext custom-format archive is encrypted before it is written to the backup destination or uploaded. The implementation uses the established `cryptography` package's AES-256-GCM authenticated encryption and a versioned streaming format, `ognivar-backup-encryption-v1`:

- Magic prefix `OGNIVAR-BACKUP-ENCRYPTED-V1`, then a bounded JSON header containing format, cipher, one-way `key_id`, chunk size (default 1 MiB), chunk count, plaintext size and plaintext SHA-256. The header is included in authenticated associated data.
- Each chunk is encrypted independently with a fresh random 12-byte nonce and a 16-byte GCM tag. Associated data binds the serialized header, chunk index and final-chunk flag, rejecting reordering, truncation, trailing data and tampering.
- Decryption streams to a private `0600` temporary file, authenticates every chunk, verifies the final plaintext size/SHA-256, and removes partial output on failure. Verification can authenticate and inspect metadata without emitting plaintext.

Keys are 32 random bytes encoded as base64, base64url or 64 hex characters; whitespace and invalid encodings are rejected without echoing values. The key identifier is the first 16 hex characters of SHA-256 over a domain-separated key digest (`ognivar-backup-encryption-key-id:` + key bytes), so the same key is recognized across rotations without exposing key material. `OGNIVAR_BACKUP_ENCRYPTION_KEY` is the current key; `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` is an optional single previous key used only to decrypt/verify older artifacts. A previous key without a current key, or identical current/previous keys, is rejected.

Key lifecycle rules:

1. **Provisioning:** Store the current backup key in the secret manager separately from backup artifacts and manifests. Never place it in the same storage bucket/directory, manifest, image layer, repository, log or alert. Never reuse `OGNIVAR_MFA_ENCRYPTION_KEY` or any MFA key as a backup key; MFA keys protect TOTP envelopes, while backup keys protect backup archives.
2. **Rotation:** Generate a new key, set it as the current backup key and move the old key to previous, then restart/load the new configuration. New backups encrypt with the current key. Older backups remain decryptable/verifiable while the old key remains in the ring (current or previous). Only one previous key is supported; plan rotations so no retained backup needs a key older than that, or temporarily configure needed keys when running verification/rehearsal. There is no in-place re-encryption tool for existing archives; create new backups under the new key and let retention expire old ones.
3. **Retention coordination:** Do not remove a previous backup key while any retained backup is encrypted under its key ID. Retention preserves encrypted backups whose key ID is unavailable (counting them invalid/key-unavailable and reporting them), so key retirement and backup deletion must be coordinated. Retention also refuses to treat encrypted backups as valid candidates unless the matching key ID is available in the configured ring.
4. **Revocation/loss:** Removing or losing a key makes backups encrypted under that key ID undecryptable and unverifiable; key-dependent verification/rehearsal/restore fails closed with sanitized `backup_encryption_key_unavailable`/decryption errors (exit `2`). A compromised key does not retroactively protect already-exposed backups; rotate keys, restrict/rotate credentials and assess archive exposure. Preserve old keys in the secret manager for as long as required recovery history depends on them.
5. **Separation of responsibilities:** Backup encryption keys are independent of MFA recovery material and MFA encryption keys, database credentials, `OGNIVAR_WEBHOOK_SIGNING_KEY`, `OGNIVAR_GITHUB_INTEGRATION_KEY`, `OGNIVAR_IDENTITY_TOKEN_KEY`, bootstrap keys and email provider credentials. Each must have its own secret-manager entry, access policy, backup and rotation procedure. Do not copy the MFA key into `OGNIVAR_BACKUP_ENCRYPTION_KEY`.
6. **External secret-management boundary:** This repository reads secrets only from process environment variables. It does not integrate with Vault, AWS/GCP/Azure KMS, Neon secrets or another secret manager, and does not require one for local development. In production, the deployment platform/operator must inject environment variables from the approved secret manager, restrict access, back up keys separately and provide an emergency retrieval procedure. When external secret management is not configured, do not enable production scheduling, object storage or encryption-dependent backups; keep local development defaults or configure a documented operator-managed secret store before reliance.

### Scheduled backups in the worker

Scheduled backups use the existing worker process (`python -m app.worker`) rather than a separate scheduler framework. `run_once` invokes `run_backup_scheduler_cycle` each bounded worker cycle when `enable_backup_scheduling=True` (default for normal worker runs; recovery smoke validation explicitly disables it). Scheduling defaults disabled; set `OGNIVAR_BACKUP_SCHEDULE_ENABLED=true` to enable.

Behavior:

- The worker loads and validates backup configuration at scheduling time. Configuration/initialization errors are caught and recorded as `scheduling_failed` events and structured logs; they do not crash the worker or block other worker jobs. Configuration is re-read on every worker cycle, so a corrected environment takes effect on the next cycle and clears failure backoff. For an unchanged configuration error, repeated event/log/metric emission is throttled with bounded exponential backoff (base 60 seconds, capped at 3600 seconds) while the error is still evaluated every cycle; the failure event reports `retry_after_seconds`, and a changed error code emits immediately. The scheduler return value includes `throttled`, `config_failure_backoff_seconds` and `suppressed_failure_count` for operator visibility.
- A backup is due when there is no prior attempt or the interval since `last_attempt_at` has elapsed. A stale `running` state from a crash/restart is treated as `backup_interrupted`, recorded as a failed run and counted toward failures rather than silently discarded. `stop_event` is checked before starting and integrated with worker graceful shutdown; in-flight backup work is bounded by configured timeouts and worker stop grace settings.
- Cross-worker exclusion uses a PostgreSQL advisory lock (`pg_try_advisory_lock`) when a database session factory/engine is available, with a token-ownership-checked file lock in the state directory as fallback. Lock contention returns `locked` without running a duplicate backup. Stale locks are handled according to configured timeouts/age; lock release errors are logged without hiding the backup outcome.
- State is persisted in the configured state directory: `state.json` (current status, run IDs, timestamps for last attempt/success/failure, consecutive failures, last error code/message, artifact/manifest names, storage backend, encryption flag/key ID, checksum/size, retention summary, alert metadata, interval) and `runs.jsonl` (append-only run ledger with sanitized success/failure records). Writes are private (`0600`), atomic where supported, reject symlinks and fail clearly on corruption. Configure a persistent state volume so schedule/history survives container restarts. After a worker restart or when a cycle is skipped/locked/interrupted, process-local backup gauges are hydrated from persisted state (enabled flag, interval, last attempt/success/failure timestamps, consecutive failures, last duration and last-run-success) so monitoring and freshness alerts reflect last known persisted status before the next due run; this does not replace persistent state.
- On success, the state is marked `succeeded`, consecutive failures reset, the ledger records artifact/manifest/checksum/encryption key ID, metrics/logs update, and — only if `OGNIVAR_BACKUP_RETENTION_APPLY=true` — retention runs using the configured policy. Retention failure is recorded and alerted as `retention_failed` but does not turn a successful backup into a failed backup; retention errors remain visible in state, ledger, metrics and logs.
- On failure, the state is marked `failed`, consecutive failures increment, last error code/message (sanitized) is stored, the ledger appends a failure record, a bounded failure event is emitted, metrics/logs update, and an alert event is emitted subject to `OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS`. Failures never silently disappear. Unknown unexpected exceptions are contained with a generic `backup_unexpected_error`.
- Scheduled backups are independent of API requests and do not expose an HTTP trigger. Manual backups remain available through the CLI.

## Monitoring, metrics and alerting

Backup lifecycle events are recorded as bounded `event` values in `ognivar_backup_events_total`: `started`, `completed`, `verification_failed`, `upload_failed`, `scheduling_failed`, `retention_completed`, `retention_failed`, `encryption_failed`, `decryption_failed`, `recovery_validation_failed`, `storage_unavailable`, `failed`, and `other` (unexpected classifications are clamped to `other`; failure codes map to bounded categories). Structured worker logs emit events such as `backup.scheduled.started`, `backup.scheduled.completed`, `backup.scheduled.failed`, `backup.scheduled.interrupted`, `backup.retention.completed`, `backup.retention.failed`, `backup.scheduling.failed`, `backup.alert.raised`, `backup.state.write_failed` and `backup.ledger.write_failed` with sanitized error codes/messages and no secrets.

Backup metrics exposed by the worker Prometheus endpoint:

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `ognivar_backup_events_total` | Counter | `event` | Bounded backup lifecycle events (initialized for all allowed events). |
| `ognivar_backup_enabled` | Gauge | — | `1` when scheduled backups are enabled in this worker process, otherwise `0`. |
| `ognivar_backup_schedule_interval_seconds` | Gauge | — | Configured schedule interval in seconds. |
| `ognivar_backup_last_attempt_timestamp_seconds` | Gauge | — | Unix timestamp of last scheduled attempt (`0` if none). |
| `ognivar_backup_last_success_timestamp_seconds` | Gauge | — | Unix timestamp of last successful scheduled backup (`0` if none). |
| `ognivar_backup_last_failure_timestamp_seconds` | Gauge | — | Unix timestamp of last failed scheduled backup (`0` if none). |
| `ognivar_backup_consecutive_failures` | Gauge | — | Consecutive failed scheduled backups. |
| `ognivar_backup_last_duration_seconds` | Gauge | — | Duration of the last scheduled backup attempt. |
| `ognivar_backup_last_run_success` | Gauge | — | `1` if last scheduled attempt succeeded, `0` if it failed. |

Freshness/success indicators: operators identify a stale latest backup using `ognivar_backup_enabled == 1`, `ognivar_backup_last_success_timestamp_seconds` (compare `time() - value` against interval plus operator grace, and detect `0` when only failed attempts exist), `ognivar_backup_consecutive_failures`, `ognivar_backup_last_run_success` and `ognivar_backup_events_total`. Because worker metrics are process-local, aggregate/inspect the actual elected worker or alert per target; PostgreSQL advisory locking ensures only one worker executes a scheduled backup, but another replica may show zero/no attempt metrics. Prometheus rules and operator dashboards should account for which worker target owns the schedule.

Alerting uses existing operational infrastructure, not a new notification system: structured backup alert log events (`backup.alert.raised`, with state cooldown to prevent alert storms) flow to centralized logs/log-based alerting, and Prometheus alert rules in `monitoring/alerts/ognivar-alerts.yml` cover repeated failures, stale success, retention failures and security/storage/verification failures:

- `OgnivarBackupConsecutiveFailures` — critical, `consecutive_failures >= 2` while enabled, `for: 5m`.
- `OgnivarBackupStale` — critical, no successful backup within interval plus one hour of grace (or only stale failed attempts), `for: 10m`.
- `OgnivarBackupRetentionFailures` — warning, any `retention_failed` event in 15 minutes, `for: 5m`.
- `OgnivarBackupSecurityOrStorageFailures` — warning, verification/upload/encryption/decryption/storage-unavailable/recovery-validation-failure/scheduling-configuration-failure events in 15 minutes, `for: 5m`.

Notification/alert-channel failures do not run inside the backup execution path and cannot crash the backup worker; metric/log emission failures are caught/logged and scheduling exceptions are contained. Operators must route these alerts to an owned paging/on-call destination; repository tests use synthetic Prometheus series only.

## Creating and verifying backups

### Create

Local example:

```bash
export OGNIVAR_BACKUP_DIR="./backups"   # operator-approved path
export OGNIVAR_BACKUP_ENCRYPTION_KEY='<loaded-from-secret-store>'
export OGNIVAR_BACKUP_ENCRYPTION_REQUIRED=true
uv run python -m app.backup create \
  --source-env DATABASE_URL_UNPOOLED \
  --output-dir "$OGNIVAR_BACKUP_DIR"
```

S3-compatible example (all values loaded from the protected environment/secret manager; use HTTPS):

```bash
export OGNIVAR_BACKUP_STORAGE_BACKEND=s3
export OGNIVAR_BACKUP_S3_ENDPOINT='https://s3.example.invalid'
export OGNIVAR_BACKUP_S3_BUCKET='<approved-bucket>'
export OGNIVAR_BACKUP_S3_REGION='<region>'
export OGNIVAR_BACKUP_S3_PREFIX='ognivar'
export OGNIVAR_BACKUP_S3_ACCESS_KEY='<from-secret-manager>'
export OGNIVAR_BACKUP_S3_SECRET_KEY='<from-secret-manager>'
export OGNIVAR_BACKUP_ENCRYPTION_KEY='<from-secret-manager>'
export DATABASE_URL_UNPOOLED='<direct-source-url>'
uv run python -m app.backup create
```

The source environment variable is read directly from the process environment; URLs are not placed in subprocess arguments. The subprocess receives a minimal environment with only the PostgreSQL connection variables needed for `pg_dump`. The command emits a single JSON report on stdout and sanitized errors on stderr. On success it includes artifact/manifest names, storage backend, size, SHA-256, encryption flag/key ID (non-secret), server/client versions, Alembic/application revision, and verification summary. It does not print key material or credentials. Record the UTC creation time, artifact reference, SHA-256, verification result, operator and backup age.

The local wrapper `scripts/backup-postgres.sh` delegates to the CLI without putting URLs in process arguments. Never paste real URLs or keys into shell history; load them from the protected environment or secret manager.

### Verify

Always verify an artifact before copying, retaining, restoring or rehearsing it. Local file:

```bash
uv run python -m app.backup verify --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump
```

Configured storage object (local or S3; remote objects are downloaded to a private temp directory and cleaned afterward):

```bash
uv run python -m app.backup verify --artifact-name ognivar-backup-<timestamp>-<hex>.dump
```

Verification checks artifact/manifest presence and file type, rejects symlinks, validates manifest structure and supported format version, matches the artifact name and byte size, recomputes SHA-256 by streaming, checks PostgreSQL archive readability with `pg_restore --list`, checks tool compatibility, and for encrypted backups validates encryption metadata, key ID availability in the configured key ring, authenticated decryption, plaintext size/SHA-256 and archive readability of decrypted content. It returns machine-readable JSON with individual checks and sanitized error codes; it never prints raw connection strings, keys, plaintext archive bytes or unsanitized subprocess output. `integrity_only` is `true` and `restore_rehearsed` is `false`.

A valid checksum proves only that the artifact matches the manifest's recorded size and digest. Authenticated encryption proves the ciphertext was produced by a holder of the key and was not modified (within the security assumptions of AES-256-GCM), but does not prove the backup contains the expected data or that it can be restored. Neither proves authenticity against an actor who can modify both files if no encryption is used. Protect storage with restrictive permissions and access controls.

## Scheduling, state and retention operations

### Scheduled backups

To enable worker scheduling, set `OGNIVAR_BACKUP_SCHEDULE_ENABLED=true`, configure `OGNIVAR_BACKUP_SOURCE_ENV` to a protected direct PostgreSQL URL variable, configure storage/destination and encryption, and ensure the state directory is on persistent storage. Confirm the worker is running and logs/metrics show attempts. For local/Neon Compose, the worker image includes PostgreSQL 17 client tools; `docker-compose.yml` mounts named volume `ognivar_backups` at `/var/lib/ognivar/backups` and sets `OGNIVAR_BACKUP_SOURCE_ENV=DATABASE_URL` for the local direct service. Backup/restore transport validation treats only loopback hosts as local; therefore scheduled backups inside the default local Compose worker using source hostname `db` fail closed with `insecure_tls_configuration` unless PostgreSQL transport security or an explicitly approved loopback-published backup source is configured. For local backup rehearsals, run the guarded CLI against an isolated loopback-published PostgreSQL endpoint or a dedicated TLS-protected backup source; never weaken backup TLS checks. `docker-compose.neon.yml` keeps worker `DATABASE_URL_UNPOOLED` blank and reads a dedicated non-pooler direct backup URL from `OGNIVAR_BACKUP_SOURCE_DATABASE_URL` (see Neon section). Never point scheduled backups at the pooled runtime URL.

Inspect `state.json`/`runs.jsonl` under the configured state directory, structured worker logs, and worker metrics/rules. Do not delete `state.json`, `scheduler.lock` or the ledger while a scheduled run may be active; preserve them for diagnosis. If a worker is stopped during a backup, startup marks the stale running attempt as interrupted and can retry on the next due cycle.

### Retention

Retention is conservative, dry-run by default and uses the configured storage backend (local directory or S3 prefix). CLI usage:

```bash
# Dry-run: report candidates without deleting anything.
uv run python -m app.backup retention \
  --backup-dir ./backups \
  --keep-newest 3 \
  --min-age-hours 24

# Apply only after reviewing the dry-run report.
uv run python -m app.backup retention \
  --backup-dir ./backups \
  --keep-newest 3 \
  --min-age-hours 24 \
  --apply
```

For configured remote storage, omit `--backup-dir` (or use `--dry-run`) and configure storage via environment variables; deletion is applied only with `--apply`. `--keep-newest`/`--min-age-hours` default to configuration values when omitted. Scheduled retention runs only after a successful backup and only when `OGNIVAR_BACKUP_RETENTION_APPLY=true`; retention failures do not fail the backup.

Retention safety behavior:

- Default is dry-run; deletion requires `--apply` (or `retention_apply=true` in scheduler configuration). `keep_newest >= 1` and `min_age_hours >= 0` are validated.
- Only direct-child regular files matching OGNIVAR artifact/manifest naming are eligible; symlinks, subdirectories, unrelated files, incomplete pairs, invalid/unverifiable manifests and size/checksum mismatches are preserved and counted.
- Every candidate must independently verify; encrypted backups require a matching key ID in the configured key ring (otherwise preserved as key-unavailable/invalid). The newest valid backup is always protected, `keep_newest` protects the newest N valid backups, and backups younger than `min_age_hours` (including future timestamps) are protected.
- Before deleting a candidate in apply mode, the object pair is revalidated against the recorded manifest bytes SHA-256, manifest/artifact size and artifact SHA-256 (via storage verification plus manifest/artifact metadata re-read); if changed, unavailable or verification fails, it is preserved and reported rather than deleted. Objects created/changed during the run are not deleted. Concurrent backup/retention runs coordinate through storage-level naming/revalidation and worker locking; deletion failures are reported and make the command fail with `retention_failed` (exit `1`) rather than being silently swallowed. Storage unavailability/access/request/response/transfer errors during listing or candidate inspection fail loudly instead of classifying backups as merely invalid.
- If storage becomes unavailable during listing, retention fails with `retention_failed`/storage errors; if it becomes unavailable mid-apply, progress and remaining items/errors are reported for safe retry.
- Apply writes sanitized deletion records to `retention-audit.jsonl` in the state directory (private `0600`, atomic append path with symlink rejection) containing artifact/manifest names, creation/deletion timestamps, SHA-256, size, storage backend, reason (`expired_by_retention_policy`) and outcome (`deleted`, `partial` or `failed`, with error code). Dry-run writes no audit log. The JSON report lists `mode`, `applied`, `dry_run`, `valid_backups`, `retained`, `protected` with reasons (`newest_valid_backup`, `keep_newest_policy`, `minimum_age_policy`, `revalidation_unavailable`, `changed_before_delete`), `expired`, `candidates`, `deleted_artifacts`, `deleted_manifests`, `deletion_records`, `audit_log_written`, preserved counters and `errors`.
- Retention never touches database contents and never creates cloud resources.

Local retention does not protect against host loss, disk loss, ransomware or operator error. Copy verified backups to encrypted, access-controlled off-host storage and apply provider lifecycle policy there as appropriate; do not rely on local retention as the only copy. Coordinate backup-key retention and MFA-key retention with backup expiry.

## Isolated restoration and recovery rehearsal

### Safety guards

Restoration is destructive by design and guarded fail-closed. By default it refuses to run unless all of the following are explicit:

1. `--target-env <NAME>` names an environment variable holding the target PostgreSQL URL. Known production aliases (`DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `PROD_DATABASE_URL`, `NEON_DATABASE_URL`, `PGHOST`, etc.) and names containing `PROD`/`PRODUCTION` are rejected outright.
2. `--mode isolated-rehearsal` and `--confirm-isolated-target` are supplied.
3. A nonlocal target also requires `--allow-nonlocal-isolated`.
4. A Neon target is rejected by default; an isolated Neon branch additionally requires `--allow-neon-isolated-branch` and must use the direct endpoint (pooler rejected).
5. The target database name is not an obvious production name; the target does not match configured application database endpoints (`DATABASE_URL` / `DATABASE_URL_UNPOOLED` when set) or any known production alias endpoint; and the target is not the source database recorded in the manifest.
6. The target is empty before restore (prefer creating a fresh database from `template0`).
7. The artifact verifies, including encryption key availability/authentication when encrypted, and the manifest's Alembic revision matches the current application head. If revisions differ, restore refuses unless `--accept-schema-mismatch` is explicitly supplied; restore never runs migrations automatically.
8. Target identity, server compatibility and emptiness are rechecked immediately before invoking `pg_restore`.

Do not rely on a database name containing `test` as a safety control; guards use explicit confirmation, configured-alias/application endpoint checks, source identity comparison and target inspection.

Restore verifies the artifact before touching the target, decrypts encrypted artifacts into a private temporary directory when necessary (cleaned in `finally`), restores with `pg_restore --exit-on-error --single-transaction --no-owner --no-acl --no-password` into the explicit target, measures restore/total durations, and runs recovery smoke validation: database/schema/index/FK/invariant checks and representative counts; MFA encrypted-credential decryption with matching key material and recovery-code/challenge hash integrity/replay checks; bounded worker startup with all external job limits zero and external HTTP checks forbidden; in-process FastAPI `TestClient` health/readiness/unauthenticated/auth/tenant-isolation checks without exposing a port. `production_recovery_verified` is always `false` for restore. Smoke can be re-run separately against an already restored disposable target with `python -m app.backup smoke`.

The equivalent local wrapper requires explicit confirmation and delegates to the same CLI:

```bash
RESTORE_DATABASE_URL='<disposable-empty-target-url>' \
BACKUP_FILE=./backups/<artifact>.dump \
CONFIRM_ISOLATED_RESTORE=yes \
DATABASE_URL_UNPOOLED='<source-direct-url>' \
scripts/restore-drill.sh
```

It does not auto-confirm nonlocal or Neon targets; use the CLI directly with additional explicit flags for approved nonlocal workflows.

### Recovery rehearsal and readiness workflow

`rehearse` builds on the guarded restore/smoke workflow to provide a repeatable readiness check and machine-readable report. It selects an eligible backup from a local file path, configured storage object name or `--latest` (newest eligible verified backup in configured storage with an available encryption key), verifies integrity/encryption metadata/key availability/authentication, restores into the isolated target with all restore guards, runs database consistency and app recovery checks (MFA, worker, API), records a result and cleans temporary materialized/decrypted files in `finally`. It is **not** a production recovery operation and never restores into active production.

```bash
# Example local isolated rehearsal of the latest configured backup; report file is private 0600.
export OGNIVAR_RESTORE_DATABASE_URL='<disposable-empty-target-url>'
export OGNIVAR_SMOKE_API_KEY='<synthetic/disposable-target API key>'
export OGNIVAR_SMOKE_SESSION_TOKEN='<synthetic/disposable-target session token>'
uv run python -m app.backup rehearse \
  --latest \
  --target-env OGNIVAR_RESTORE_DATABASE_URL \
  --mode isolated-rehearsal \
  --confirm-isolated-target \
  --report-file ./reports/recovery-rehearsal.json
```

For an approved nonlocal isolated target add `--allow-nonlocal-isolated`; for an explicitly approved isolated Neon branch add `--allow-nonlocal-isolated --allow-neon-isolated-branch` and use the direct endpoint. The report JSON includes:

- `status` (`passed`/`failed`) and `final_status` (`rehearsal_passed`/`rehearsal_failed`).
- `rehearsal_classification: "isolated_rehearsal_not_production_recovery"`, `production_recovery_performed: false` and `production_recovery_verified: false` — a successful rehearsal is isolated evidence, not proof of production recovery.
- `target_scope` (`local_isolated_target` or `nonlocal_isolated_target`), distinguishing local-from-nonlocal isolated rehearsal (and never claiming production).
- `backup_identifier` and `backup_creation_timestamp`.
- `verification_result` (validity, individual checks, sanitized errors, non-secret metadata).
- `encryption_verification_result` (required, valid, key ID, key availability, authentication, plaintext checksum match, sanitized error code).
- `restore_result` (status, target environment name/safety confirmations, schema compatibility, encryption info, restore duration and total elapsed seconds).
- `database_consistency_result` (validity and database/schema checks).
- `app_recovery_checks` (validity and MFA/worker/API section reports).
- `total_recovery_duration_seconds`, sanitized `errors` and `exit_code`.

A failed rehearsal is explicitly reported and returns a nonzero exit code matching the failure stage (verification `2`, unsafe target `3`, restore `4`, validation `5`, general error `1`). `--report-file` writes to an existing non-symlink directory using a private temporary file and atomic replace; symlink/invalid paths are rejected. Optional smoke credentials are read from named environment variables and never written to the report or logs. Record the sanitized report, operator, date, backup identifier/revision and limitations; retain it per organizational evidence policy.

### Prepare and clean up a disposable target

Create a new, empty database (or approved isolated Neon branch) from `template0`; never point the target environment variable at production or a shared database. Example run by an authorized DBA against a disposable server:

```sql
CREATE DATABASE ognivar_restore_rehearsal_20260101 TEMPLATE template0;
```

Use a narrowly scoped role with only target restore privileges. The tool never passes `--clean` or `--create`. After recording evidence, drop only the disposable rehearsal database/branch with controlled DBA procedure. Never drop or overwrite a production database. Delete temporary local artifacts/reports only according to the approved retention/secure-erasure procedure.

### Schema revision mismatches

The restore command compares manifest `alembic_revision` with the single current Alembic head and refuses mismatched/missing revisions by default. Options:

1. Restore with the matching application image/revision and validate its schema, then perform an explicitly planned migration in a separate controlled step after review and a pre-migration backup.
2. If intentionally validating the older state with current code, re-run with `--accept-schema-mismatch`; the report marks `matches_current_application_head: false` and `accepted_mismatch: true`. Never serve production traffic from a mismatched schema.
3. If no manifest revision is known, treat as unvalidated and escalate rather than guessing.

### Missing or wrong MFA encryption key material

Database backups contain encrypted TOTP secret envelopes, SHA-256 recovery-code hashes and SHA-256 MFA login-challenge hashes. They do not contain `OGNIVAR_MFA_ENCRYPTION_KEY` or `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`; those keys must be backed up separately in the secret manager. Do not confuse them with `OGNIVAR_BACKUP_ENCRYPTION_KEY`, which protects the backup archive itself.

During smoke validation, encrypted MFA credentials are decrypted in memory using configured key material and discarded; plaintext TOTP secrets are never emitted. Wrong or missing MFA keys produce sanitized `missing_key_credentials`/failure and exit `5` through restore/smoke; restored data is not modified or reset. Do not bypass MFA validation, delete MFA rows or disable MFA to force success. Retrieve matching key versions identified by stored envelope key IDs from the separate secret-manager backup, configure current/previous appropriately, and re-run smoke on a fresh/disposable target until zero missing/undecryptable credentials. If matching material is lost, escalate security/recovery incident, follow user re-enrollment/support process and never claim recovery of those secrets. Coordinate MFA key retirement with backup retention just as for backup encryption keys.

## Failed, timed-out or partially restored recoveries

- `pg_restore` failures/timeouts return exit code `4`. `--exit-on-error --single-transaction` rolls back the failed restore; recreate/discard the disposable target before retrying. Never point a failed rehearsal target at production.
- If restore succeeds but post-restore validation/rehearsal checks fail, exit code `5`; the target may contain restored schema/data and is not ready for traffic. Preserve sanitized diagnostics, inspect failed sections (MFA key material, schema revision, corrupted data, incompatible tools), discard/recreate a disposable target for a clean rehearsal.
- Verification failure returns exit code `2` and restore does not run. Preserve artifact/manifest for investigation; do not trust adjacent copies without verification. Missing/wrong backup encryption key is a verification/key-availability failure, not a reason to skip encryption.
- Upload/storage failures leave the scheduler state failed with sanitized error code, increment consecutive failures and emit metrics/logs/alerts; check destination availability, credentials/permissions, TLS/endpoint, bucket/prefix and disk space. Do not silently ignore failed scheduled backups.
- Lock contention (`locked`) means another worker holds the backup lock; verify the elected worker/process and state directory. Do not delete lock files or state blindly while a run could be active.
- Interrupted local runs clean partial files/temp directories; scheduled runs after crash/restart are marked `backup_interrupted`. Check for orphaned objects that fail verification; preserve/quarantine rather than manually renaming into valid backup names.
- For suspected corruption/tampering/compromise: stop writes and automated jobs, preserve logs/artifacts under restricted access, identify last verified backup/provider PITR point, restore into a fresh isolated target, validate, and escalate security review. Never restore over production directly to test a fix.

## Worker and API recovery

After restore passes database and MFA checks, validate worker and API behavior against the isolated target:

- Worker smoke imports `app.worker.run_once`, runs one bounded cycle with all external work limits zero (`max_check_jobs=0`, notification/email/escalation/SLO limits `0`, backup scheduling disabled), and replaces the checker with a function rejecting external calls. It verifies DB connectivity, scheduler/queue compatibility and maintenance paths without sending webhooks/emails. `external_calls_performed` must be false; expired MFA challenge/pending cleanup may occur within bounded limits and is reported in aggregate.
- API smoke uses in-process FastAPI `TestClient` against the isolated DB session factory, not a public server. It checks `/health`, `/ready`, unauthenticated rejection, optional API-key/session authentication, tenant isolation and MFA status when supplied; no external services and dependency overrides cleared afterward.
- For production recovery, start restored application with approved release and matching MFA keys only after validation, start worker after schema compatibility confirmed, monitor queue progress and scheduled backup state. Worker restoration does not imply re-sending delivered webhooks/emails; durable outbox/leases recover unfinished work.

## Neon and hosted PostgreSQL compatibility

The existing Neon deployment model uses pooled `DATABASE_URL` for API/worker runtime traffic and direct `DATABASE_URL_UNPOOLED` for migrations. `app/config.py` normalizes PostgreSQL URLs and forces `sslmode=verify-full`, a CA bundle and `channel_binding=require` for Neon hosts. Backup operations are designed to be compatible with Neon without provider-specific APIs:

- Backups require an explicit direct source URL and reject Neon pooler endpoints. In `.env.neon.example`, `OGNIVAR_BACKUP_SOURCE_ENV=OGNIVAR_BACKUP_SOURCE_DATABASE_URL` and the variable is blank by default; when scheduling is enabled, supply a dedicated least-privilege direct non-pooler URL there. The Neon Compose worker deliberately keeps `DATABASE_URL_UNPOOLED` blank and does not reuse the pooled or migration URL for backups.
- `app/config.py` URL normalization/TLS hardening is reused: nonlocal endpoints must explicitly set `sslmode` to `require`, `verify-ca` or `verify-full`; `disable` is always rejected and implicit plaintext-fallback modes (`allow`/`prefer`/omitted) are rejected for nonlocal hosts. Local disposable test endpoints may omit `sslmode`. Never disable TLS verification for hosted PostgreSQL.
- Use PostgreSQL client tools compatible with the hosted server major version; manifest records client/server versions. `pg_dump`/`pg_restore` run as bounded subprocesses with a minimal environment and explicit lock wait timeout; monitor provider connection limits, compute suspension/resume behavior, long-running query/statement limits and backup duration for your plan and dataset.
- Connection/consistency considerations: logical dumps capture a consistent PostgreSQL snapshot using the direct endpoint and standard `pg_dump` locking semantics; writes may continue unless your provider/plan imposes restrictions. Long backups consume a direct connection and compute; schedule during acceptable load, size `OGNIVAR_BACKUP_TIMEOUT_SECONDS`, network throughput and destination capacity accordingly. Provider backups/PITR remain the primary provider-native recovery mechanism where available; independent encrypted logical backups provide portability.
- Isolated recovery with Neon (when approved): do not modify the live Neon production project/branch or run destructive tests against it. Create an isolated Neon branch/database from the desired restore point or restore a verified logical backup into a new isolated branch using approved provider tooling. Verify the hostname identifies isolated non-production direct endpoint (not pooler/production), run the guarded CLI with explicit flags, validate, record evidence and remove the branch only after evidence is retained.
- **Validation boundary:** live Neon backup/recovery has not been performed or verified by this repository. CI uses only local disposable PostgreSQL 17; no live Neon project, provider PITR/branch, TLS/CA behavior in Neon's network, connection limits or hosted-scale restore has been validated here. Neon provider PITR, branch retention/snapshots/plan entitlements are external features that must be verified separately in the actual project. The same boundary applies to live S3-compatible providers.

## PostgreSQL 17 integration rehearsal and CI

Local PostgreSQL-gated tests require a disposable localhost database whose name ends in `_test` and PostgreSQL 17 server; they create/drop uniquely named disposable test databases from `template0` and clean up. No production data or real secrets are used. Tests cover unit safety/mocks, storage abstraction/faults/unsafe paths, streaming encryption round-trip/tampering/missing keys/rotation, scheduler/state/locking/restarts/retention, CLI rehearsal reports/cleanup, and real PostgreSQL 17 encrypted backup/create/verify/retention/rehearsal including database/MFA/worker/API checks and failure paths.

Typical local invocation:

```bash
OGNIVAR_TEST_POSTGRES_URL='postgresql+psycopg://<test-user>:<test-password>@127.0.0.1:5432/ognivar_test' \
OGNIVAR_PG_DUMP='/path/to/postgresql/17/bin/pg_dump' \
OGNIVAR_PG_RESTORE='/path/to/postgresql/17/bin/pg_restore' \
uv run pytest tests/test_disaster_recovery_postgres.py -q
```

CI installs PostgreSQL 17 client tools, points tool variables at them, verifies a single Alembic head, validates CLI interfaces, runs the full pytest suite against PostgreSQL 17 with synthetic credentials, validates Prometheus/alert tests and local/Neon Compose configuration, builds the runtime image and smoke-tests imports plus `pg_dump`/`pg_restore`, and validates the authenticated monitoring topology including rule counts. CI does not require paid object storage or production secrets, and does not validate live Neon, live S3, real encryption-at-rest storage, provider PITR or production-size datasets.

## Operator responsibilities and external prerequisites

Before relying on backup infrastructure in production, an operator must own and verify:

- An approved backup destination with encryption at rest, access controls, versioning/object-lock or immutable copies as required, capacity planning, off-host/site redundancy and provider lifecycle policy.
- Secret management for database URLs, S3 credentials, `OGNIVAR_BACKUP_ENCRYPTION_KEY`/previous key and MFA encryption keys, strictly separated from backup data and from each other, with access policy, emergency retrieval, rotation and retirement procedures.
- A persistent state directory/volume or reliable state storage for scheduler state/ledger/audit and correct worker scheduling topology/on-call routing.
- Alert routing/ownership for Prometheus rules and structured log alert events, plus external infrastructure monitoring of storage, worker and database health.
- Provider PITR/snapshot configuration, retention and restore testing where used, plus live provider validation of S3-compatible endpoint and Neon/hosted PostgreSQL compatibility, TLS, credentials/roles and scale.
- Approved RPO/RTO targets, retention policy, secure-erasure procedure, production-scale isolated restore/rehearsal cadence, incident response and evidence record.
- Verification that no plaintext backup is uploaded to object storage and that backup/MFA key separation is maintained.

## Backup scope and limitations

A logical backup contains PostgreSQL schema/data/sequences captured by `pg_dump` in custom format without ownership/ACL metadata. It does not capture secret-manager values (MFA/backup encryption keys, identity token keys, webhook/GitHub signing keys, email credentials, bootstrap keys, database/S3 passwords), host/container/ingress/TLS/DNS/network/provider configuration, storage volumes, monitoring state or infrastructure-as-code, external side effects/provider state (and not previously sent emails/webhooks), or application binary images/deployment configuration. The manifest application revision is informational only.

Backup restoration is a disaster-recovery procedure, not routine application rollback. For application rollback versus database downgrade versus forward-fix decisions, see [rollback and forward recovery](operations/rollback-and-forward-recovery.md); for deployment/release sequencing see [production deployment](operations/production-deployment.md) and [release management](operations/release-management.md).

It is not a substitute for provider PITR/snapshots or encrypted off-host backup storage. Restoration requires compatible PostgreSQL tooling, an appropriate target role/privileges, a genuinely isolated target, matching MFA key material and matching backup encryption key material. Keep this document, the [operations runbook](operations-runbook.md), [production readiness](production-readiness.md) and [multi-factor authentication](multi-factor-authentication.md) guidance aligned when procedures change.
