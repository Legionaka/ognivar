# Disaster recovery: backup, restoration and recovery validation

This document is the operator guide for OGNIVAR Monitor logical backups, integrity verification, isolated restoration, recovery smoke validation and backup retention. It is an operational procedure, not a certification of any deployed environment.

## Safety baseline

The tooling and procedures in this repository enforce these boundaries:

- Never restore into, overwrite or run destructive tests against the production database.
- Never use production data, credentials, MFA secrets or user recovery codes for automated tests or rehearsals. Use disposable databases and synthetic credentials only.
- Never print or commit database URLs, passwords, MFA encryption keys, tokens, backup archives, dumps or `.env` files.
- Never disable PostgreSQL TLS verification; `sslmode=disable` is rejected.
- Never expose a public backup or restore API endpoint. Backups are operator CLI commands only.
- Never restore automatically during API or worker startup. Restore is an explicit operator action; the tool never runs Alembic migrations automatically after a restore.
- Never call an artifact recoverable until it has been verified and actually restored into an isolated target with matching MFA key material. An integrity check alone is not a restore rehearsal.
- Never delete backups automatically outside the documented conservative local retention command and its safety checks.
- Never claim production readiness from mocked or local tests alone; provider backups/PITR, encryption at rest, off-host storage and a real operating procedure remain environment-specific prerequisites.

## Recovery objectives and evidence levels

These are engineering targets used to design and rehearse the procedures, not achieved guarantees or customer service-level commitments:

| Objective | Engineering target | How it is evidenced |
|---|---|---|
| RPO (operator-managed logical backups) | 24 hours | Run `python -m app.backup create` at least daily into an approved destination and record the manifest `created_at` timestamp and backup age. Freshness depends entirely on the external backup schedule. Provider PITR/snapshots may provide a shorter RPO if enabled and verified separately. |
| RTO (isolated small-dataset restoration rehearsal) | 60 minutes | Measure and record `restore_duration_seconds` and `total_elapsed_seconds` from `python -m app.backup restore` plus operator preparation and validation time. |
| Restore rehearsal cadence | At least monthly, and after significant persistence, authentication or MFA changes | Retain the JSON report (excluding secrets), operator, date, backup reference, revision and observed results. |

Evidence is reported at the following levels and must not be conflated:

- **Local rehearsal evidence:** PostgreSQL 17 disposable container plus PostgreSQL client tools, synthetic seeded data, matching and mismatched synthetic MFA keys, isolated restore and smoke checks. Local measurements on the Milestone 7.7 development machine (PostgreSQL 17 server in a disposable container, PostgreSQL 18.4 client tools on Windows) observed restore durations of roughly 1.9–3.3 seconds and total command durations of roughly 8–10 seconds for a small synthetic dataset. These are small-dataset local measurements, not production RTO measurements.
- **CI evidence:** The GitHub Actions workflow installs PostgreSQL 17 client tools, uses the existing PostgreSQL 17 service with synthetic credentials and runs the PostgreSQL-gated disaster recovery integration tests and CLI interface checks. CI does not have access to production secrets and does not validate a live Neon project.
- **Production evidence:** Must be produced in the chosen hosting environment with the real backup destination, real storage encryption/access controls, provider PITR/snapshots, real dataset size, matching MFA key material from the secret manager and an approved maintenance window. None of that is claimed by this repository.

## Components

- `app/backup.py` — operator CLI: `create`, `verify`, `restore`, `smoke`, `retention`.
- `app/recovery_validation.py` — reusable post-restore validation for database/schema integrity, MFA persistence and key behavior, bounded worker startup without external calls, and in-process API smoke checks.
- `scripts/backup-postgres.sh` and `scripts/restore-drill.sh` — thin wrappers that delegate to the guarded CLI without putting connection URLs in process arguments.
- `tests/test_backup_unit.py` — unit and CLI safety tests using mocked tools and nodes.
- `tests/test_disaster_recovery_postgres.py` — real PostgreSQL 17 integration, failure-path and round-trip rehearsal tests gated on `OGNIVAR_TEST_POSTGRES_URL`.

Run the CLI from the repository environment:

```bash
uv run python -m app.backup --help
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Success (created, verified, restored, validated, or retention dry-run/apply completed without deletion errors). |
| `1` | General tool/configuration/operation error (for example missing source configuration, failed `pg_dump`, incompatible tools, invalid retention policy). |
| `2` | Integrity verification failed (invalid/missing/corrupt artifact or manifest, checksum/size mismatch, unreadable archive, incompatible tooling). |
| `3` | Unsafe or unapproved restore/smoke target, missing/invalid isolation acknowledgement, target identity collision, nonempty target, or schema revision mismatch requiring an explicit operator decision. |
| `4` | `pg_restore` failed or timed out. |
| `5` | Post-restore recovery smoke validation failed. |
| `130` | Interrupted by operator signal; temporary partial artifacts were cleaned up. |

## Backup format and manifest

The tool creates a PostgreSQL custom-format logical backup using `pg_dump --format=custom --no-owner --no-acl --no-password --lock-wait-timeout=60000`. It uses the direct PostgreSQL endpoint only (the Neon pooler is rejected), requires a PostgreSQL client at least as new as the server, and requires `pg_restore` at least as new as `pg_dump`. Use PostgreSQL client tools that match or exceed the server major version; PostgreSQL 17 is the repository's supported test/production major version.

Artifact names are `ognivar-backup-YYYYMMDDTHHMMSSZ-<12 hex>.dump` and the sibling manifest is `<artifact>.manifest.json`. Creation writes a private partial file (`0600`), flushes it, records size and SHA-256, checks `pg_restore --list`, writes the manifest privately, atomically publishes both files without overwriting existing paths, and re-runs verification. On failure or interruption, partial files and newly published files are removed. Backup directories are created with restrictive permissions where supported.

Manifest format version `1` contains only non-secret metadata:

```json
{
  "manifest_format_version": 1,
  "tool_version": "7.7.0",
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

The manifest never contains database URLs, hostnames, usernames, passwords, environment variables, encryption keys, user data, table contents or authentication records. `source_database_identity_sha256` is a one-way identity digest used only to reject restoring a backup into the database it came from.

## Preparing an approved backup destination

1. Choose a directory on an approved encrypted volume with restricted operator access and enough free space for the archive plus the next backups. Do not use a symlink as the backup directory.
2. Run the backup process under an operator account whose environment contains `DATABASE_URL_UNPOOLED` (direct endpoint) and, when needed, `OGNIVAR_PG_DUMP` / `OGNIVAR_PG_RESTORE` pointing to approved PostgreSQL 17+ client tools. Do not put credentials in command-line arguments, shell history or scripts.
3. Do not put MFA encryption keys, deployment signing keys or other secrets in the same directory, archive or backup bundle. Store them separately in the secret manager with their own backup and access controls.
4. Copy verified backups to access-controlled, encrypted off-host storage. Local backups on the database host do not protect against host, disk or site loss. Checksums are not encryption.

## Creating a logical backup

```bash
export OGNIVAR_BACKUP_DIR="./backups"   # operator-approved path
uv run python -m app.backup create \
  --source-env DATABASE_URL_UNPOOLED \
  --output-dir "$OGNIVAR_BACKUP_DIR"
```

The source environment variable is read directly from the process environment; the URL is not placed in subprocess arguments. The subprocess receives a minimal environment with only the PostgreSQL connection variables needed for `pg_dump`. The command emits a single JSON report on stdout and sanitized errors on stderr. On success it includes the artifact/manifest names, sizes, SHA-256, server/client versions, Alembic/application revision, and verification summary. It does not upload the backup anywhere.

Record the UTC creation time, artifact reference, SHA-256, verification result, operator and backup age. To calculate backup age, compare the manifest `created_at` with the current UTC time. The 24-hour RPO target is only met if this command is scheduled at least daily and accepted backups are copied off-host.

The equivalent wrapper is:

```bash
DATABASE_URL_UNPOOLED='<loaded-from-secret-store>' BACKUP_DIR=./backups scripts/backup-postgres.sh
```

Do not paste real URLs into shell history; load them from the protected environment or secret manager.

## Verifying artifact integrity

Always verify an artifact before copying, retaining or restoring it:

```bash
uv run python -m app.backup verify --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump
```

Verification checks artifact/manifest presence and file type, rejects symlinks, validates manifest structure and supported format version, matches the artifact name and byte size, recomputes SHA-256 by streaming, checks PostgreSQL archive readability with `pg_restore --list`, and checks tool compatibility. It returns machine-readable JSON with individual checks and sanitized error codes; it never prints raw connection strings or subprocess output that may contain sensitive details. `integrity_only` is `true` and `restore_rehearsed` is `false`.

A valid checksum proves only that the artifact matches the manifest's recorded size and digest. It does not prove the backup contains the expected data, that it can be restored, or that it is authentic against a malicious actor who can modify both files. Protect the directory with restrictive permissions and store copies in access-controlled storage. Encryption at rest must be provided by the approved storage platform; the tool does not implement custom cryptography.

## Isolated restoration

Restoration is destructive by design and is guarded fail-closed. By default it refuses to run unless all of the following are explicit:

1. `--target-env <NAME>` names an environment variable holding the target PostgreSQL URL. Known production aliases (`DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `PROD_DATABASE_URL`, `NEON_DATABASE_URL`, `PGHOST`, etc.) and names containing `PROD`/`PRODUCTION` are rejected outright.
2. `--mode isolated-rehearsal` and `--confirm-isolated-target` are supplied.
3. A nonlocal target also requires `--allow-nonlocal-isolated`.
4. A Neon target is rejected by default; an isolated Neon branch additionally requires `--allow-neon-isolated-branch` and must use the direct endpoint (the Neon pooler is rejected).
5. The target database name is not a known/obvious production name; the target does not match the configured application database (`DATABASE_URL` / `DATABASE_URL_UNPOOLED` when set) or any known production alias's endpoint; and the target is not the source database recorded in the manifest.
6. The target is empty before restore (prefer creating a fresh database from `template0` for the rehearsal).
7. The artifact verifies, and the manifest's Alembic revision matches the current application head. If revisions differ, restore refuses unless the operator explicitly supplies `--accept-schema-mismatch`; restore never runs migrations automatically.
8. Target identity, server compatibility and emptiness are rechecked immediately before invoking `pg_restore`.

Do not rely on a database name containing `test` as a safety control; the guard uses explicit confirmation, configured-alias/application endpoint checks, source identity comparison and target inspection.

### 1. Prepare a disposable target

Create a new, empty database for the rehearsal (or an approved isolated Neon branch). Never point the target environment variable at the production database or at an existing shared database.

```sql
-- Example run by a DBA/admin with appropriate privileges against a disposable server:
CREATE DATABASE ognivar_restore_rehearsal_20260101 TEMPLATE template0;
```

Use a narrowly scoped database role with only the privileges needed to restore into that disposable database. Do not use `pg_restore --clean` against an arbitrary existing database; the tool does not pass `--clean` or `--create`. It restores with `--exit-on-error --single-transaction --no-owner --no-acl --no-password` into the explicit target database.

Load the target URL into the protected environment without echoing it:

```bash
export OGNIVAR_RESTORE_DATABASE_URL='<disposable-empty-target-url>'
```

When MFA is enabled, ensure the process environment contains the current (and, if required by stored envelopes, previous) MFA encryption key from the secret manager. Never put production keys in automated tests. Synthetic tests use test-only keys.

### 2. Restore and validate

```bash
uv run python -m app.backup restore \
  --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump \
  --target-env OGNIVAR_RESTORE_DATABASE_URL \
  --mode isolated-rehearsal \
  --confirm-isolated-target
```

For a nonlocal approved isolated target, add `--allow-nonlocal-isolated`. For an explicitly approved isolated Neon branch, add `--allow-nonlocal-isolated --allow-neon-isolated-branch` and use the direct Neon hostname. Local targets require no nonlocal flag.

Optional smoke credentials are read from environment variables and never logged:

```bash
export OGNIVAR_SMOKE_API_KEY='<synthetic or disposable-target API key>'
export OGNIVAR_SMOKE_SESSION_TOKEN='<synthetic or disposable-target session token>'
uv run python -m app.backup restore \
  --artifact ./backups/<artifact>.dump \
  --target-env OGNIVAR_RESTORE_DATABASE_URL \
  --mode isolated-rehearsal \
  --confirm-isolated-target \
  --smoke-api-key-env OGNIVAR_SMOKE_API_KEY \
  --smoke-session-token-env OGNIVAR_SMOKE_SESSION_TOKEN
```

The restore workflow:

1. Verifies the artifact before touching the target.
2. Checks schema revision compatibility; reports a mismatch and requires an explicit decision, never migrating automatically.
3. Confirms target identity/emptiness and revalidates immediately before restoration.
4. Runs `pg_restore` with a bounded timeout and measures duration.
5. Validates database connectivity after restore.
6. Runs recovery smoke validation: database/schema/index/FK/invariant checks and representative counts; MFA encrypted-credential decryption, recovery-code/challenge hash integrity and replay-counter checks; bounded worker startup with all external job limits set to zero and external HTTP checks forbidden; in-process API health/readiness/unauthenticated/auth and tenant-isolation checks using FastAPI's test client without exposing a public port.
7. Reports success only if every required check passes. `production_recovery_verified` is always `false` for this command.

The JSON report includes `restore_duration_seconds`, `total_elapsed_seconds`, target-safety confirmations, schema-compatibility details (`migrations_applied: false`), and per-section validation results. Record these values for the rehearsal/RTO record. Use `smoke` separately to re-run validation against an already restored disposable target:

```bash
uv run python -m app.backup smoke \
  --target-env OGNIVAR_RESTORE_DATABASE_URL \
  --mode isolated-rehearsal \
  --confirm-isolated-target
```

The equivalent local wrapper requires explicit confirmation and delegates to the same CLI:

```bash
RESTORE_DATABASE_URL='<disposable-empty-target-url>' \
BACKUP_FILE=./backups/<artifact>.dump \
CONFIRM_ISOLATED_RESTORE=yes \
DATABASE_URL_UNPOOLED='<source-direct-url>' \
scripts/restore-drill.sh
```

The wrapper does not automatically confirm nonlocal or Neon targets; use the CLI directly with the additional explicit acknowledgement flags for those approved workflows.

### 3. Clean up

After recording evidence, drop only the disposable rehearsal database using your normal controlled DBA procedure. Never drop or overwrite a production database. Delete temporary local artifacts only according to the retention policy and approved secure-erasure procedure.

## Handling schema revision mismatches

A backup may predate the current application revision. The restore command compares the manifest's `alembic_revision` with the single current Alembic head and refuses mismatched or missing revisions by default. Do not bypass this guard casually. Options:

1. Restore with the matching application image/revision and validate its schema, then perform an explicitly planned migration in a separate controlled step after review and a pre-migration backup.
2. If the operator intentionally wants to validate the older state with current application code, re-run with `--accept-schema-mismatch`; the report clearly marks `matches_current_application_head: false` and `accepted_mismatch: true`. Do not serve production traffic from a mismatched schema.
3. If no manifest revision is known, treat the backup as unvalidated and follow incident escalation rather than guessing.

## Missing or wrong MFA encryption key material

Database backups contain encrypted TOTP secret envelopes, SHA-256 recovery-code hashes and SHA-256 MFA login-challenge hashes. They do not contain `OGNIVAR_MFA_ENCRYPTION_KEY` or `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`. Those keys must be backed up separately in the secret manager.

During smoke validation, encrypted MFA credentials are decrypted in memory using the configured key material and then discarded; plaintext TOTP secrets are never emitted. A configured but wrong key produces `missing_key_credentials` in the sanitized MFA report and validation fails closed (exit `5` if invoked through restore/smoke). A missing key behaves the same way. The restored encrypted data is not modified or reset.

Procedure:

1. Do not bypass MFA validation, delete MFA rows or disable MFA enforcement to make a restore appear successful.
2. Retrieve the matching key version identified by the stored envelope key IDs from the separate secret-manager backup. If multiple key generations exist, configure the current key and the one supported previous key as appropriate for the restoration environment.
3. Re-run `smoke` against the disposable restored target and confirm `decryptable_credentials` covers all stored credentials and `missing_key_credentials`/`undecryptable_credentials` are zero.
4. If matching key material is lost, encrypted existing TOTP secrets cannot be decrypted. Escalate as a security/recovery incident, follow the documented user re-enrollment/support process and never claim recovery of those secrets.

Coordinate key retirement and backup retention: an older backup may still contain envelopes encrypted with an older key ID. Keep required key versions in the separate secret manager as long as retained backups depend on them. Never delete or retire an MFA key until you have verified that no retained backup needs it and future backups have been re-encrypted as documented in the MFA operations runbook.

## Failed, timed-out or partially restored recoveries

- `pg_restore` failures and timeouts return exit code `4`. The tool uses `--exit-on-error --single-transaction`; a failed restore is rolled back by PostgreSQL. The target may remain empty or retain its pre-restore state. Recreate/discard the disposable target before retrying; never point a failed rehearsal target at production.
- If `pg_restore` succeeds but post-restore validation fails, exit code `5` and the target may contain the restored schema/data. It is not ready for traffic. Preserve sanitized diagnostics, inspect `failed_sections` and fix the cause (for example missing MFA key material, wrong schema revision, corrupted data or incompatible server/client), then discard and recreate a disposable target for a clean rehearsal.
- A verification failure returns exit code `2` and means the restore command will not run. Preserve the artifact and manifest for investigation; if corruption or tampering is suspected, do not trust adjacent copies without verification.
- For suspected data corruption: stop writes and automated jobs, preserve logs and artifacts under restricted access, identify the last verified backup/provider PITR point, restore into a fresh isolated target, validate, and escalate security review if tampering or credential compromise is suspected. Never restore over production directly to "test" a fix.

## Worker and API recovery

After a restore has passed database and MFA checks, validate worker and API behavior against the isolated target:

- Worker smoke imports `app.worker.run_once`, runs one bounded cycle with all external work limits set to zero (`max_check_jobs=0`, notification/email/escalation/SLO limits `0`) and replaces the checker with a function that rejects any external call. It verifies database connectivity, scheduler/queue compatibility and maintenance paths without sending webhooks or emails. `external_calls_performed` must be `false`. Old expired MFA challenge/pending records may be pruned within bounded worker limits; this is reported in aggregate counts.
- API smoke uses FastAPI's in-process `TestClient` against the isolated database session factory, not a public server. It checks `/health`, `/ready`, unauthenticated rejection, optional API-key/session authentication, tenant isolation and (when credentials are supplied) MFA status. It never calls external services and clears dependency overrides afterward.
- For production recovery, start the restored application with the approved release and matching keys only after validation, start the worker after migrations/schema compatibility is confirmed, and monitor queue progress. Recovery of the worker does not imply that previously delivered webhooks/emails should be re-sent; the durable outbox and leases recover unfinished work. Avoid replaying delivered notifications during rehearsals.

## Backup retention and storage safety

Use a documented retention policy approved by the data owner (for example daily backups kept for a set period, with periodic off-host copies). Local retention is conservative and guarded:

```bash
# Dry-run by default: report candidates without deleting anything.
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

Retention safety behavior:

- Default is dry-run; deletion requires `--apply`.
- Only direct child files matching `ognivar-backup-<timestamp>-<hex>.dump` and their matching `.manifest.json` are eligible.
- The backup directory must be a real directory (symlinks are rejected); symlink entries, subdirectories, unrelated files, invalid/unverifiable manifests, size/checksum mismatches and incomplete pairs are preserved.
- `keep_newest` must be at least 1; the newest valid backup is never deleted. A candidate must also be older than `min_age_hours`.
- Deletion rechecks symlink/path resolution before unlinking; errors are reported and produce a nonzero exit rather than silently hiding failures.
- Retention never touches database contents and never uploads or creates cloud resources.

Local retention does not protect against host loss, disk loss, ransomware or operator error. Copy verified backups to encrypted, access-controlled off-host storage and apply retention there using your storage platform's policy; do not rely on the local command as your only copy. Archives contain sensitive application and authentication data; restrict access, encrypt in transit and at rest, and manage encryption keys separately from MFA/deployment keys. Do not build custom cryptography in application code.

## Neon compatibility and provider recovery

The existing Neon deployment model uses a pooled `DATABASE_URL` for API/worker runtime traffic and a direct `DATABASE_URL_UNPOOLED` for migrations. `app/config.py` normalizes PostgreSQL URLs and forces `sslmode=verify-full`, a CA bundle and `channel_binding=require` for Neon hosts. Backup commands:

- Require an explicit direct source URL (`DATABASE_URL_UNPOOLED`) and reject Neon pooler endpoints.
- Never disable TLS verification and reuse the same URL normalization/TLS hardening as the application. Nonlocal endpoints must explicitly set `sslmode` to `require`, `verify-ca` or `verify-full`; `disable` is always rejected and implicit plaintext-fallback modes (`allow`/`prefer` or an omitted mode) are rejected for nonlocal hosts. Local disposable test endpoints may omit `sslmode`.
- Use PostgreSQL 17-compatible client tools; the client server-version requirements are recorded in the manifest.
- Read connection strings only from named environment variables; sanitized CLI output never includes the URL or password.

Isolated recovery with Neon (when approved by the operator):

1. Do not modify the live Neon production project/branch or run destructive tests against it.
2. Create an isolated Neon branch/database from the intended restore point (or restore a verified logical backup into a new isolated branch) using Neon's provider tooling, following provider documentation and plan entitlements.
3. Verify the target hostname identifies the isolated branch and is the direct endpoint, not the pooler and not production.
4. Run the restore CLI with explicit `--target-env`, `--mode isolated-rehearsal`, `--confirm-isolated-target`, `--allow-nonlocal-isolated`, and `--allow-neon-isolated-branch`. Use synthetic/target-only smoke credentials.
5. Validate as above, record evidence, and delete/discard the isolated branch only after evidence is retained.

Neon point-in-time recovery, branch retention, snapshot and plan limits are provider features external to this repository. They must be verified separately in the actual Neon project and are not claimed by local or mocked tests. The repository never modifies a live Neon project and CI tests use only a local disposable PostgreSQL 17 service.

## PostgreSQL 17 integration rehearsal and CI

Local PostgreSQL 17 tests require a disposable localhost database whose name ends in `_test` and PostgreSQL 17 server; they create and drop uniquely named `ognivar_dr_*_test` databases from `template0` and clean them up. No production data is used. Tests cover backup success on empty/populated databases, verification corruption and CLI clean output, missing/invalid configuration, unreachable servers, tool missing/incompatible versions, timeout/interruption cleanup, atomic publication/permissions, no secret leakage, restore target guards (aliases, configured app DB, Neon/production rejection, nonempty target, collision, unreachable identity), restore failure/timeout semantics, post-restore validation failure, and the full synthetic round trip with MFA matching/wrong/missing keys and worker/API smoke checks.

Typical local invocation (with suitable PostgreSQL 17 client tools available):

```bash
OGNIVAR_TEST_POSTGRES_URL='postgresql+psycopg://<test-user>:<test-password>@127.0.0.1:5432/ognivar_test' \
OGNIVAR_PG_DUMP='/path/to/postgresql/17/bin/pg_dump' \
OGNIVAR_PG_RESTORE='/path/to/postgresql/17/bin/pg_restore' \
uv run pytest tests/test_disaster_recovery_postgres.py -q
```

CI installs PostgreSQL 17 client tools, points `OGNIVAR_PG_DUMP`/`OGNIVAR_PG_RESTORE` at them, verifies a single Alembic head, validates the CLI interfaces and runs the full pytest suite against the PostgreSQL 17 service using synthetic CI credentials. CI does not validate a deployed Neon project, real encryption-at-rest storage, provider PITR or a production-sized dataset; those remain operator validation gates.

## Backup scope and limitations

A logical backup contains database schema/data/sequences captured by `pg_dump` in custom format without ownership/ACL metadata. It does not capture:

- Secret-manager values such as MFA encryption keys, identity token keys, webhook/GitHub signing keys, email provider credentials, bootstrap keys or database passwords.
- Host, container, ingress, TLS certificates, DNS, network policy, provider project/branch configuration, storage volumes, monitoring/alerting state or infrastructure-as-code settings.
- External side effects already performed (sent emails/webhooks), external provider state or filesystem objects outside PostgreSQL.
- Application image binaries or deployment configuration; the manifest's application revision is informational and not an image backup.

It is not a substitute for provider PITR/snapshots or encrypted off-host backup storage. Restoration requires compatible PostgreSQL tooling, an appropriate target role/privileges, a genuinely isolated target and matching MFA key material. Keep this document, the [operations runbook](operations-runbook.md), [production readiness](production-readiness.md) and [multi-factor authentication](multi-factor-authentication.md) guidance aligned when operational procedures change.
