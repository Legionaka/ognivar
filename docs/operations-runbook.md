
# Operations runbook

**Status:** Initial operator runbook for the first deployment. Adapt host-specific commands, alert destinations and on-call ownership before production use.

## Service topology

Expected production topology:

1. Public HTTPS ingress/reverse proxy.
2. FastAPI API container, reachable only from the ingress and private application network.
3. Background worker container, with outbound monitoring and webhook access but no public listener.
4. PostgreSQL/Neon database, reachable only from API, worker and the controlled migration job.
5. Secret manager, centralised logs and backup/PITR service.

The repository Compose files are development and deployment building blocks, not a complete production network perimeter. The Neon Compose API port binds to host loopback by default. A same-host reverse proxy can connect to it; a containerised or remote ingress requires a private network path and explicit firewall rules. See [runtime hardening](runtime-hardening.md).

## Logs and request tracing

- API and worker logs are newline-delimited JSON on container stdout. Parse each line as JSON rather than relying on the former plain-text format.
- Use `request_id` to correlate an API response (`X-Request-ID`) with its `http.request.completed` log event. A caller-provided request ID is accepted only when it is a UUID; otherwise the API generates one.
- Filter API request events by `event=http.request.completed`, then inspect `method`, `path`, `status_code` and `duration_ms` for latency and error trends.
- Worker records use the same JSON envelope. Review worker-cycle failures, job completion events and exception classes; exception text is intentionally omitted to reduce the chance of leaking credentials or remote target details.
- Restrict log access and retention. Do not add secrets, authorization values, request bodies, query strings or monitored target URLs to log fields. MFA TOTP secrets, TOTP codes, recovery codes, encryption keys, full ciphertext envelopes, database URLs, user emails/identifiers and `ogmc_` challenge tokens must never be logged or audited by MFA operations.
- Backup scheduler logs use sanitized events (`backup.scheduled.started/completed/failed/interrupted`, `backup.retention.completed/failed`, `backup.scheduling.failed`, `backup.alert.raised`). They include non-secret IDs/codes/counts only; never enable debug output that prints database URLs, S3 keys, backup encryption keys, plaintext dumps or artifact contents.

## Routine health checks

Production deployment, configuration, health contracts, release tooling, rollback and acceptance details are in [operations documentation](operations/README.md).

- GET /health: process liveness only. A 200 response does not prove database connectivity or worker progress.
- GET /ready: API lifecycle readiness plus bounded database SELECT 1 and, when enabled, exact Alembic-head schema compatibility. A 503 indicates the API cannot safely serve traffic; the Neon Compose API health check uses this endpoint.
- GET /status: sanitized diagnostics (release metadata, lifecycle/component states, uptime). No secrets, credentials, tenant IDs or stack traces; restrict at ingress if required.
- Worker: confirm the container is running, has not entered a restart loop and is processing due work. Check `ognivar_worker_ready`, lifecycle logs and worker metrics. A running process alone does not prove queue progress.
- Public status read model: query `/api/v1/public/status-pages/{slug}?window=24h` for an enabled page and verify disabled pages return 404.

Do not expose internal exception text, connection strings, secrets or raw database diagnostics through public health endpoints.

## Deploy a release

Use the explicit sequence and tooling in [production deployment](operations/production-deployment.md) and [release management](operations/release-management.md). Summary:

1. Review the pull request, migration and release notes. Confirm CI is green on the exact merge commit.
2. Review configuration and secret changes. Validate each role with `python -m app.runtime_config --role <role> --environment production --summary --json`; confirm secret-manager values rather than placeholders, and that API processes serving MFA routes have the current `OGNIVAR_MFA_ENCRYPTION_KEY` (with `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` only during a planned rotation) backed up separately from database backups.
3. Take a provider snapshot/backup and verify completion before a schema change.
4. Confirm the migration job has the direct database URL and API/worker have only the pooled runtime URL.
5. Deploy the image by immutable commit/tag digest. Do not rely on a mutable latest tag for rollback. Verify release metadata via `/status` and `python -m app.release_tooling verify-runtime`.
6. Run `python -m app.migrations preflight --json` as a controlled read-only step, then execute `python -m app.migrations apply --json` once from the dedicated migration job/operator under its advisory lock; inspect resulting revision (`0023_browser_onboarding` is current head; `0022_mfa_lifecycle_maintenance` was the Milestone 7.9 head). API/worker never migrate automatically.
7. Start or roll out API and worker instances only after migration completion. Confirm `/health`, `/ready`, `/status`, logs and worker progress (`ognivar_worker_ready`).
8. Run `python -m app.smoke --base-url <explicit-origin> --check-metrics --json` against the deployment (non-mutating; loopback HTTP requires `--allow-local-http`; never disable TLS verification).
9. Run a small synthetic service check against an approved public test endpoint and verify the expected result and incident lifecycle.
10. Verify webhook delivery with a controlled receiver and validate signature and idempotency behaviour.
11. Verify the public status JSON endpoint exposes only the intended service summaries.
12. Verify monitoring targets/alerts and release evidence; record release SHA, migration revision, backup reference, operator and verification results.
13. For MFA rollout/rotation, keep the separate key backup and controlled enrollment/login/recovery-code/disable checks in an approved environment before user rollout.

Do not use this runbook to deploy now; the production launch gate in production-readiness.md must be satisfied first.

## Database backup and restore

Use provider-managed point-in-time recovery/snapshots as the primary recovery mechanism where available. Add encrypted logical backups for portability and independent recovery. Keep backups outside the database account/project and restrict access. See [disaster recovery](disaster-recovery.md) for the complete architecture, configuration variables, storage/encryption formats, scheduling, retention, rehearsal report fields, Neon workflow, recovery objectives and validation boundaries.

### Configuration and storage

Backup configuration is loaded by the backup CLI, scheduler and operator command from environment variables (never command-line secrets). Every `OGNIVAR_BACKUP_*` variable, default, validation rule and secret flag is documented in [disaster recovery](disaster-recovery.md#configuration) and listed with safe placeholders in `.env.example` / `.env.neon.example`. Essential settings:

- `OGNIVAR_BACKUP_STORAGE_BACKEND=local|s3`, `OGNIVAR_BACKUP_DIR`, and for S3: HTTPS `OGNIVAR_BACKUP_S3_ENDPOINT`, `OGNIVAR_BACKUP_S3_BUCKET`, `OGNIVAR_BACKUP_S3_REGION`, `OGNIVAR_BACKUP_S3_PREFIX`, `OGNIVAR_BACKUP_S3_ACCESS_KEY`/`_SECRET_KEY`/`_SESSION_TOKEN`. S3 requires encryption and uses path-style SigV4/HTTPS with fail-closed HEAD verification (size, SHA-256 checksum header or MD5 ETag when available) and full object readback when provider ETags are opaque/multipart or a cryptographic checksum must be recomputed; it is not live-tested against a provider in this repository.
- `OGNIVAR_BACKUP_ENCRYPTION_REQUIRED=true` and `OGNIVAR_BACKUP_ENCRYPTION_KEY` (32-byte base64/base64url/64-hex backup key, separate from MFA and all other secrets), plus optional `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` during rotation. Never store backup keys with backup data or reuse an MFA key. Generate a key without leaving it in history/logs: `uv run python -c "from app.backup_crypto import generate_backup_encryption_key; print(generate_backup_encryption_key())"` in a protected terminal, or use your secret manager.
- `OGNIVAR_BACKUP_SOURCE_ENV` (default `DATABASE_URL_UNPOOLED`) names the protected environment variable holding a direct PostgreSQL URL. Use a dedicated direct least-privilege URL where possible; never use a Neon pooler URL.
- `OGNIVAR_BACKUP_SCHEDULE_ENABLED` (default `false`), `OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES` (default `1440`), `OGNIVAR_BACKUP_TIMEOUT_SECONDS` (default `300`), `OGNIVAR_BACKUP_STATE_DIR` (persistent state), `OGNIVAR_BACKUP_ALERT_COOLDOWN_SECONDS`.
- `OGNIVAR_BACKUP_RETENTION_KEEP_NEWEST` (default `3`), `OGNIVAR_BACKUP_RETENTION_MIN_AGE_HOURS` (default `24`), `OGNIVAR_BACKUP_RETENTION_APPLY` (default `false`; CLI retention remains dry-run unless `--apply`).

Local development defaults need no external credentials and can use `./backups` with scheduling disabled. Inspect backup configuration errors in CLI output/worker `backup.scheduling.failed` logs; never add credentials or keys to source, images, command arguments, reports or logs. The API does not require backup configuration to start.

### Create and verify

Operator commands require PostgreSQL 17-compatible client tools (the runtime image includes `postgresql-client` 17) and read URLs from protected environment variables without putting credentials in command arguments:

    export OGNIVAR_PG_DUMP=/path/to/postgresql/17/bin/pg_dump
    export OGNIVAR_PG_RESTORE=/path/to/postgresql/17/bin/pg_restore
    export OGNIVAR_BACKUP_ENCRYPTION_KEY='<from-secret-manager>'
    export OGNIVAR_BACKUP_ENCRYPTION_REQUIRED=true
    uv run python -m app.backup create \
      --source-env DATABASE_URL_UNPOOLED \
      --output-dir ./backups

With `OGNIVAR_BACKUP_STORAGE_BACKEND=s3` and credentials configured, omit `--output-dir`; the artifact is encrypted before upload and verified after upload. Creation writes a custom-format archive, optional encrypted v2 manifest or v1 unencrypted manifest, restrictive permissions, atomic local publication or verified upload, and runs integrity/encryption verification. For encrypted local backups, plaintext is staged outside the backup directory and only ciphertext plus manifest are atomically published. Verify before copying, retaining, restoring or rehearsing:

    uv run python -m app.backup verify --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump
    # Or resolve through configured storage (remote objects are downloaded to private temp and cleaned):
    uv run python -m app.backup verify --artifact-name ognivar-backup-<timestamp>-<hex>.dump

`verify` proves artifact/manifest integrity, authentication/decryption with available key IDs and PostgreSQL archive readability; it does not prove restoration or authenticity of unencrypted manifests against an actor who can modify both files. Record created timestamp, artifact reference, SHA-256, encryption key ID (non-secret), storage backend, verification result and operator. Monitor backup age against the 24-hour RPO engineering target (not a service-level guarantee).

### Scheduled backups and worker integration

Scheduled backups run inside the existing worker process; there is no separate scheduler framework or public backup API:

    export OGNIVAR_BACKUP_SCHEDULE_ENABLED=true
    export OGNIVAR_BACKUP_SOURCE_ENV=DATABASE_URL_UNPOOLED
    export OGNIVAR_BACKUP_SCHEDULE_INTERVAL_MINUTES=1440
    # Configure storage, encryption and a persistent OGNIVAR_BACKUP_STATE_DIR, then restart worker.

The worker checks due/non-overlap via state timestamps, coordinates across workers with a PostgreSQL advisory lock (file-lock fallback), records state in `state.json` and runs in `runs.jsonl` under the state directory, marks stale/interrupted runs as failed rather than dropping them, hydrates process metrics from persisted state after restarts or skipped/locked cycles, checks shutdown, and optionally applies retention only after a successful backup (retention failure is recorded/alerts but does not fail the backup). Invalid scheduling configuration is caught without crashing the worker; repeated unchanged errors use bounded exponential event/log backoff (60–3600s) while configuration is re-read every cycle, so a corrected environment clears backoff immediately. Alert events are emitted as sanitized structured logs subject to cooldown and as Prometheus metrics/rules; no separate notification system is created and alert-channel failure cannot crash the worker. Inspect state/ledger, `docker compose logs worker` and worker metrics; ensure the state directory is persistent. Local Compose mounts `ognivar_backups` at `/var/lib/ognivar/backups` and uses local `DATABASE_URL` as backup source. Neon Compose leaves worker `DATABASE_URL_UNPOOLED` blank; when enabling scheduling, populate the dedicated direct `OGNIVAR_BACKUP_SOURCE_DATABASE_URL` referenced by `OGNIVAR_BACKUP_SOURCE_ENV` in the worker's environment/secret configuration. Never reuse the pooled URL for backups.

### Recovery rehearsal, isolated restore and smoke

Restore drills and rehearsals must target a new, isolated, empty disposable database (or an explicitly approved isolated Neon branch), never the live production database. Create the target explicitly (for example `CREATE DATABASE ognivar_restore_rehearsal_<date> TEMPLATE template0`), put its URL in `OGNIVAR_RESTORE_DATABASE_URL` in the protected environment, and use the repeatable rehearsal command to select/verify/restore/validate and write a sanitized readiness report:

    uv run python -m app.backup rehearse \
      --latest \
      --target-env OGNIVAR_RESTORE_DATABASE_URL \
      --mode isolated-rehearsal \
      --confirm-isolated-target \
      --report-file ./reports/recovery-rehearsal.json

Use `--artifact` or `--artifact-name` instead of `--latest` as needed. The report records `rehearsal_classification: "isolated_rehearsal_not_production_recovery"`, false production flags, target scope (`local_isolated_target`/`nonlocal_isolated_target`), backup identifier/creation time, verification and encryption verification results, restore result/durations, database consistency, app recovery checks (MFA/worker/in-process API), total duration, sanitized errors and final status. A failed rehearsal is reported explicitly with a nonzero exit code; clean temporary materialized/decrypted files are removed automatically. For an approved nonlocal/Neon isolated target add explicit nonlocal/Neon flags; never auto-confirm them. The equivalent guarded restore is:

    uv run python -m app.backup restore \
      --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump \
      --target-env OGNIVAR_RESTORE_DATABASE_URL \
      --mode isolated-rehearsal \
      --confirm-isolated-target

Optionally pass `--smoke-api-key-env OGNIVAR_SMOKE_API_KEY` and `--smoke-session-token-env OGNIVAR_SMOKE_SESSION_TOKEN` using synthetic/disposable-target credentials only. Restore verifies the artifact/encryption first, rejects same-database/configured-production/Neon-production targets by default, requires an empty target, refuses schema revision mismatches unless `--accept-schema-mismatch` is explicitly supplied (never runs migrations), restores with `--exit-on-error --single-transaction`, decrypts into private temp when needed and runs database, MFA, worker and in-process API smoke checks. Record backup timestamp, restore/total duration, Alembic revision, validation results, observed data-loss window, operator and sanitized errors; never record key material, passwords or tokens. Drop the isolated target only after evidence is retained. Run a rehearsal at least monthly and after significant persistence/authentication/backup changes; the 60-minute small-dataset RTO is an engineering rehearsal target, not a guarantee.

For a failed or timed-out restore (`pg_restore` exit 4) or post-validation failure (exit 5), do not reuse the target for production; preserve sanitized diagnostics, fix the cause, and discard/recreate a disposable target. Verification/encryption failure returns exit 2 and restore does not run. If smoke reports missing MFA key material, retrieve the matching key version from the separate secret backup; do not delete MFA rows or disable MFA to force validation. For provider PITR, restore to a new branch/database first and validate before controlled cutover. Never test restore procedures by overwriting production.

Routine restoration rehearsal is not disaster response. In an actual disaster (data corruption, database loss or failed migration), declare an incident, stop writes/traffic, preserve evidence, select the most recent verified backup/provider recovery point and matching backup/MFA keys, restore into a fresh isolated target, validate with matching key materials, and perform a controlled cutover only after approval. Use the full [disaster recovery procedure](disaster-recovery.md) and record the outcome in the operator record below. A successful local or nonlocal isolated rehearsal is not proof of actual production recovery.

MFA data changes backup handling. Database backups contain encrypted TOTP secrets (`mfa_credentials`), SHA-256 recovery-code hashes (`mfa_recovery_codes`) and SHA-256 login-challenge hashes (`mfa_login_challenges`); protect backups accordingly. Back up `OGNIVAR_MFA_ENCRYPTION_KEY` and any active `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` separately in the secret manager, never in the same backup bundle or repository and never reuse them as `OGNIVAR_BACKUP_ENCRYPTION_KEY`. Coordinate MFA and backup encryption key retirement with backup retention so retained backups remain recoverable.

### Retention and audit

Retention is conservative, supports local and configured S3 storage, and is dry-run by default:

    uv run python -m app.backup retention --backup-dir ./backups --keep-newest 3 --min-age-hours 24
    # Review the candidates, then apply explicitly:
    uv run python -m app.backup retention --backup-dir ./backups --keep-newest 3 --min-age-hours 24 --apply

For configured object storage, omit `--backup-dir`; use `--dry-run`/`--apply`. Retention verifies manifests/checksums, requires the matching backup encryption key ID for encrypted artifacts, protects the newest valid backup / newest N / minimum-age backups, preserves incomplete/invalid pairs, symlinks, unrelated files and key-unavailable backups, revalidates each candidate before deletion (re-reading the manifest bytes digest, artifact size/SHA-256 and storage verification result), preserves objects changed during the run, and reports retained/protected/expired/deletion outcomes. Apply appends sanitized deletion records to `retention-audit.jsonl` under the state directory (`0600`). Storage failures or deletion errors make the command exit nonzero (`retention_failed`); do not ignore partial deletion outcomes or delete objects manually to hide errors. Local backups do not protect against host loss; retain encrypted off-host copies and restrict access.

The wrappers `scripts/backup-postgres.sh` and `scripts/restore-drill.sh` delegate to this CLI without putting URLs in process arguments; `scripts/restore-drill.sh` requires `CONFIRM_ISOLATED_RESTORE=yes` and does not auto-confirm nonlocal/Neon targets.

### Neon/hosted PostgreSQL notes

The existing Neon model uses pooled `DATABASE_URL` for runtime and direct `DATABASE_URL_UNPOOLED` for migrations. Backups require a direct endpoint, reject Neon pooler hosts, reuse TLS verification (`sslmode=verify-full`, CA bundle, channel binding for Neon; nonlocal targets require explicit verify modes), and should use a dedicated least-privilege direct backup URL when scheduled. Do not assume local PostgreSQL behavior is identical for connection limits, compute suspension, long-query limits or dataset scale. Live Neon backup/recovery and provider PITR/branches are external operator validation items and are not claimed by repository tests. S3-compatible storage likewise must be validated against the chosen provider; no paid object storage is required for local development/CI.


## Incident response

### API unavailable

1. Check ingress health, certificate status and upstream connectivity.
2. Check container state and recent deployment/restart events.
3. Query /health and /ready from the private network.
4. Inspect application logs for startup, database connection and migration errors.
5. If caused by a new release, follow rollback below. Do not run migrations backwards automatically.

### Database unavailable or saturated

1. Check provider status, compute state, connection limits, storage and recent failover events.
2. Confirm pooled and direct URLs are not swapped; API/worker use pooled, migration uses direct.
3. Check for unexpected connection growth or long-running queries.
4. Do not restart every workload repeatedly; that can amplify connection pressure.
5. Restore service using provider recovery guidance and verify /ready before resuming traffic.

### Worker stopped or queue not progressing

1. Check worker container state, restart count and logs.
2. Confirm the worker has the pooled database URL and no migration-only credential.
3. Check database availability and queue age/lease state using authorised tenant/admin APIs or controlled database inspection.
4. Restart one worker after the cause is understood. Durable jobs and leases allow abandoned work to be reclaimed.
5. Check for a stuck outbound destination, network egress block or repeated webhook failure.
6. Verify new checks and delivery attempts are progressing after recovery.

### Email notifications and public incident updates

1. Configure `OGNIVAR_EMAIL_API_KEY` and `OGNIVAR_EMAIL_FROM` in the deployment
   secret manager and make them available to the API and worker. Use a verified
   sender and keep the API key out of image layers, logs and source control.
2. Restart API/worker after changing environment secrets. Confirm the worker is
   running and processing the email outbox; a missing provider configuration leaves
   queued emails unprocessed rather than discarding them.
3. Each user must opt in from their own authenticated session using
   `PUT /api/v1/notification-preferences/me`. Preferences are separate for incident
   and SLO alerts and default to disabled. A pending message is cancelled after
   opt-out is observed by the worker.
4. Owners/admins publish an approved public update through
   `POST /api/v1/incidents/{incident_id}/updates`. The public JSON page exposes only
   the text that was deliberately published. Never include credentials, personal
   data, raw probe errors, diagnostic payloads or internal-only incident analysis.
5. Verify the enabled page's `updates` array through
   `GET /api/v1/public/status-pages/{slug}`. Treat the API as JSON only; a hosted
   client must escape text before rendering it.

See [docs/incident-communications.md](incident-communications.md) for the data
contract, queue semantics and environment settings.

### Email verification and password recovery delivery

1. Identity lifecycle actions are implemented in Alembic revision
   `0020_identity_lifecycle_security`. Confirm the migration has run and the
   worker is running.
2. Configure `OGNIVAR_EMAIL_API_KEY`, `OGNIVAR_EMAIL_FROM`,
   `OGNIVAR_PUBLIC_ACTION_BASE_URL` and a stable, dedicated
   `OGNIVAR_IDENTITY_TOKEN_KEY` in both API and worker secret configuration.
   The action base URL must be absolute HTTPS in production with no credentials,
   query string or fragment. The identity token key is shared: the API writes
   token hashes and the worker re-derives raw tokens only at send time.
3. Identity emails use the existing Resend-backed worker and the separate global
   `identity_email_deliveries` queue. They deliberately bypass tenant incident/SLO
   notification preferences, so opt-out settings do not suppress account security
   mail. Never log tokens, recipient addresses or message bodies.
4. If configuration is missing, rows remain queued and unrelated monitoring
   continues; the API reports that a message has been queued rather than sent.
   Configure and restart API/worker, then confirm queued rows move to `delivered`
   or `dead`. Worker/provider acceptance does not prove inbox delivery, and there
   is no provider webhook or separate identity delivery history API.
5. Verification and reset tokens expire after `OGNIVAR_EMAIL_VERIFICATION_TOKEN_MINUTES`
   and `OGNIVAR_PASSWORD_RESET_TOKEN_MINUTES` (default 30 minutes) and are
   single-use. Requesting a replacement invalidates the prior token and cancels its
   queued message. A completed password reset revokes all sessions for that user
   across organisations and requires a new sign-in.
6. Before rotating `OGNIVAR_IDENTITY_TOKEN_KEY`, drain or allow queued identity
   emails to expire: queued messages derive raw tokens with the current key, while
   already-issued tokens remain redeemable by hash until expiry or consumption.
7. If users report missing verification or reset messages, verify provider
   credentials, verified sender domain, public action base URL, worker polling and
   `ognivar_notification_deliveries_dead{channel="email"}` /
   `ognivar_queue_pending_jobs{category="email_notification"}`. Confirm the rate
   limiter is healthy; identity routes fail closed with 503 when it is unavailable
   and return 429 with `Retry-After` when their limits are exceeded.
8. Global account audit events are written to each organisation where the user has
   a membership. A user with no memberships still completes verification and
   recovery, but no tenant audit stream stores those global events. See
   [docs/identity-lifecycle-security.md](identity-lifecycle-security.md).

### Multi-factor authentication

1. MFA is implemented in Alembic revisions `0021_multi_factor_authentication` (three MFA tables) and `0022_mfa_lifecycle_maintenance` (partial pending-enrollment index). Confirm migrations have run and API processes are running the Milestone 7.6 code before enabling MFA for users. Revision 0022 adds only `ix_mfa_credentials_pending_updated` and downgrade drops only that index while preserving data; downgrading 0021 drops the MFA tables. Back up before migrating. Rolling API code back to a pre-7.5 release while MFA-enabled users exist would bypass MFA enforcement because older code ignores MFA tables and issues password-only sessions; treat that rollback as a security-impacting change and do not use downgrade as an automatic rollback (see Rollback).
2. Provision `OGNIVAR_MFA_ENCRYPTION_KEY` as a random value of at least 32 characters containing no whitespace (for example `openssl rand -hex 32`) on every API process serving `/api/v1/auth/mfa` routes, injected from the secret manager and never committed or logged. The background worker does not perform MFA encryption/decryption and does not require either key; the Compose worker services explicitly blank both key variables. `OGNIVAR_MFA_CHALLENGE_MINUTES` defaults to 5 and accepts 1–30. With no current key configured, non-MFA password login remains available, but MFA login for enabled users, login verification for either factor, and enrollment/confirmation/regeneration/disable operations fail closed with HTTP 503; status remains a read-only state lookup.
3. Back up the current MFA encryption key and any active previous key separately from database backups. Never store key material in the repository or in the same backup bundle as the database. A lost or mismatched key means stored TOTP secrets cannot be decrypted; MFA cryptographic operations fail closed with HTTP 503 and the failure does not fall back to password-only login for MFA-enabled users. Restore the matching key material, or follow the lost-key/user-recovery procedure. Backups also contain pending MFA credentials and challenge hashes.
4. **Access management:** MFA login challenges, recovery codes, credentials and passwords must never be placed in tickets, chat or logs. A tenant administrator, support agent or API key cannot reset or bypass another user's MFA; there is no administrative MFA reset endpoint. Password reset keeps MFA enabled and revokes outstanding challenges. Recovery codes are single-use; if a user loses both authenticator and all recovery codes, follow the organisation's pre-agreed identity-verification/manual remediation policy and record the decision and audit evidence. Do not delete a confirmed credential or disable MFA as an ad hoc workaround without an approved, audited process.
5. **Routine key rotation (no indication of compromise):** plan a window in which API instances can be restarted with both keys. Keep all real values in the secret manager; inject them into the operator process environment via your platform's secret injection mechanism rather than typing them on a command line. The commands below are copy-paste-safe only after the bracketed placeholders are supplied from the secret manager; never paste real key values into chat, tickets, shell history or repository files.
   - Before starting, take a consistent database backup/PITR marker and record the current/previous key IDs and secret-manager versions (record IDs/versions, not key values). Back up keys separately from database backups.
   - Configure API processes with `OGNIVAR_MFA_ENCRYPTION_KEY=<current key from secret manager>` and `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS=<previous key from secret manager>`, then restart API processes and confirm health. Both keys must be valid, distinct and at least 32 characters with no whitespace.
   - From a trusted operator host with the same private database access, run the read-only preflight:
     ```bash
     # Placeholders are resolved by the secret manager / deployment environment, not on the command line.
     python -m app.mfa_key_rotation --dry-run
     ```
     Confirm the aggregate JSON reports `complete: true`, expected `eligible` rows, and zero `unknown_key`, `malformed` and `undecryptable`. Do not proceed if preflight fails; investigate and restore matching key configuration.
   - Apply rotation in bounded batches. It is safe to repeat or restart; an interrupted run resumes remaining previous-key envelopes and already-current rows are not rewritten:
     ```bash
     python -m app.mfa_key_rotation --apply --batch-size 100
     ```
     Confirm exit code 0, `complete: true`, zero conflicts/errors and `remaining_previous: 0`. If nonzero, inspect aggregate counts, rerun after resolving locks/errors and do not remove the previous key.
   - Verify retirement before removing the old key:
     ```bash
     python -m app.mfa_key_rotation --verify-retirement
     ```
     Require exit code 0 and `complete: true`. Only then remove `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` from the API environment/secret manager and restart API processes. Keep the retired key only according to your retention/backup policy (old database snapshots may still contain old-key envelopes; restoring such a snapshot requires the matching historical key or a fresh rotation). Verify MFA login for a test MFA account and monitor logs/errors.
   - Rotation never runs automatically at API/worker startup or deployment. Do not run two conflicting rotations with different key sets; concurrent workers using the same key pair are safe because updates are conditional and use row locking/retries.
6. **Compromised MFA key:** treat the old key and all TOTP secrets encrypted under it as exposed. Restrict secret access, record the incident window, rotate keys, and use the re-encryption command if helpful for containment, but re-encryption does **not** restore secrecy of exposed secrets. Coordinate re-enrollment for affected users (disable/re-enroll or enrollment replacement generates new TOTP secrets and recovery codes), revoke or expire affected bearer sessions according to incident policy, and review audit/logs without copying key values into the incident record. There is no administrative MFA reset or password-only bypass.
7. Missing, malformed or mismatched key configuration: inspect the API secret mount and `OGNIVAR_MFA_ENCRYPTION_KEY` / `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` values, restore the matching key material and restart the API. Confirm key-dependent MFA routes no longer return 503 before retrying. Do not delete MFA credentials or tables as a workaround; that destroys MFA protection and recovery data. State whether an expired or missing previous key is needed by inspecting the aggregate `unknown_key`/`malformed`/`undecryptable` counts and `--verify-retirement`.
8. Lost authenticator or recovery-code exhaustion: inspect `GET /api/v1/auth/mfa/status` for enabled state and remaining recovery codes. Regeneration requires the current password plus an unused TOTP code only; a recovery code cannot regenerate recovery codes, and a new set replaces all old codes and is shown once. If the authenticator is lost and no recovery codes remain, there is no application administrative recovery or reset workflow, and password reset keeps MFA enabled; follow the organisation's pre-agreed user-support/identity-verification policy. Operators cannot reconstruct lost recovery codes (only hashes are stored) or decrypt TOTP secrets without the matching encryption key.
9. Disable and re-enroll: a signed-in user disables MFA with `POST /api/v1/auth/mfa/disable` using the current password and a TOTP or recovery code. Disable deletes the credential and recovery codes and revokes outstanding MFA login challenges, but existing bearer sessions remain active; revoke sessions separately for compromise response. Enrollment requires a signed-in user session; starting enrollment again replaces a pending secret, confirmation requires an unused TOTP code, and the ten recovery codes are returned only once. Pending enrollment does not enforce MFA until confirmed. Re-enrollment after a compromised key replaces the secret and recovery codes; existing sessions remain unless revoked separately.
10. **Retention cleanup:** the existing background worker runs bounded cleanup at most every 300 seconds in continuous mode and in each `--once` cycle. It deletes unusable login challenges (expired, consumed or revoked past `OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS`, default 24, range 1–720) and abandoned unconfirmed pending enrollments (updated before `OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS`, default 24, range 1–720, along with attached recovery-code rows), limited to `OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE` (default 500, range 1–5000) per category per pass. Confirmed credentials, active challenges and recently confirmed/replaced credentials are never deleted. Cleanup failures are isolated and logged with structured `mfa.maintenance.failed` events containing only task and error type; monitoring continues. Check worker logs and run the worker `--once` when validating cleanup; do not manually delete MFA tables to force cleanup.
11. Rate-limit and error handling: MFA routes use transport-peer middleware limits plus account-scoped buckets. HTTP 429 includes `Retry-After` and `Cache-Control: no-store`; unavailable rate-limit storage or MFA key/cipher configuration failures return HTTP 503 with `Retry-After: 5`. A wrong TOTP/recovery code, expired/consumed/revoked/unknown challenge returns the generic HTTP 401 challenge detail, and five failed attempts revoke the challenge. Challenge expiry defaults to 5 minutes (`OGNIVAR_MFA_CHALLENGE_MINUTES`). Confirm PostgreSQL/rate-limit health and API key configuration before retrying; do not bypass the limiter.
12. Verification checklist in an approved environment: confirm enrollment returns `secret`/`otpauth_uri` once and status reports pending; confirm with a real authenticator client; confirm ten recovery codes are returned once; verify TOTP login challenge/verify creates a session only after the second factor; verify recovery-code login is single-use; verify regeneration requires password+TOTP; verify disable requires password+second factor; verify existing MFA users must supply `mfa_code` on bootstrap-owner/invitation acceptance; verify password reset revokes outstanding MFA challenges while keeping MFA enabled; verify rotation dry-run is read-only, apply preserves login/recovery/state, and verify-retirement succeeds before key removal; verify worker cleanup leaves active/confirmed state intact. Check that logs and audit events contain no TOTP secrets, TOTP codes, recovery codes, ciphertexts, key values or raw challenge tokens.
13. Test and evidence boundaries: `tests/test_mfa.py`, `tests/test_mfa_key_rotation.py`, `tests/test_mfa_maintenance.py` and `tests/test_mfa_migrations.py` cover SQLite/unit behaviour, CLI/worker integration and SQLite migration upgrade/downgrade. `tests/test_mfa_postgres.py` and `tests/test_mfa_lifecycle_postgres.py` are skipped unless `OGNIVAR_TEST_POSTGRES_URL` points to a localhost disposable database whose name ends in `_test` and the server is PostgreSQL 17; the repository CI workflow configures PostgreSQL 17 and that variable. These automated checks do not validate a live authenticator app, Resend delivery or a production backup restore; perform the approved-environment checklist items above before relying on them. See [docs/multi-factor-authentication.md](multi-factor-authentication.md).

### On-call escalation and paging

1. Create an on-call schedule with active organisation members using `POST /api/v1/on-call/schedules`. Check `GET /api/v1/on-call/schedules/{id}` and confirm `current_on_call` names the expected assignee and rotation window.
2. Attach a service escalation policy with `POST /api/v1/services/{service_id}/escalation-policy`. Verify the ordered steps and delays with the corresponding GET endpoint.
3. Create or update an HTTPS webhook endpoint subscribed to `incident.escalated`. OGNIVAR queues each step through the signed outbox; the receiver or paging provider is responsible for converting it into email, SMS or push notifications. OGNIVAR does not send those channels natively.
4. During an incident, inspect `GET /api/v1/incidents/{incident_id}` for the escalation status, current step, next due time and `escalated` / `escalation_cancelled` timeline events. Inspect the notification-delivery APIs for queued, delivered or dead webhook attempts.
5. Acknowledge the incident to cancel pending escalation immediately. Automatic recovery and policy disable also cancel the pending cursor. If an escalation must be reconfigured, disable the policy first; active runs are cancelled before its steps can be replaced.
6. If an escalation event has `assignment_status=unassigned`, verify the schedule is enabled, its rotation start time has passed, and its member still has an active Owner/Admin/Member membership in the same organisation. Check whether the schedule has any eligible members.

Escalation steps are logical events, not delivery guarantees. The webhook outbox retries failed HTTP delivery; operators must still monitor the receiver and its downstream paging provider.

### Suspected credential exposure

1. Restrict access to the affected ingress/secret immediately.
2. Rotate the exposed secret in the secret manager and deploy the replacement.
3. Revoke affected API keys/sessions where applicable; rotate database credentials if exposed.
4. For webhook/GitHub signing keys, coordinate receiver secret replacement and test signature verification. For `OGNIVAR_IDENTITY_TOKEN_KEY`, rotate after draining or expiring queued identity emails, update API and worker together, and verify new verification/reset messages; existing token hashes remain redeemable until expiry. For `OGNIVAR_MFA_ENCRYPTION_KEY` or `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`, treat TOTP secrets encrypted under the exposed key as exposed, rotate and use `python -m app.mfa_key_rotation` as a containment step if appropriate, and coordinate user re-enrollment (new secrets and recovery codes); re-encryption does not restore secrecy of exposed secrets, and there is no administrative MFA reset.
5. Review audit events and centralised logs without copying secret values into the incident record.
6. Record exposure window, affected tenants/resources and corrective action.

### Suspected outbound request abuse

1. Apply the egress firewall deny policy immediately.
2. Disable affected service checks or webhook endpoints using authorised controls.
3. Review worker logs and audit records; avoid logging sensitive request bodies.
4. Verify private, loopback, link-local and metadata destinations are blocked at the network layer.
5. Re-enable only after ingress, application validation and network controls are confirmed.

## Rollback

See [rollback and forward recovery](operations/rollback-and-forward-recovery.md) for the full decision matrix. Summary:

- Prefer rolling back the application image to the previous immutable digest only when the database schema/data remains compatible and configuration/secrets remain valid.
- Check migration compatibility before rolling back application code; exact compatibility must be demonstrated for the migration pair (no general rolling-safety guarantee is claimed).
- Do not run alembic downgrade as an automatic rollback. A migration may have removed or transformed data. `python -m app.migrations apply` never downgrades.
- Prefer forward-fix when schema/data changes are not backward-compatible; prepare and validate the corrective migration/release on an isolated copy first.
- For Milestone 7.5/7.6 specifically, downgrading revision `0022_mfa_lifecycle_maintenance` drops only the pending-enrollment partial index while preserving MFA data, and downgrading `0021_multi_factor_authentication` drops only the MFA tables. Rolling API code back to a pre-7.5 release while MFA-enabled users exist removes MFA enforcement because the older code ignores MFA tables and issues password-only sessions. Treat such a rollback as a security-impacting change with explicit review; do not use it as an MFA bypass.
- Backup restore is a separate disaster-recovery procedure with data-loss and external side-effect implications, not routine app rollback. For schema-incompatible recovery, follow the migration-specific plan and a verified backup/PITR restore to a new isolated database; when restoring MFA data, restore matching MFA encryption key material separately from its secret-manager backup or MFA operations fail closed with HTTP 503.
- Record old/new image digests, schema revisions, restore point, operator and verification evidence.

## Monitoring and alert ownership

### Prometheus metrics and diagnostics

The API exposes a Prometheus-compatible `GET /metrics` endpoint with `Cache-Control: no-store`. Access checks (`OGNIVAR_METRICS_ENABLED`, `OGNIVAR_METRICS_ALLOWED_HOSTS` defaulting to `127.0.0.1,::1`, and optional `OGNIVAR_METRICS_TOKEN` bearer authentication) run before database session acquisition, so disabled or unauthorized requests do not consume database connections. Requests from untrusted peers have forwarded headers ignored; a trusted proxy can supply client identity through `X-Forwarded-For`, but the effective source must still be in `OGNIVAR_METRICS_ALLOWED_HOSTS`, and a missing token returns 401 while a disallowed client returns 403. Do not assume a trusted proxy makes an external source allowed; block `/metrics` at the public ingress as defense in depth, and configure Prometheus to scrape over a private network or loopback.

| Metric | Type | Labels | Scope & notes |
|---|---|---|---|
| `ognivar_http_requests_total` | Counter | `method`, `route`, `status_class` | Process-local per API replica; unmatched routes use `unmatched` |
| `ognivar_http_request_duration_seconds` | Histogram | `method`, `route`, `status_class` | Process-local request latency in seconds |
| `ognivar_http_requests_in_progress` | Gauge | — | Process-local active HTTP requests |
| `ognivar_queue_diagnostics_available` | Gauge | — | `1` when DB diagnostic queries succeed; `0` on failure (queue gauges omitted) |
| `ognivar_queue_pending_jobs` | Gauge | `category` | Shared DB count (`check_job`, `webhook_notification`, `email_notification`, `escalation`); `email_notification` combines tenant and identity email queues |
| `ognivar_queue_oldest_pending_age_seconds` | Gauge | `category` | Shared DB age of oldest pending item (`0` when empty) |
| `ognivar_queue_expired_leases` | Gauge | `category` | Shared DB count of expired leases (`check_job`, `webhook_notification`, `email_notification`); includes identity email leases |
| `ognivar_notification_deliveries_dead` | Gauge | `channel` | Shared DB count of dead deliveries (`webhook`, `email`); includes identity email deliveries |
| `ognivar_worker_cycles_total` | Counter | `mode`, `outcome` | Process-local per worker (`OGNIVAR_WORKER_METRICS_PORT` if enabled); interrupted cycles use `cancelled` |
| `ognivar_worker_lifecycle_state` | Gauge | `state` | One-hot process lifecycle state (`starting`, `ready`, `draining`, `stopped`, `failed`) |
| `ognivar_worker_ready` | Gauge | — | `1` only after worker initialization succeeds and before shutdown/draining; `0` otherwise |
| `ognivar_worker_startup_total` | Counter | `outcome` | Worker startup attempts (`success`, `failure`) |
| `ognivar_worker_uptime_seconds` | Gauge | — | Seconds since worker process started |
| `ognivar_worker_cycle_duration_seconds` | Histogram | `mode`, `outcome` | Process-local worker cycle duration in seconds |
| `ognivar_worker_jobs_total` | Counter | `category`, `outcome` | Process-local job outcomes (`success`, `retryable_failure`, `permanent_failure`, `cancelled`, `stale`) |
| `ognivar_worker_last_success_timestamp_seconds` | Gauge | — | Unix timestamp of last successful worker cycle (`0` if none) |
| `ognivar_worker_last_progress_timestamp_seconds` | Gauge | — | Unix timestamp of last worker cycle that processed/scheduled work |
| `ognivar_worker_consecutive_failures` | Gauge | — | Consecutive failed worker polling cycles |
| `ognivar_worker_consecutive_job_failures` | Gauge | — | Consecutive failed jobs (`check_job`, `escalation`, `webhook_notification`, `email_notification`) without an execution success |
| `ognivar_worker_category_consecutive_job_failures` | Gauge | `category` | Consecutive failed jobs per execution category (not cleared by unrelated categories) |
| `ognivar_worker_healthy` | Gauge | — | `1` on recent successful/idle cycles with `< 5` consecutive job failures (overall and per category); `0` otherwise |
| `ognivar_database_ready` | Gauge | — | `1` when the latest `/ready` check succeeded, `0` when it failed (emitted once `/ready` is probed) |
| `ognivar_database_ready_last_checked_timestamp_seconds` | Gauge | — | Unix timestamp of the latest `/ready` probe (used to detect stale/missing readiness checks) |
| `ognivar_database_schema_compatible` | Gauge | — | `1` when schema matches the single Alembic head or check is disabled (`not_checked`), `0` on incompatible/unknown schema/failed inspection |
| `ognivar_api_lifecycle_state` | Gauge | `state` | One-hot API lifecycle state (`starting`, `ready`, `draining`, `stopped`, `failed`) |
| `ognivar_api_ready` | Gauge | — | `1` while API lifecycle is `ready`; `0` during startup/draining/stopped/failed |
| `ognivar_api_startup_total` | Counter | `outcome` | API startup attempts (`success`, `failure`) |
| `ognivar_api_startup_duration_seconds` | Histogram | `outcome` | API startup duration in seconds |
| `ognivar_api_uptime_seconds` | Gauge | — | Seconds since API process started |
| `ognivar_backup_events_total` | Counter | `event` | Process-local worker backup lifecycle events (bounded event values; initialized for all allowed events) |
| `ognivar_backup_enabled` | Gauge | — | `1` when scheduled backups are enabled in this worker, `0` otherwise |
| `ognivar_backup_schedule_interval_seconds` | Gauge | — | Configured scheduled backup interval in seconds |
| `ognivar_backup_last_attempt_timestamp_seconds` | Gauge | — | Unix timestamp of last scheduled backup attempt (`0` if none) |
| `ognivar_backup_last_success_timestamp_seconds` | Gauge | — | Unix timestamp of last successful scheduled backup (`0` if none; use for freshness alerts) |
| `ognivar_backup_last_failure_timestamp_seconds` | Gauge | — | Unix timestamp of last failed scheduled backup (`0` if none) |
| `ognivar_backup_consecutive_failures` | Gauge | — | Consecutive failed scheduled backups |
| `ognivar_backup_last_duration_seconds` | Gauge | — | Duration of the last scheduled backup attempt |
| `ognivar_backup_last_run_success` | Gauge | — | `1` if the last scheduled attempt succeeded, `0` if it failed |

Example Prometheus scrape configuration (private network / loopback):

```yaml
scrape_configs:
  - job_name: ognivar-api
    scrape_interval: 15s
    metrics_path: /metrics
    # authorization:
    #   credentials: "<OGNIVAR_METRICS_TOKEN>"
    static_configs:
      - targets: ["127.0.0.1:8000"]

  # Optional: when scraping a containerised worker over a private Docker/VPC network,
  # set OGNIVAR_WORKER_METRICS_PORT=9101, OGNIVAR_WORKER_METRICS_HOST=0.0.0.0,
  # OGNIVAR_METRICS_TOKEN=<secret>, and OGNIVAR_METRICS_ALLOWED_HOSTS=<private-cidr>.
  # Do not publish the worker metrics port to the host or public internet.
  - job_name: ognivar-worker
    scrape_interval: 15s
    metrics_path: /metrics
    authorization:
      credentials: "<OGNIVAR_METRICS_TOKEN>"
    static_configs:
      - targets: ["worker:9101"]
```

Example operational PromQL queries:

```promql
# Fleet-wide HTTP request rate by route and status class
sum by (route, status_class) (rate(ognivar_http_requests_total[5m]))

# Fleet-wide HTTP 5xx error ratio
sum(rate(ognivar_http_requests_total{status_class="5xx"}[5m]))
  / clamp_min(sum(rate(ognivar_http_requests_total[5m])), 1e-9)

# p95 HTTP request latency across API replicas
histogram_quantile(0.95, sum by (le, route) (rate(ognivar_http_request_duration_seconds_bucket[5m])))

# Oldest queued check job age (seconds)
max(ognivar_queue_oldest_pending_age_seconds{category="check_job"})

# Age of last successful scheduled backup (seconds; 0 timestamp means none yet)
time() - ognivar_backup_last_success_timestamp_seconds

# Backup failure events by bounded category in the last 15 minutes
sum by (event) (increase(ognivar_backup_events_total{event=~"failed|verification_failed|upload_failed|encryption_failed|decryption_failed|scheduling_failed|retention_failed|storage_unavailable|recovery_validation_failed"}[15m]))
```

Operational limitations:
- HTTP and worker metrics are process-local. Aggregate across API replicas in Prometheus (`sum by (...)`), and do not treat a single replica's `/metrics` as fleet-wide totals.
- Labeled Counter/Histogram series (for example, `ognivar_http_requests_total` or `ognivar_worker_jobs_total`) are emitted only after a label combination is observed; alert rules should account for missing initial series (e.g. `or vector(0)` where appropriate).
- Queue diagnostics run 12 aggregate index-backed queries per scrape with a 2-second PostgreSQL `statement_timeout`. Keep scrape intervals reasonable (15s–30s), and note that `dead` notification counts scan the `dead` index slice; if DB diagnostics fail or time out, `ognivar_queue_diagnostics_available` is `0` and queue gauges are omitted rather than reported as `0`.
- Application metrics do **not** replace external synthetic monitoring, alert routing, backups or infrastructure-level host/database observability.

### Recommended alerts

Configure alerts in the hosting/observability platform for:

- `ognivar_queue_diagnostics_available == 0` (database diagnostic query failures).
- API liveness/readiness failures (`ognivar_api_ready == 0`, `ognivar_api_startup_total{outcome="failure"}`, `ognivar_database_schema_compatible == 0`) and elevated 5xx/429 rates (`rate(ognivar_http_requests_total{status_class="5xx"}[5m])`).
- TLS certificate expiry and ingress upstream failures.
- API/worker container restarts, crash loops, `ognivar_worker_ready == 0`, `ognivar_worker_startup_total{outcome="failure"}` or `ognivar_worker_healthy == 0` or `ognivar_worker_consecutive_failures > 0`.
- Database availability, connection saturation, storage pressure and backup/PITR failures.
- Scheduled backup health: `ognivar_backup_consecutive_failures > 0`, stale `ognivar_backup_last_success_timestamp_seconds` relative to `ognivar_backup_schedule_interval_seconds`, `ognivar_backup_events_total` verification/upload/encryption/decryption/storage/recovery-validation/scheduling/retention failures, and provider backup/PITR failures. Repository rules cover `OgnivarBackupConsecutiveFailures`, `OgnivarBackupStale`, `OgnivarBackupRetentionFailures` and `OgnivarBackupSecurityOrStorageFailures` (the last includes `scheduling_failed`).
- `ognivar_queue_oldest_pending_age_seconds`, `ognivar_queue_expired_leases > 0` and `ognivar_notification_deliveries_dead`.
- Sudden changes in monitored service count, check failure rate or telemetry ingestion volume.
- Public status API availability and unexpected changes to published service selection.

Assign an owner, severity, notification route and response target to every alert before launch. Set thresholds from observed baseline load and agreed SLOs.

### Version-controlled alert rules and local Prometheus

Alert rules live in `monitoring/alerts/ognivar-alerts.yml` and are scraped by `monitoring/prometheus.yml` (using `prom/prometheus:v3.2.1`). The repository currently defines 4 rule groups / 25 rules, including lifecycle/startup/schema alerts (`OgnivarApiNotReady`, `OgnivarApiStartupFailed`, `OgnivarApiSchemaIncompatible`, `OgnivarWorkerNotReady`, `OgnivarWorkerStartupFailed`). Synthetic rule tests prove evaluation only; alert routing/delivery must be configured and verified externally.

Start the optional local monitoring stack (Prometheus is gated behind the `monitoring` Compose profile, binds only to `127.0.0.1:9090`, and uses static IP `172.30.10.10` on the `monitoring` bridge network `172.30.10.0/24`):

```bash
# 1. Create a local, untracked bearer token file readable by the Prometheus container (uid 65534)
mkdir -p monitoring/secrets
umask 022
printf '%s' 'replace-with-a-random-metrics-token' > monitoring/secrets/metrics_token

# 2. Export the same token and enable worker metrics in the Compose environment
export OGNIVAR_METRICS_TOKEN='replace-with-a-random-metrics-token'
export OGNIVAR_METRICS_ALLOWED_HOSTS='127.0.0.1,::1,172.30.10.10'
export OGNIVAR_WORKER_METRICS_HOST='0.0.0.0'
export OGNIVAR_WORKER_METRICS_PORT='9101'

# 3. Start the stack with the optional monitoring profile
docker compose --profile monitoring up -d
```

`docker-compose.yml` mounts `monitoring/secrets/metrics_token` read-only to `/run/secrets/ognivar_metrics_token`, configures `api` and `worker` with `OGNIVAR_METRICS_ALLOWED_HOSTS=127.0.0.1,::1,172.30.10.10`, and publishes no host ports on `worker`. Do not broaden `OGNIVAR_METRICS_ALLOWED_HOSTS` to `172.16.0.0/12` or commit `monitoring/secrets/metrics_token`.

Validate configuration and synthetic alert rule tests locally (mounting a temporary token file for `promtool check config`):

```bash
docker run --rm --entrypoint promtool -v "$PWD/monitoring:/etc/prometheus:ro" -v "$PWD/monitoring/secrets/metrics_token:/run/secrets/ognivar_metrics_token:ro" prom/prometheus:v3.2.1 check config /etc/prometheus/prometheus.yml
docker run --rm --entrypoint promtool -v "$PWD/monitoring:/etc/prometheus:ro" prom/prometheus:v3.2.1 check rules /etc/prometheus/alerts/ognivar-alerts.yml
docker run --rm --entrypoint promtool -v "$PWD/monitoring:/etc/prometheus:ro" prom/prometheus:v3.2.1 test rules /etc/prometheus/tests/ognivar-alerts.test.yml
```

Severity definitions:
- `critical`: Immediate operator attention required (service/worker down, readiness/diagnostics failing, >5% 5xx rate).
- `warning`: Degraded performance or backlog needing timely investigation before customer impact escalates.

### Alert runbooks

#### API not ready
- **Alerts:** `OgnivarApiNotReady`, `OgnivarApiStartupFailed`, `OgnivarApiReadinessFailing`.
- **Checks:** Inspect `/health` (process liveness), `/ready` (503 generic detail), `/status` (`lifecycle.state`, `components.database`, `components.schema`, `release`), and sanitized startup/readiness logs (`api.startup.failed`, `api.startup.completed`, `api.readiness.failed`). Check `ognivar_api_ready`, `ognivar_api_startup_total`, `ognivar_api_lifecycle_state`, `ognivar_database_ready`, `ognivar_database_schema_compatible`, target scrape `up`. A draining instance intentionally serves 503 during shutdown; coordinate LB deregistration and stop grace (`OGNIVAR_SHUTDOWN_GRACE_SECONDS` vs Compose `stop_grace_period` 45s).
- **Recovery:** If startup failed for `configuration_invalid`, fix injected settings (never disable production validation); for `database_unavailable`, restore DB/network/TLS/pool capacity; for schema mismatch, run migration preflight and controlled apply, then restart; for a wedged or draining instance beyond grace, restart/rollback the image only after checking schema compatibility.

#### Schema incompatible
- **Alerts:** `OgnivarApiSchemaIncompatible`, `OgnivarWorkerStartupFailed`/`OgnivarWorkerNotReady` where applicable, migration preflight failure codes.
- **Checks:** Run `python -m app.migrations preflight --json` and inspect `current_revision`, `repository_head`, classification and exit code (`0` current, `10` upgrade required (including an empty fresh database reported as `fresh_database`), `11` multiple heads, `12` unknown/unversioned non-empty revision, `13` connection failure, `14` config/Alembic failure). Confirm the deployed image/schema pair and `OGNIVAR_SCHEMA_COMPATIBILITY_CHECK`; production validation rejects disabled schema checks. Do not bypass readiness fail-closed behavior or run implicit table creation in API replicas.
- **Recovery:** Take/verify the agreed backup, complete `python -m app.migrations apply` once from the dedicated migration job/operator (advisory lock; no downgrades), verify head `0023_browser_onboarding` (or the release's documented head), restart API/worker and re-run `/ready` plus smoke. If an incompatible application rollback is needed, use the rollback/forward-fix procedure; never downgrade blindly or restore backups as routine rollback.

#### Worker not ready
- **Alerts:** `OgnivarWorkerNotReady`, `OgnivarWorkerStartupFailed`, `OgnivarWorkerTargetMissing`, `OgnivarWorkerHeartbeatStale`.
- **Checks:** Inspect sanitized `worker.startup.failed`, `worker.cycle.failed`, `worker.shutdown.*` logs; verify `/status` is API-only so use worker metrics/logs for worker state. Check `ognivar_worker_ready`, `ognivar_worker_lifecycle_state`, `ognivar_worker_startup_total`, `ognivar_worker_healthy`, scraped `up{job="ognivar-worker"}`, database reachability/schema compatibility, config validity for the worker role, and whether the worker is exiting/restarting due to failed startup.
- **Recovery:** Fix worker configuration/database/schema/network issue, apply migration before starting workers, restart cleanly with adequate stop grace so cancellation completes session cleanup/lock release and interrupted cycles are recorded as `cancelled`; confirm only the intended scheduler owns scheduled backup work and `ognivar_worker_ready == 1`.

#### Worker unavailable
- **Alerts:** `OgnivarWorkerTargetMissing`, `OgnivarWorkerHeartbeatStale`, `OgnivarWorkerCycleFailures`, `OgnivarQueueExpiredLeases`.
- **Checks:** Verify worker container state, `docker compose logs worker`, database connectivity, and `ognivar_worker_last_success_timestamp_seconds`. Idle workers still complete polling cycles and keep `ognivar_worker_healthy == 1`; only stale, failing, or persistently erroring workers trigger alerts.
- **Recovery:** Resolve DB/egress issues, restart a single worker if wedged (leases recover abandoned work), and confirm `ognivar_worker_healthy == 1`.

#### Persistent worker job failures
- **Alerts:** `OgnivarWorkerPersistentJobFailures`, `OgnivarWorkerCategoryJobFailures`, `OgnivarWorkerPermanentJobFailures`.
- **Checks:** Inspect `ognivar_worker_category_consecutive_job_failures` and structured worker logs (`error_type`) to isolate whether failures are in `check_job`, `webhook_notification`, `email_notification`, or `escalation`.
- **Recovery:** Verify outbound DNS/egress, downstream receiver health, or provider credentials (`OGNIVAR_EMAIL_API_KEY`).

#### API error rate elevated
- **Alert:** `OgnivarApiHighErrorRate` (excludes `/metrics`).
- **Checks:** Filter JSON logs by `event=http.request.completed` and `status_code>=500`, correlate via `request_id`, and check `/ready` and database pool saturation.

#### API latency elevated
- **Alert:** `OgnivarApiHighLatency` (excludes `/metrics`).
- **Checks:** Inspect `duration_ms` in `http.request.completed` logs, PostgreSQL slow queries/locks, and `DATABASE_POOL_SIZE` saturation.

#### Webhook queue backlog
- **Alerts:** `OgnivarWebhookQueueBacklog`, `OgnivarQueueOldestPendingAgeHigh`.
- **Checks:** Check `ognivar_queue_pending_jobs` and `ognivar_queue_oldest_pending_age_seconds`; verify worker is running and not blocked on slow webhook receivers (bounded by `WEBHOOK_TIMEOUT_SECONDS`).

#### Webhook delivery failures
- **Alerts:** `OgnivarWebhookDeliveryFailures`, `OgnivarDeadNotificationDeliveriesPresent`.
- **Checks:** Inspect tenant delivery summaries/history via the API and worker logs (`error_type`); dead deliveries require explicit operator/tenant review and bounded manual retry.

#### Database or diagnostics failure
- **Alerts:** `OgnivarApiReadinessFailing`, `OgnivarQueueDiagnosticsUnavailable`.
- **Checks:** Verify `/ready`, PostgreSQL compute/pool health, and whether the 2-second diagnostic `statement_timeout` was exceeded.

#### Backup failures
- **Alerts:** `OgnivarBackupConsecutiveFailures`, `OgnivarBackupStale`, `OgnivarBackupSecurityOrStorageFailures`; structured log event `backup.alert.raised`.
- **Checks:** Inspect `ognivar_backup_consecutive_failures`, `ognivar_backup_last_success_timestamp_seconds`, `ognivar_backup_last_attempt_timestamp_seconds`, `ognivar_backup_last_run_success`, `ognivar_backup_events_total{event=...}` and `backup.scheduled.*`/`backup.scheduling.failed` logs. On the worker state volume inspect `state.json` (sanitized error code/message, last artifact, key ID) and `runs.jsonl`. Verify backup storage availability/credentials/TLS, disk capacity, direct source URL (`OGNIVAR_BACKUP_SOURCE_ENV`), PostgreSQL client compatibility, backup encryption key availability/separation, and whether another worker holds the coordination lock. For recurring `scheduling_failed` configuration errors, check `throttled`/`retry_after_seconds`/`suppressed_failure_count` in scheduler results and logs; fix/inject configuration environment variables—corrected configuration is detected and clears backoff on the next cycle without restarting merely to reset throttling. For `backup_interrupted`, check worker restarts/stop grace and preserve state; do not manually delete state/lock files while a run is active. For `encryption_failed`/`decryption_failed`/verification failures, verify configured key ring/current/previous IDs and artifact integrity; never log or paste key material or plaintext. After a worker restart, remember backup gauges are hydrated from persisted state but remain process-local; inspect the worker that owns scheduling and the shared state volume rather than assuming another replica's zero gauges are authoritative.
- **Recovery:** Restore storage/credential/network/key prerequisites, confirm only one scheduled backup should run, rerun a manual verified backup or wait for next due interval, and validate with `python -m app.backup verify` and a fresh isolated rehearsal using `rehearse`. Never mark failed backups successful manually or delete incomplete objects to hide errors.

#### Backup retention failures
- **Alert:** `OgnivarBackupRetentionFailures`.
- **Checks:** Inspect `ognivar_backup_events_total{event="retention_failed"}`, worker `backup.retention.failed` logs, `state.json` `last_retention`, and `retention-audit.jsonl` deletion records/outcomes. Verify storage availability/permissions, configuration validation, and whether revalidation preserved objects because manifest bytes/artifact metadata changed, verification failed, or backup encryption keys were unavailable. Storage unavailability during candidate inspection fails the run rather than silently skipping backups; unexpected retention exceptions are contained and reported as `retention_unexpected_error` without turning an already-published successful backup into a failure.
- **Recovery:** Resolve storage/key issues, run `python -m app.backup retention` in dry-run mode to review protected/expired/candidate counts, then apply explicitly with `--apply` only after validation. Partial deletion outcomes (artifact deleted, manifest retained) must be investigated; never delete manifests/artifacts manually without verifying storage state. Keep backup encryption keys until retained backups no longer depend on them.

## Operator record

For each release or restore drill, record:

- UTC start/end time and operator.
- Repository commit/image digest and Alembic revision.
- Environment and region (never credentials).
- Backup scheduler/configuration status, last successful backup timestamp/age, backup encryption key ID(s) and storage backend verification (never key material or credentials).
- Backup/PITR reference and restore/rehearsal verification, rehearsal classification/target scope, verification and encryption results, database/app consistency results, measured restore/total durations and limitations.
- Ingress/rate-limit/egress verification results.
- Health/readiness and synthetic-check results.
- MFA migration, key/backup separation, rotation dry-run/apply/verify results, retirement verification and worker cleanup results when MFA is enabled or rotated (record aggregate counts and key versions/IDs, never key material).
- Incidents, follow-up actions and approval to proceed.
