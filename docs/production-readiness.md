
# Production readiness and security checklist

**Status:** Engineering review and deployment requirements documented. This document does not certify a deployed environment or authorise public exposure.

## Scope and current assessment

Milestone 7.1 reviews the repository's current controls and records the infrastructure work required before a first public deployment. The application already provides tenant-scoped API keys and sessions, role-derived permissions, Argon2id password hashing, hashed session/invitation/API-key/identity-token storage, email verification and enumeration-safe password recovery, password-first multi-factor authentication with TOTP and single-use recovery codes, audit events, DNS-pinned outbound HTTP checks, signed webhook delivery, privacy-limited public status JSON read models and PostgreSQL-backed durable queues.

Milestone 7.5 adds backend MFA (revision `0021_multi_factor_authentication`). Milestone 7.6 adds operator-driven encryption-key rotation, retirement verification and bounded worker cleanup of unusable challenges and abandoned pending enrollments (revision `0022_mfa_lifecycle_maintenance`). Milestone 7.7 adds operator-managed PostgreSQL logical backup tooling with manifests/checksums, integrity verification, guarded isolated restoration, recovery smoke validation, conservative local retention and PostgreSQL 17 CI/local rehearsal coverage. Milestone 7.8 extends this with production backup infrastructure: local and S3-compatible storage abstraction, streaming AES-256-GCM authenticated backup encryption with a current/previous key ring and one-way key identifiers, validated environment configuration and `.env` documentation, worker-integrated scheduling with PostgreSQL advisory/file locking and persisted state/ledger, storage-aware conservative retention/audit records, a repeatable isolated recovery rehearsal/report command and Prometheus backup alert rules; no schema migration was required. CI runs PostgreSQL 17 integration, Compose validation and Docker runtime checks including PostgreSQL backup client tools; live S3-compatible storage, live Neon provider PITR/branches, production-data restore drills and live authenticator-app/Resend delivery are not claimed by this checklist.

The following controls remain external or incomplete and must be implemented and verified in the chosen hosting environment:

| Control | Current repository position | Required before public exposure |
|---|---|---|
| HTTPS and HSTS | TLS terminates outside FastAPI | Use a managed certificate at the trusted ingress; redirect HTTP to HTTPS; add HSTS only after HTTPS is confirmed for the entire hostname scope. |
| Request throttling | PostgreSQL-backed fixed-window limits protect login, bootstrap, invitation acceptance, email verification, password recovery and MFA routes. Login, identity and MFA routes also have HMAC-pseudonymised account buckets; source-address buckets remain in place. | Keep global and per-client limits at a trusted reverse proxy/API gateway. Application limits complement, but do not replace, ingress protection. |
| Multi-factor authentication | Password-first TOTP and single-use recovery-code MFA is implemented as backend APIs, with AES-256-GCM encrypted TOTP secrets, hashed recovery codes/challenge tokens, challenge expiry and failure limits, account MFA buckets and fail-closed key-dependent cryptographic/limiter errors. An operator command rotates envelopes from the previous to the current key with dry-run, bounded apply and retirement verification; the worker performs bounded cleanup of unusable challenges and abandoned unconfirmed enrollments. Limited to TOTP/recovery codes; no browser UI, administrative MFA reset, HTTP key rotation endpoint, automatic startup rotation or external identity provider. | Provision and back up `OGNIVAR_MFA_ENCRYPTION_KEY` separately from database backups, verify MFA enrollment/login/recovery-code/disable flows with a real authenticator client in the target environment, rehearse the documented key rotation and retirement procedure, document user re-enrollment/incident response for key compromise and accept the no-admin-reset limitation. |
| Trusted proxy headers | Uvicorn proxy-header middleware is configured with an explicit IP/CIDR allowlist; settings validation rejects invalid entries, wildcards and all-address networks. Defaults trust loopback only. | The ingress must overwrite forwarded headers. Set OGNIVAR_TRUSTED_PROXY_HOSTS to the exact private ingress addresses that connect directly to the API. |
| Network egress | Application DNS pinning is not a network boundary | Enforce an independent egress firewall for API and worker workloads. Deny private, loopback, link-local, metadata and other non-public destinations. |
| Database security | Neon TLS verification is enforced; Psycopg connection establishment is bounded; direct/local PostgreSQL uses a bounded SQLAlchemy pool and Neon PgBouncer uses NullPool. | Tune pool budgets per process, use least-privilege app and migration roles, restrict network access, keep direct migration credentials out of API/worker containers and rotate credentials. |
| Backups and recovery | Operator CLI (`python -m app.backup create/verify/restore/rehearse/smoke/retention`) and optional worker scheduling provide custom-format `pg_dump` backups through a local or S3-compatible storage abstraction with non-secret v1/v2 manifests, streaming AES-256-GCM backup encryption with current/previous key ring and one-way key IDs, validated environment configuration, atomic local publication/verified object upload, integrity/encryption/archive verification, fail-closed isolated restoration guards, repeatable isolated rehearsal readiness reports, recovery smoke checks, storage-aware conservative retention with deletion audit records and Prometheus backup alerts. Worker scheduling uses PostgreSQL advisory locks (file-lock fallback), persistent state/ledger files, interrupted-run recovery, graceful stop checks and optional post-success retention; it is disabled by default and requires no separate scheduler framework. Docker/Compose include PostgreSQL client tools and a named backup volume. CI and local PostgreSQL 17 tests exercise synthetic encrypted round trips, corruption/failure paths, matching/mismatched MFA and backup keys, retention scheduling/concurrency and worker/API smoke checks. Live S3-compatible providers, Neon, provider PITR and off-host production storage remain external. Database backups include encrypted MFA TOTP secrets, recovery-code hashes and login-challenge hashes; MFA encryption keys remain separate from backup encryption keys and database backups. See [disaster recovery](disaster-recovery.md). | Configure an approved encrypted off-host backup destination (local volume or validated S3-compatible bucket with access controls), encryption key manager and separate backup/MFA key backups; enable scheduling with a persistent state volume and approved retention/audit policy; set recovery objectives and measure backup age/RTO in the target environment; configure and verify provider PITR/snapshots where applicable; validate live S3-compatible endpoint/TLS/checksum/lifecycle behavior and hosted Neon connectivity/roles/scale; perform and record a production-scale isolated `rehearse` run with matching backup/MFA keys and clear distinction from actual production recovery. |
| Secrets | Environment variables are used; example files contain placeholders and document all backup settings. MFA key variables must be at least 32 characters with no whitespace; only one previous MFA key is supported. Backup encryption keys are independent 32-byte keys (base64/base64url/64 hex) with one optional previous key; S3 credentials are optional and only required for the S3 backend. Key rotation is an explicit operator action (never automatic at startup or deploy); MFA re-encryption uses `python -m app.mfa_key_rotation --dry-run|--apply|--verify-retirement`, while backup rotation uses a new current/previous key ring as documented. | Use the hosting platform's secret manager for database URLs, S3 credentials, backup encryption keys and MFA keys; inject them via environment variables, never images/source/logs/command lines. Never deploy example values or commit real credentials. Keep backup encryption keys separate from MFA keys and backup archives, define and rehearse backup/MFA key rotation, backup, retirement verification and compromise procedures, and do not enable production scheduling/object storage until the external secret-management boundary is configured. |
| Observability | Liveness/readiness routes, structured JSON logs, Prometheus-compatible `/metrics` (HTTP, worker, bounded queue diagnostics, backup events and last success/attempt/failure/consecutive-failure gauges) restricted to loopback by default, traceback-bearing worker logs and 4 Prometheus rule groups/20 rules including backup failure/staleness/retention/security-storage alerts exist. | Restrict `/metrics` to private scrapers/trusted ingress (never expose publicly), configure optional `OGNIVAR_METRICS_TOKEN`, centralise logs, route backup alert logs/Prometheus alerts to an owned on-call destination, monitor backup staleness and consecutive failures, and alert on restarts, readiness failures, `ognivar_queue_diagnostics_available == 0`, queue age/depth, expired leases, dead deliveries and database capacity. Application metrics do not replace external monitoring, alert routing, backups or infrastructure-level observability. |
| Browser protections | No first-party browser frontend or cookie-based session is shipped. Public status data is a JSON read model; authenticated API access uses explicit bearer/API-key credentials. | Any separately hosted client must implement HTTPS, CSP, session storage/cookie, CSRF and output-escaping controls independently. |

## Findings from the repository review

1. **Rate limiting is layered.** The application applies shared PostgreSQL-backed fixed-window limits to sensitive routes, with HMAC-pseudonymised account throttling for login, verification requests, password reset requests and MFA operations. A trusted edge must still enforce global and per-client limits before traffic reaches FastAPI.
2. **Bootstrap provisioning is disabled by default in production.** `OGNIVAR_BOOTSTRAP_ENABLED=false` blocks default-key issuance, organisation creation and first-owner setup even when a valid bootstrap key is supplied. Enable it only for a controlled provisioning window, then disable it again and restart the API. Development remains enabled by default.
3. **The Neon Compose API is loopback-bound by default.** The API port is published on 127.0.0.1 only, with a database-backed readiness health check and a 45-second stop grace period. A same-host reverse proxy can connect to it; a remote/container ingress needs a private network path and firewall rules rather than a public API listener.
4. **Outbound destination validation is not a firewall.** DNS pinning rejects non-public targets at the application layer, but production network policy must independently deny internal and metadata ranges. Apply the policy to every process that can initiate user-influenced outbound requests, especially the worker.
5. **Restore/rehearsal evidence is synthetic, not production.** CI and local PostgreSQL 17 tests back up a disposable database, verify artifacts, corrupt and truncate them, exercise encryption/decryption/key-rotation and missing-key failures, test local/S3-compatible storage behavior with test doubles, reject unsafe scheduled/retention cases, restore into a separate disposable database, validate schema/Alembic revision, synthetic MFA matching/wrong/missing keys, worker smoke behavior without external calls and in-process API flows, emit isolated rehearsal reports with production flags false, and destroy the databases. CI does not have production data, live S3-compatible storage, live Neon, provider PITR or production secrets. A successful local/CI rehearsal is not actual production recovery; the operator must still run and record a production-scale isolated rehearsal in the target environment with real storage/network/keys, including separate recovery of matching MFA and backup encryption keys, and measure real backup age/RTO.
6. **Browser security is client-owned.** The repository no longer ships a browser frontend or stores bearer credentials in browser storage. Any separately hosted console must choose and document its own session/cookie, CSRF, CSP and output-escaping design; the API continues to accept bearer sessions or scoped API keys. There is no first-party MFA enrollment or QR-rendering UI; clients must render `otpauth_uri` or handle the TOTP secret and recovery codes securely.
7. **MFA key management and user recovery are operator-owned.** TOTP secrets use an environment-managed AES-256-GCM key with optional one previous key during rotation; there is no KMS/HSM integration, no HTTP rotation endpoint, no automatic key rotation on startup/deploy and no administrative MFA reset workflow. Re-encryption via `python -m app.mfa_key_rotation` preserves access during routine rotation but does not restore secrecy if a key was compromised. Losing matching key material prevents TOTP decryption and MFA login fails closed with 503; losing both an authenticator and all recovery codes has no application recovery bypass. Re-encrypting secrets after compromise does not make exposed TOTP secrets secret again; require affected users to re-enroll. Define key backup, rotation/re-encryption, retirement verification, incident response and user support procedures before enabling MFA for users.

## Required ingress controls

Put FastAPI behind a maintained reverse proxy or API gateway. The ingress must:

- Terminate modern TLS, renew certificates automatically and redirect HTTP to HTTPS.
- Set forwarded protocol, client address and host headers itself; discard untrusted incoming forwarded headers.
- Permit access to the API listener only from the ingress.
- Apply a global request limit and stricter per-client limits to expensive or sensitive routes, including routes already protected by the application limiter.
- Return HTTP 429 when a limit is exceeded and avoid logging request bodies or credentials.
- Set HSTS only after the hostname is HTTPS-only and all relevant subdomains are ready for the selected includeSubDomains policy.
- Preserve webhook request bodies exactly; signature verification depends on the raw body.
- Set request-body and request-time limits appropriate to bounded telemetry and webhook payloads.

Example Nginx policy fragment (illustrative; adapt and test in the correct http/server contexts):

    # Inside http {}. Starting values only; tune to observed legitimate traffic.
    limit_req_zone $binary_remote_addr zone=ognivar_general:10m rate=20r/s;
    limit_req_zone $binary_remote_addr zone=ognivar_login:10m rate=5r/m;
    limit_req_zone $binary_remote_addr zone=ognivar_bootstrap:10m rate=2r/m;
    limit_req_status 429;

    server {
        location = /api/v1/auth/login {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_login burst=5 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location ~ ^/api/v1/auth/(email-verification|password-reset|mfa)/ {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_login burst=5 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/auth/bootstrap-owner {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/bootstrap/default-key {
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/organizations {
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location / {
            limit_req zone=ognivar_general burst=40 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
    }

This fragment is not a complete virtual host: production configuration must also define TLS, upstream health, timeouts, forwarding headers and access logging. The example applies a stricter limit to the invitation-acceptance route, identity verification/recovery routes and MFA login/management routes as well. IP limits alone do not prevent distributed abuse; add account/organisation controls at a gateway or dedicated rate-limit service. If multiple ingress instances are used, use shared counters rather than independent local buckets.

Do not enable proxy-header trust for arbitrary client networks. Uvicorn must trust only the actual proxy address(es); never use an unrestricted trusted-host setting on a publicly reachable listener.

## Network and workload isolation

- Keep the API and worker in private application networks. Expose only the ingress.
- Permit API egress only to the database and explicitly approved dependencies.
- Permit worker egress to the database, DNS resolver and required public HTTP/HTTPS destinations. Apply an independent deny policy for private, loopback, link-local, IPv6 unique-local, IPv4-mapped private, multicast, reserved and cloud metadata destinations.
- Enforce destination restrictions at the network layer; do not assume application DNS checks are sufficient.
- Restrict database ingress to application and migration workloads. Do not expose PostgreSQL publicly.
- Run API and worker as non-root users, use read-only filesystems where practical, drop unnecessary Linux capabilities and keep images patched.
- Keep migration credentials separate from runtime credentials. API and worker receive only the pooled application URL; the migration job alone receives the direct URL.

## Secret management and rotation

Required secrets include DATABASE_URL, DATABASE_URL_UNPOOLED for migrations only (and a dedicated direct backup URL such as OGNIVAR_BACKUP_SOURCE_DATABASE_URL when scheduled backups use a separate least-privilege role), OGNIVAR_BOOTSTRAP_KEY, OGNIVAR_BOOTSTRAP_ENABLED, OGNIVAR_WEBHOOK_SIGNING_KEY, OGNIVAR_GITHUB_INTEGRATION_KEY, OGNIVAR_IDENTITY_TOKEN_KEY, OGNIVAR_MFA_ENCRYPTION_KEY, optional OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS during a rotation window, OGNIVAR_BACKUP_ENCRYPTION_KEY and optional OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS, S3 backend credentials `OGNIVAR_BACKUP_S3_ACCESS_KEY`/`OGNIVAR_BACKUP_S3_SECRET_KEY`/optional `OGNIVAR_BACKUP_S3_SESSION_TOKEN` when `s3` storage is selected, and, when email delivery is enabled, OGNIVAR_EMAIL_API_KEY. Also configure the non-secret OGNIVAR_PUBLIC_ACTION_BASE_URL for identity action links, OGNIVAR_MFA_CHALLENGE_MINUTES (default 5, range 1–30) for MFA login challenge lifetime, and the documented `OGNIVAR_BACKUP_*` backup configuration variables.

- Generate secrets with a cryptographically secure generator; do not use example placeholders.
- Inject secrets from the deployment secret manager, not source control, image layers, command-line arguments or public build logs.
- Restrict secret read access to the smallest set of workloads and operators.
- Assign an owner and rotation procedure for every secret.
- Treat signing-key rotation as coordinated: existing derived webhook secrets depend on the configured signing key, so coordinate receiver updates and verify deliveries after rotation.
- Keep `OGNIVAR_IDENTITY_TOKEN_KEY` stable and shared between API and worker. Drain or let queued identity emails expire before rotating it, because queued deliveries derive the raw token at send time; already-issued token hashes remain redeemable. Configure a separate key rather than relying on the bootstrap key, which the Compose worker deliberately leaves blank.
- Configure `OGNIVAR_PUBLIC_ACTION_BASE_URL` as an absolute HTTPS base URL with no credentials, query string or fragment. Never accept redirect URLs from API callers; links are built only from this configured value.
- Configure `OGNIVAR_MFA_ENCRYPTION_KEY` as a random value of at least 32 characters containing no whitespace on API processes serving `/api/v1/auth/mfa` routes and on the operator host/process running rotation. Settings validation rejects too-short or whitespace-containing values when set. The background worker does not perform MFA encryption/decryption and does not require either key; both Compose worker services explicitly blank both MFA key variables.
- Back up the current and any previous MFA encryption keys separately from database backups, never in the same backup bundle or repository. Restoring the database without matching key material makes TOTP-protected MFA operations fail closed with 503. Re-encryption does not change this: an envelope can only be decrypted with the key identified by its envelope key ID.
- Keep backup encryption keys independent from MFA recovery material, MFA encryption keys, database credentials, signing keys and S3 credentials. Store `OGNIVAR_BACKUP_ENCRYPTION_KEY` / `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` in the secret manager, never with backup archives or in manifests, and never use `OGNIVAR_MFA_ENCRYPTION_KEY` as a backup key. Only one previous backup key is supported; retain old keys until no retained backup depends on those key IDs, and configure/verify key availability before verification, retention, restore or rehearsal. Repository code reads secrets only from environment variables and does not integrate a KMS/Vault; production must supply secret management and secure key backup externally.
- Rotate MFA keys by setting the new value as `OGNIVAR_MFA_ENCRYPTION_KEY` and the old value as `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` (only one previous key is supported; a previous key alone does not work), then restart the API processes. Run the operator command shown in the [Operations runbook](operations-runbook.md): `--dry-run` is read-only, `--apply` re-encrypts in bounded concurrency-safe batches, and `--verify-retirement` must succeed before removing `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`. The runbook uses placeholders and shell history-safe guidance; never pass real secrets on command lines, in chat or in source control.
- If the MFA key is exposed, treat old TOTP secrets as disclosed. Rotate keys, re-encrypt only as a containment step, coordinate user re-enrollment (which generates new secrets and recovery codes) and incident response; re-encryption alone does not restore secrecy of an exposed key or secrets. There is no administrative MFA reset.
- Never log or audit raw TOTP secrets, TOTP codes, recovery codes or `ogmc_` challenge tokens. Secrets and one-time codes are returned only in `Cache-Control: no-store` responses or stored as ciphertext/SHA-256 hashes.
- Identity email delivery requires Resend credentials plus the identity token key and public action base URL. Missing configuration leaves identity messages queued and does not block unrelated monitoring; do not claim delivery is enabled until configured and verified in the target environment.
- Rotate database credentials and revoke old credentials after confirming the new credentials work.
- Restrict bootstrap endpoints at the network edge. Keep the bootstrap secret out of the worker environment. Production defaults to `OGNIVAR_BOOTSTRAP_ENABLED=false`; enable it only during a controlled provisioning window, disable it again and restart the API after provisioning. Rotate the bootstrap secret according to deployment policy.
- Never paste production secrets into issues, pull requests, logs or chat.

## Database and migration safeguards

- Use separate least-privilege database roles for runtime and schema migration. Runtime should not own the schema or have DDL privileges unless explicitly required.
- Keep the migration URL direct (not Neon pooler) and available only to the migration job/operator.
- Take a verified backup (`python -m app.backup create` or an approved provider snapshot/PITR point) before every production schema migration and confirm the backup is copied to the approved protected destination. Restore rehearsals must use the guarded CLI in [disaster recovery](disaster-recovery.md); never restore over production.
- Review generated migration SQL and test upgrade/downgrade behaviour on a disposable PostgreSQL database. Do not assume every production data migration is safely reversible.
- Run migrations as a controlled, single deployment step before rolling out compatible application instances.
- Do not run destructive migrations or restore operations against production as part of an ordinary application restart.
- Define recovery point objective (RPO) and recovery time objective (RTO) before accepting customer data.
- Alembic revision `0021_multi_factor_authentication` creates the three MFA tables while preserving existing identity data; downgrade drops only those MFA tables. Revision `0022_mfa_lifecycle_maintenance` adds only the partial index `ix_mfa_credentials_pending_updated` for pending-enrollment cleanup; downgrade drops only that index and preserves MFA data. Back up before upgrade. Rolling application code back to a release before Milestone 7.5 while MFA-enabled users exist would bypass MFA enforcement because the older code ignores MFA tables and issues password-only sessions; treat such a rollback as a security change, coordinate it with restore/review, and never use it as an MFA bypass.
- Database backups containing MFA data include encrypted TOTP secrets, recovery-code hashes and login-challenge hashes; protect them accordingly. MFA encryption keys are separate secrets and must be restored from their separate backup to match stored envelope key IDs.

## Public launch gate

Do not mark the service production-ready until an operator has checked every item below in the target hosting environment:

- [ ] HTTPS is enforced and certificate renewal is monitored.
- [ ] Ingress is the only public network entry point; direct API listener access is blocked.
- [ ] Forwarded headers are overwritten by the trusted proxy and only trusted proxy addresses are accepted.
- [ ] Global and route-specific ingress throttles return 429 under controlled tests; application-backed limits are also verified against the shared database, including email verification, password recovery and MFA route/account limits, and fail-closed 503 behaviour is verified.
- [ ] Bootstrap routes are network-restricted, `OGNIVAR_BOOTSTRAP_ENABLED=false` is verified after provisioning, and bootstrap secrets are rotated.
- [ ] Email delivery is configured with verified sender/provider credentials, `OGNIVAR_PUBLIC_ACTION_BASE_URL` is HTTPS-only and `OGNIVAR_IDENTITY_TOKEN_KEY` is a stable dedicated secret shared by API and worker; verification and reset messages have been tested end-to-end in the target environment (provider acceptance does not prove inbox delivery).
- [ ] `OGNIVAR_MFA_ENCRYPTION_KEY` (at least 32 characters, no whitespace) is provisioned on API processes from the secret manager, not on the worker, and backed up separately from database backups; current/previous key rotation (`--dry-run`, `--apply`, `--verify-retirement`), compromised-key re-enrollment, lost-key restoration and user-support procedures are documented and rehearsed.
- [ ] MFA enrollment, TOTP login, recovery-code login, recovery-code regeneration and disable have been verified end-to-end with a real authenticator client in the target environment; a database restore with matching MFA key material has been tested; worker MFA retention cleanup is running with reviewed retention/batch settings; and the absence of administrative MFA reset/support recovery is accepted and communicated to support staff.
- [ ] API and worker egress restrictions are tested against private and metadata destinations.
- [ ] Runtime and migration database credentials are separate and least-privilege.
- [ ] Production secrets are stored in a secret manager and rotation ownership is assigned.
- [ ] Automated encrypted off-host backups and provider PITR/retention are configured; backup storage (local volume or live-validated S3-compatible endpoint/TLS/credentials/checksums/lifecycle) and a persistent state volume are verified; scheduled backups and retention have been exercised with sanitized state/ledger/audit evidence and alert cooldown; backup encryption keys and MFA keys are provisioned separately in the secret manager with independent backups/rotation/retirement procedures; backup failures and staleness alert an operator; retention and key-retirement coordination are documented; a production-appropriate isolated `rehearse`/restore drill with matching backup and MFA key material has succeeded and its measured backup age, restore/rehearsal duration, schema revision, validation results, classification and limitations are recorded.
- [ ] Logs, readiness, worker health, queue delays, delivery failures and backup failures (including verification/encryption/upload/storage/retention/scheduling events and stale last success) alert an operator through an owned route.
- [ ] Incident response, rollback and recovery contacts/runbooks are available.
- [ ] A final security review is completed against the actual deployed configuration.

A green GitHub Actions run validates repository checks; it does not satisfy these infrastructure gates.
