# OGNIVAR Monitor architecture — current

**Product owner:** OGNIVAR Systems  
**Product:** OGNIVAR Monitor

## Scope

This document describes the current backend architecture: organisation identity and access control, email verification and password recovery, password-first multi-factor authentication (TOTP and single-use recovery codes), service monitoring, incident lifecycle management, signed webhook notifications, GitHub deployment event ingestion and temporal incident correlation, on-call rotations and timed incident escalation, incident postmortems, first-party telemetry ingestion, tenant-scoped SLO configuration and management/reporting APIs, an internal probe-based SLI service, on-demand error-budget and multi-window burn-rate engines, tenant-safe SLO alert-policy configuration, scheduled alert evaluation and lifecycle history, SLO webhook delivery analytics, and the tenant-scoped reliability overview API. API-key authentication remains supported alongside organisation-scoped user sessions. The reliability overview and opt-in public status read models are implemented as JSON APIs; no first-party browser frontend is shipped. GitHub deployment-to-incident temporal correlation is implemented. Password-first multi-factor authentication with RFC 6238 TOTP and single-use recovery codes is implemented in Milestone 7.5; no browser MFA UI is shipped.

## Runtime components

- **FastAPI API:** authenticates either organisation API keys or user sessions, enforces scopes or membership roles, and owns password-first MFA challenges, MFA login verification and account MFA management endpoints.
- **PostgreSQL:** stores organisations, users, memberships, sessions, invitations, email verification and password reset tokens, identity email deliveries, MFA credentials, hashed recovery codes and hashed login challenges, audit events, API-key metadata, services, SLO definitions and alert policies, jobs, immutable check results, and tenant-scoped telemetry metric definitions, attribute series and timestamped samples.
- **Worker:** claims due jobs with row locks, executes bounded HTTP checks, persists results, evaluates SLO alert policies, advances durable incident escalation steps, dispatches signed webhook deliveries, performs bounded telemetry/rate-limit/MFA maintenance, and can run due scheduled backups (with advisory/file locking, persisted state/ledger and optional post-success retention). The worker does not perform MFA encryption/decryption and does not require the MFA encryption key.
- **Alembic:** owns schema evolution; API startup does not mutate the schema.

The worker claims jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, allowing additional worker replicas without intentionally claiming the same queued row. A lease timestamp makes a job eligible for reclaim if a worker dies after claiming it.

## User identity and session lifecycle

- Users have globally unique, normalized email addresses. A user can hold memberships in multiple organisations.
- Passwords are hashed using Argon2id. Plaintext passwords are never stored.
- A user session is bound to exactly one organisation and expires after 12 hours. A user with multiple memberships signs in separately for each organisation context.
- Session tokens are generated from cryptographically secure random material. Only SHA-256 token hashes are stored; the plaintext token is returned only when a session is created.
- Session authentication checks the current user, active session, expiry and current organisation membership on every request. Role changes therefore apply without waiting for a token refresh.
- Logout revokes the presented session. Removing a membership revokes that user's sessions for the affected organisation.
- The first owner is created through `POST /api/v1/auth/bootstrap-owner`, protected by the provisioning secret, and only while the organisation has no memberships.

## Organisation roles

| Role | Monitoring permissions | Organisation administration |
|---|---|---|
| Owner | Read and write | Full member, invitation, key and audit management |
| Admin | Read and write | Manage Member/Viewer access, invitations, keys and audit |
| Member | Read and write | None |
| Viewer | Read only | None |

Admins cannot grant or manage Owner/Admin memberships or invitations. The API prevents demotion or removal of the final owner. Membership changes are scoped to the authenticated organisation. API-key permissions remain scope-based and are not upgraded by the user-role system.

## Invitations

- Only Owners and Admins can create or revoke invitations.
- Admins can invite Member and Viewer roles only.
- Invitation tokens are high-entropy bearer credentials; only their SHA-256 hashes are stored.
- Invitations expire after 72 hours and can be accepted once.
- A new invitee creates an account with a password and display name. An existing account must verify its current password before joining another organisation and must supply `mfa_code` (TOTP or recovery code) if it already has confirmed MFA.
- Invitation tokens are still returned to the caller and delivered through a trusted channel; automated invitation email is not implemented. Account email verification and password recovery use the separate identity lifecycle email flow.

## Email verification and password recovery

Accounts are global identities and can hold memberships in multiple organisations. Identity lifecycle actions operate on the global user and do not create organisation memberships or change roles. `GET /api/v1/auth/me` exposes `email_verified` and `email_verified_at` alongside the current organisation context.

- Verification and reset tokens are cryptographically derived from a secure random token ID and a server-side HMAC key. Only the token ID and SHA-256 token hash are stored; the raw token is re-derived by the worker at delivery time and never persisted, logged or returned in email payloads.
- Tokens are bound to the user's email address at issuance, expire after a configured lifetime (default 30 minutes) and are single-use. Requesting a replacement revokes earlier outstanding tokens and cancels their queued messages.
- Redemption uses row locks and conditional updates guarded by unconsumed, unrevoked and unexpired predicates. Partial unique indexes permit one outstanding token per user and purpose, and concurrent PostgreSQL redemptions result in at most one accepted request.
- Password reset requests are enumeration-safe: unknown, unverified, disabled and eligible addresses receive the same 202 response. Only active, verified accounts receive a token, queued message and audit events.
- A completed reset changes the Argon2id hash under the existing password policy, revokes every active session for that user across all organisations, revokes other outstanding reset tokens, cancels queued reset messages, revokes outstanding MFA login challenges and does not sign the user in. The MFA credential and recovery codes remain enabled.
- Identity emails use the existing Resend-backed worker and a separate global `identity_email_deliveries` outbox. They bypass tenant incident/SLO notification preferences. The action URL is built only from the validated operator-configured `OGNIVAR_PUBLIC_ACTION_BASE_URL`; callers cannot supply redirect URLs.
- Missing email, public URL or identity token configuration leaves identity messages queued without simulating delivery or affecting unrelated monitoring. Worker logs omit tokens, recipient addresses and message bodies.
- All four identity lifecycle routes are rate-limited through the shared PostgreSQL limiter, with additional account-level buckets on verification and reset requests. See [docs/identity-lifecycle-security.md](identity-lifecycle-security.md).

## Multi-factor authentication

MFA is implemented in `app/mfa.py` (domain logic), `app/mfa_crypto.py` (TOTP, AES-256-GCM secret encryption, challenge-token and recovery-code cryptography) and `app/mfa_api.py` (account management endpoints), with persistence in `mfa_credentials`, `mfa_recovery_codes` and `mfa_login_challenges`. See [docs/multi-factor-authentication.md](multi-factor-authentication.md) for API contracts, schemas, rate limits and operational guidance.

- **Password-first login:** `POST /api/v1/auth/login` keeps the existing organisation, email, password, disabled-user and membership checks. Users with no confirmed `MFACredential` (including pending-only enrollment) receive the existing `AuthSessionOut` session unchanged. Users with a confirmed credential receive HTTP 200 `MFAChallengeOut` (`mfa_required: true`, `challenge_token`, `expires_at`, `methods: ["totp", "recovery_code"]`) and no session.
- **Challenge token:** raw tokens use the `ogmc_` prefix followed by `secrets.token_urlsafe(32)`. Only the SHA-256 hash is stored in `mfa_login_challenges`; raw tokens are never logged, audited or persisted. Challenges are single-use, bound to user and organisation, expire after `OGNIVAR_MFA_CHALLENGE_MINUTES` (default 5, allowed 1–30) and are revoked after five failed second-factor attempts.
- **Second factor and session creation:** `POST /api/v1/auth/mfa/verify` accepts `challenge_token` and `code` and verifies either TOTP or a recovery code. Invalid, expired, revoked, consumed or wrong-code cases return a generic 401; failure accounting is conditional and atomic. A successful verify consumes the challenge only after second-factor verification, issues the normal organisation bearer session, sets `Cache-Control: no-store` and writes `mfa.login_verified` plus `identity.session_created` with the MFA method.
- **TOTP:** RFC 6238 HMAC-SHA1, six digits, 30-second period and ±1 time-step drift. A 20-byte base32 secret is issued per enrollment. `mfa_credentials.last_used_totp_counter` must strictly increase for every accepted TOTP code, preventing replay across challenges and management actions.
- **Secret encryption:** TOTP secrets are encrypted with AES-256-GCM using a SHA-256-derived key from `OGNIVAR_MFA_ENCRYPTION_KEY`, a random 12-byte nonce and AAD `ognivar-mfa-secret:{user_id}`. The envelope is `mfa1:<key_id>:<base64url(nonce+ciphertext+tag)>`. Decryption tries the current key and optionally `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`; the current key is required and missing/mismatched key material fails closed with 503 on MFA cryptographic routes. There is no automatic re-encryption on use, startup or deployment; operators run `python -m app.mfa_key_rotation` (`--dry-run`, `--apply`, `--verify-retirement`) explicitly and only one previous key is supported. Bounded worker maintenance prunes unusable login challenges and abandoned unconfirmed enrollments after configurable retention.
- **Recovery codes:** Ten codes are generated on confirm and regenerate, each from 10 random bytes encoded as uppercase unpadded base32 (16 characters, displayed as four hyphen-separated groups of four). Only SHA-256 hashes of normalized codes are stored. Consumption uses credential/recovery row locks and a conditional update on `consumed_at IS NULL`; codes are single-use. Recovery codes work for login verify and disable, but not for enrollment confirmation or recovery-code regeneration (which requires TOTP).
- **Management endpoints:** `POST /api/v1/auth/mfa/enrollment` starts/replaces pending enrollment and returns the secret and `otpauth_uri` once; `POST /api/v1/auth/mfa/enrollment/confirm` confirms with TOTP and returns ten recovery codes once; `GET /api/v1/auth/mfa/status` returns enabled/pending state and remaining count without decrypting secrets; `POST /api/v1/auth/mfa/recovery-codes/regenerate` requires password plus TOTP; `POST /api/v1/auth/mfa/disable` requires password plus TOTP or recovery code, deletes the credential/recovery codes and revokes outstanding login challenges. Management endpoints require an organisation user session with role Owner/Admin/Member/Viewer; organisation API keys receive 403 and anonymous requests 401. Responses set `Cache-Control: no-store`. Disable and other management actions do not revoke existing bearer sessions.
- **Bypass paths and password reset:** Existing MFA-enabled users must supply optional `mfa_code` to `POST /api/v1/auth/bootstrap-owner` and `POST /api/v1/invitations/accept`; new users and users without confirmed MFA are unaffected. Failed verification is atomic and does not create membership/session side effects or consume recovery codes. Completing password reset revokes outstanding MFA login challenges while keeping the MFA credential and recovery codes enabled.
- **Concurrency and failure behaviour:** Credential mutations lock the credential row (`with_for_update`) and recovery-code selection locks candidate rows before conditional consumption. Login verification updates the credential before the conditional challenge consumption update, avoiding a credential/challenge lock inversion with disable. Failed attempts do not consume recovery codes, advance TOTP counters or create sessions; configuration/cipher failures roll back and return the generic fail-closed 503.
- **Migration:** Alembic revision `0021_multi_factor_authentication` follows `0020_identity_lifecycle_security` and creates only `mfa_credentials`, `mfa_recovery_codes` and `mfa_login_challenges` with their constraints, cascade foreign keys and indexes. Downgrade drops only those tables and preserves existing identity data.

## Audit events

Security-sensitive identity and access actions are recorded with an organisation ID, actor identity when available, action, target and non-secret details. Current coverage includes owner bootstrap, session creation/revocation, invitation creation/acceptance/revocation, membership role changes/removals, API-key creation/revocation, email verification/password recovery events and MFA enrollment/login/management events. Identity lifecycle events include requested, superseded, verified and reset-completed actions without token or password values. MFA events include `mfa.enrollment_started`, `mfa.enabled`, `mfa.login_challenge_issued`, `mfa.login_verified`, `mfa.recovery_codes_regenerated` and `mfa.disabled`; details carry methods, counts and expiry metadata only, never TOTP secrets, TOTP codes, recovery codes or raw challenge tokens.

Audit events are exposed read-only through the API to Owners and Admins. There is no API endpoint to modify or delete audit rows. Database administrators remain capable of altering database contents; tamper-evident external audit storage is future hardening. Because audit rows are organisation-scoped, global account events are written to every organisation where the user currently holds a membership; a user with no membership does not receive stored account audit events, and no synthetic membership is created.

## API-key lifecycle

- Tenant API keys are generated from cryptographically secure random material. Only a SHA-256 digest and short lookup prefix are stored; the full token is returned only at issuance.
- Each key is bound to one organisation and carries an explicit subset of the 13 registered scopes: `monitor:read`, `monitor:write`, `keys:manage`, `notifications:read`, `notifications:manage`, `deployments:read`, `deployments:manage`, `telemetry:read`, `telemetry:write`, `slos:read`, `slos:write`, `oncall:read` and `oncall:manage`.
- User sessions derive scopes from their live organisation role: Owner/Admin receive all 13, Member receives monitor read/write, telemetry read/write, SLO read/write and on-call read, and Viewer receives monitor/telemetry/SLO/on-call read.
- Full-access legacy keys (the `monitor:read`, `monitor:write`, `keys:manage` set) are backfilled with new scopes by migrations `0005_webhook_notifications`, `0007_github_deployments`, `0009_telemetry_ingestion`, `0010_service_level_objectives` and `0018_oncall_escalation`; narrower keys are unchanged.
- API keys can continue to authenticate service/check/job routes independently of human sessions.
- Owners and Admins can manage API keys through their user sessions. API-key callers can manage keys only when their own key has `keys:manage`.
- `OGNIVAR_BOOTSTRAP_KEY` protects initial provisioning routes only. It is not a tenant API key or user session.

## Tenant isolation

Service, history, job, membership, invitation and audit queries are scoped to the credential's organisation. Cross-organisation resource identifiers return HTTP 404 where applicable. Session credentials are organisation-bound; API keys are also organisation-bound.

## Outbound HTTP security

- Only absolute HTTP/HTTPS URLs are accepted. URL credentials, local/reserved hostnames, non-public IPs and non-default ports are rejected.
- DNS is resolved once per check. Every returned address must be globally routable.
- The connection opens a socket directly to one of the validated IP addresses. It does not perform a second hostname lookup. HTTPS still validates the certificate and uses the original hostname for TLS SNI.
- Environment proxies are not used. Redirects are not followed. Response bodies are not buffered or stored, and exception details are sanitized.

This closes the validation-to-connection DNS rebinding gap at the application transport layer. It does **not** replace a deployment-level egress firewall: production network policy should independently deny private, loopback, link-local, metadata and other non-public destinations. The Docker Compose development setup does not install that firewall.

## Incident lifecycle

Monitoring results drive incident state in the same database transaction that persists the service check and updates the service's current status.

- Each service configures a consecutive failure threshold (default 2, range 1–10) before an incident opens and a consecutive recovery threshold (default 2, range 1–10) before an active incident resolves. A successful observation resets the failure streak; a failed observation resets the recovery streak.
- Repeated failed checks update the active incident's failure count, last-failure timestamp and latest failing check reference. They do not create duplicate incidents or unbounded per-check timeline rows.
- A transient successful check does not resolve an active incident until the configured recovery streak is complete. A subsequent sustained outage creates a new incident, preserving the previous incident as resolved history.
- Flapping detection evaluates recent up/down transitions in a configurable 60–3,600-second window (default 600 seconds); four or more transitions (configurable 2–20) mark the service as flapping. State changes are audited and exposed on the service read model. Detection is diagnostic: it never suppresses a sustained outage; failure/recovery hysteresis prevents brief oscillations from repeatedly opening and resolving incidents.
- Acknowledgement is a manual transition from open to acknowledged. It does not stop failure tracking and does not suppress automatic recovery.
- A resolved incident cannot be acknowledged. Repeated acknowledgement requests are idempotent.
- Each incident has a compact event timeline for opening, acknowledgement, resolution, deployment correlation and escalation. Lifecycle transitions are also written to the organisation audit log; deployment links are explicitly context, not confirmed causes.
- When an enabled service escalation policy exists, incident creation stores an escalation cursor in the same transaction. The worker processes due steps while locking the incident before its escalation cursor, so acknowledgement and recovery serialize with paging. Acknowledgement, automatic resolution or policy disable cancels the pending cursor.

The database enforces one active incident per service with a partial unique index covering open and acknowledged rows. Service threshold counters and flapping state are updated transactionally while the parent service row is locked, and flapping start/stop audit events are written only on state changes. Before inspecting or mutating the active incident, the worker locks the parent service row. This serializes incident transitions from concurrent workers; the unique index is the final database-level guard. A worker also fences stale job attempts so a worker whose lease was reclaimed cannot overwrite the newer attempt's result.

See [docs/incident-detection.md](incident-detection.md) for per-service settings, state-machine semantics and operator guidance.

Incident reads and acknowledgement are scoped by the authenticated organisation. Read operations require `monitor:read`; acknowledgement requires `monitor:write`, matching the existing API-key scopes and user roles.

### Incident API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/incidents` | List incidents, optionally filtered by `status` |
| GET | `/api/v1/incidents/{id}` | Read incident, lifecycle events and correlated deployments |
| POST | `/api/v1/incidents/{id}/acknowledge` | Acknowledge an active incident |




### On-call rotations and escalation

An on-call schedule belongs to one organisation and contains an ordered list of active Owner, Admin or Member memberships. Rotation hand-offs use a fixed UTC start timestamp and a fixed interval between one hour and 31 days. The current assignee is calculated from elapsed intervals modulo the eligible member count; no external calendar or time-zone database is involved. A schedule whose start is in the future, is disabled or has no eligible members reports no current assignee.

Each service can have one tenant-scoped escalation policy containing 1–10 ordered steps. A step selects an enabled same-organisation schedule and a delay from zero to seven days. The first step's delay is measured from incident opening; each later step's delay is measured from the preceding step's execution. A policy is activated for a new incident only when it is enabled at incident creation. Existing runs retain the policy identity and current step; to replace steps safely, disable the policy first, which cancels active runs.

The worker processes due escalation cursors with database row locks and rechecks incident status before each step. The current on-call member is resolved when the step executes, not when the incident first opens. Each step appends an `escalated` incident event, creates an organisation audit event and enqueues `incident.escalated` in the existing signed webhook outbox. Per-step idempotency keys distinguish logical steps from delivery retries. The final configured step marks the run completed. Acknowledgement, automatic recovery, or policy disable cancels an active run and clears its due timestamp.

On-call reads require `oncall:read`; schedule and policy management requires `oncall:manage`. Owner/Admin sessions and legacy full-access API keys receive management access; Member/Viewer sessions receive read access only. Every schedule member, service policy and escalation step is tenant-bound by composite foreign keys or tenant-filtered queries. OGNIVAR now provides opt-in plain-text email delivery for incident and SLO lifecycle events through its Resend adapter and separate database outbox. SMS and push remain external receiver/paging-provider responsibilities.

| Method | Endpoint | Purpose |
|---|---|---|
| POST/GET | `/api/v1/on-call/schedules` | Create and list tenant-scoped rotations |
| GET/PATCH/DELETE | `/api/v1/on-call/schedules/{id}` | Read, update or disable a rotation |
| POST/GET/PATCH | `/api/v1/services/{id}/escalation-policy` | Create, read, enable/disable or replace a service escalation policy |

### Deployment correlation

When an incident opens, the service's GitHub deployment history is checked for deployment activity in the preceding 30 minutes or during the incident's active interval. A deployment webhook also checks existing incidents, so correlation is independent of which event arrives first. Deployment creation and latest status-update timestamps are considered; the latest stored deployment timestamp is used when an older webhook event arrives late.

The association is limited to the same organisation and monitored service. A unique incident/deployment pair prevents duplicate links, and composite foreign keys enforce the organisation boundary in the database. Each association is recorded in the incident timeline as `deployment_correlated` and is exposed from both `GET /api/v1/incidents/{id}` and `GET /api/v1/deployments/{id}`. The association type is `preceding` or `during`. Temporal proximity is an investigation aid only; OGNIVAR does not infer or assert causation.

### Incident postmortems

A postmortem belongs to one organisation and one resolved incident. The database enforces one postmortem per incident through a unique constraint on `incident_id`; creation and all subsequent reads and writes are also scoped by the authenticated organisation.

Postmortems start as drafts. Draft narrative fields can be updated until publication. Publishing requires a non-blank title, summary, impact, root cause, detection and resolution. Publication is one-way: published narrative fields cannot be edited or unpublished, and repeating the publish request is idempotent. Corrective actions remain manageable after publication; they can be opened, moved in progress, completed or cancelled, but are not hard-deleted.

A corrective-action assignee must be an active member of the same organisation. Optional due dates must include a timezone and are normalised to UTC. Completion metadata is set by the API when an action enters the completed state and cleared if it moves out of that state. Audit entries record mutation type and changed field names rather than copying narrative content.

Postmortem reads require `monitor:read`; creation, editing, publishing and action management require `monitor:write`.


## Telemetry ingestion

Telemetry is attached to a monitored service and is tenant-scoped through the service's organisation. Ingestion and query paths resolve the service using both its ID and the authenticated organisation; clients cannot submit an organisation ID, service ID, metric ID or series ID in the sample body.

The first release stores numeric gauges and cumulative counters. Each service has stable metric definitions keyed by metric name; a metric's type and unit cannot be changed by a later ingestion request. A metric is divided into attribute series using a deterministic SHA-256 hash of canonical, key-sorted JSON attributes. Attribute values are strings and are intended for bounded dimensions, not arbitrary metadata or personal/request identifiers. Each sample is unique for its series and observation timestamp. Identical retries are idempotent; a conflicting value at an existing timestamp rejects the batch.

Ingestion is atomic per request and bounded to 500 points. A service can define at most 100 metrics, and each metric can define at most 100 attribute series. Samples use UTC timestamps and are restricted by a small future-skew allowance and the configured retention window. Counter values are cumulative and non-negative; a decrease is preserved as a reset for downstream calculations rather than rewritten as a delta.

API-key permissions are separate from monitor permissions: `telemetry:write` is required for ingestion and `telemetry:read` for metric catalog and raw sample queries. Owner/Admin/Member user roles receive both permissions; Viewer receives read-only access. The migration upgrades existing broad full-access API keys but leaves deliberately narrow keys unchanged.

Raw queries require an exact metric name and a bounded time range, return ordered samples with series attributes, and use keyset pagination. The API does not aggregate, interpolate or downsample samples. Histograms, distributions and OTLP/Prometheus remote-write compatibility remain future work. Probe-based SLI calculations read historical service checks rather than raw telemetry samples.

## SLO data model foundation

The service-level objective foundation stores tenant-owned SLO configuration against an existing monitored service. Its database ownership constraint pairs the objective's organisation and service IDs against that service's organisation/service key, preventing cross-organisation service references even if application code is bypassed. Objective names are unique within an organisation and service. The model stores indicator type, decimal target percentage, supported rolling-window length, optional latency threshold, enabled state and UTC creation/update timestamps.

Supported indicators are availability and latency. Targets must be greater than 0 and less than 100 percent; rolling windows are 7, 30 or 90 days. Availability objectives require a null latency threshold. Latency objectives require a positive threshold in milliseconds. Dedicated `slos:read` and `slos:write` API-key scopes are registered; Owner/Admin/Member user roles receive both, while Viewer receives read only. Full-access legacy API keys are backfilled during migration and narrow keys retain their existing scope lists.

The SLO configuration foundation is paired with tenant-scoped management/reporting routes and internal calculation services. Objectives are managed under `/api/v1/services/{service_id}/slos`; SLI, error-budget and multi-window burn-rate calculations use recorded service checks, not end-user requests or latency percentiles. Empty observation windows return `insufficient_data`; missed probes are not synthesized as failures. Scheduled alert evaluation, durable alert state/history and SLO webhook delivery are also implemented. See [docs/slo.md](slo.md) for calculation semantics and endpoint details.

The worker deletes expired samples in bounded batches using the `observed_at` index. Empty series and metric definitions are reclaimed so cardinality limits can be reused. Cleanup takes the owning service row lock used by ingestion and re-checks emptiness before removing metadata, avoiding deletion of a series while a concurrent ingestion is creating a new sample. The default retention is 90 days and `TELEMETRY_RETENTION_DAYS` may be set from 7 to 365 days. One-shot worker execution performs one bounded cleanup batch; the continuous worker runs cleanup periodically.

API routes:
| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/services/{id}/telemetry` | Ingest a bounded telemetry batch |
| GET | `/api/v1/services/{id}/telemetry/metrics` | List service metric definitions and sample coverage |
| GET | `/api/v1/services/{id}/telemetry/points` | Query raw samples by metric and time range |

Alembic revision `0009_telemetry_ingestion` follows `0008_incident_postmortems`. It creates the three telemetry tables, constraints and lookup/retention indexes, and adds the dedicated scopes to existing broad API keys.

Alembic revision `0010_service_level_objectives` follows `0009_telemetry_ingestion`. It adds the tenant-scoped SLO configuration table and integrity constraints, and backfills SLO scopes onto broad API keys only.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/incidents/{id}/postmortem` | Create a draft for a resolved incident |
| GET | `/api/v1/incidents/{id}/postmortem` | Read the incident's postmortem |
| GET | `/api/v1/postmortems` | List organisation postmortems |
| GET | `/api/v1/postmortems/{id}` | Read a postmortem with incident context and actions |
| PATCH | `/api/v1/postmortems/{id}` | Update draft narrative |
| POST | `/api/v1/postmortems/{id}/publish` | Publish a complete draft |
| POST | `/api/v1/postmortems/{id}/actions` | Create a corrective action |
| PATCH | `/api/v1/postmortems/{id}/actions/{action_id}` | Update a corrective action |

Alembic revision `0008_incident_postmortems` follows `0007_github_deployments` and creates the postmortem and corrective-action tables, status checks, foreign keys, uniqueness constraint and tenant-oriented indexes.

## Data model

The SQLAlchemy metadata defines 43 database tables. The following inventory is the current model/migration source of truth; no table is omitted or invented.

### Identity, access and audit (13)

- `organizations`: tenant identity and slug.
- `users`: globally unique email, display name, Argon2id password hash, email verification timestamp and disabled marker.
- `organization_memberships`: unique user/organisation pairing and role.
- `user_sessions`: organisation-bound session token hash, expiry, usage and revocation.
- `organization_invitations`: invitee email, role, token hash, expiry and acceptance/revocation state.
- `api_keys`: organisation-bound token hashes, scopes, prefix, creator, usage timestamp and revocation timestamp.
- `audit_events`: organisation-scoped security event history.
- `email_verification_tokens` / `password_reset_tokens`: global-account lifecycle tokens bound to the user's email address, storing only token IDs, SHA-256 hashes, expiry, consumption and revocation state, with one-outstanding-token partial unique indexes.
- `identity_email_deliveries`: global-account durable outbox for verification and recovery messages, independent of tenant notification preferences and storing only token IDs and minimal expiry metadata.
- `mfa_credentials`: one confirmed or pending TOTP credential per user, storing the AES-256-GCM secret envelope, confirmation/usage timestamps and monotonic last-used TOTP counter.
- `mfa_recovery_codes`: credential-owned SHA-256 recovery-code hashes with creation and optional consumption timestamps, unique hash constraint and credential/consumed lookup index.
- `mfa_login_challenges`: user- and organisation-bound SHA-256 challenge-token hashes with expiry, attempt count, and optional consumption/revocation timestamps and indexes.
- `rate_limit_buckets`: shared fixed-window limiter counters keyed by HMAC-derived bucket identifiers, with window start/reset metadata and worker pruning.

### Monitoring, incidents and on-call (12)

- `services`: monitored endpoints, organisation ownership and latest status projection.
- `check_jobs`: durable work queue with attempts, lease and retry metadata.
- `service_checks`: append-only results for monitoring history.
- `incidents`: organisation-scoped service incidents, lifecycle timestamps, failure counts and recovery references.
- `incident_events`: compact opening, acknowledgement, resolution, deployment-correlation and escalation timeline.
- `incident_deployments`: tenant-enforced, unique associations between incidents and temporally relevant GitHub deployments, with `preceding` / `during` classification and correlation timestamps.
- `incident_updates`: append-only, tenant-bound, owner/admin-authored public incident messages.
- `incident_escalation_policies` / `incident_escalation_steps`: one optional service policy and its ordered schedule/delay steps.
- `incident_escalations`: one durable per-incident escalation cursor, current step, due time and completed/cancelled state.
- `incident_postmortems`: one organisation-scoped draft or published review for each resolved incident, including narrative fields, publication metadata and user attribution.
- `postmortem_actions`: corrective actions linked to a postmortem, with same-organisation assignees, optional due dates, progress status and completion metadata.
- `on_call_schedules` / `on_call_schedule_members`: organisation-owned rotation intervals and ordered, same-organisation active-member assignments.

### Telemetry and SLO (7)

- `telemetry_metrics`: organisation/service-scoped metric definitions with immutable gauge/counter type and unit.
- `telemetry_series`: canonical attribute sets per metric, identified by a deterministic attribute hash.
- `telemetry_points`: append-only numeric samples with UTC observation and server receipt timestamps.
- `service_level_objectives`: organisation/service-owned objective configuration with exact-decimal targets, supported rolling windows and indicator-specific threshold validation.
- `slo_alert_policies`: warning/critical per-SLO burn-rate policies with paired short/long windows and exact-decimal thresholds, protected by a composite tenant/service/SLO foreign key and managed through the tenant-scoped SLO alert-policy API.
- `slo_alert_states`: one current evaluator state per policy, including short/long-window measurements, observation counts, evaluation timestamps and firing/resolved state.
- `slo_alert_events`: append-only per-policy firing/resolution transitions with a monotonic transition number, threshold/measurement snapshot and disable reason.

### Notifications, deployments and status pages (7)

- `webhook_endpoints`: organisation-owned HTTPS destinations, subscribed incident event types and enabled state.
- `notification_deliveries`: durable signed-webhook outbox rows with immutable payloads, idempotency keys, leases, automatic and manual retry counts, response metadata and retry scheduling.
- `email_notification_preferences` and `email_notification_deliveries`: per-user, per-organisation opt-in flags and a separate durable plain-text email outbox; recipient addresses are resolved at send time.
- `github_integrations`: organisation/service GitHub repository connections, enabled state and integration metadata.
- `github_deployments`: ingested GitHub deployment records with environment, state, timestamps and repository/integration references.
- `github_deployment_events`: append-only GitHub webhook delivery events and their correlation/processing state.
- `public_status_pages`: owner/admin-authored public status-page definitions, slugs and publication state.

The latest status on `services` is a fast read projection; `service_checks` remains the historical record.

## Backup, restore and recovery validation

Milestones 7.7/7.8 add operator-only production backup infrastructure without public API endpoints, startup restore behavior, startup migrations, new dependencies, paid mandatory infrastructure or schema migrations:

- **Configuration and storage abstraction:** `app/backup_config.py` loads a frozen `BackupSettings` from environment variables at CLI/service/worker-scheduler initialization, validates types/ranges/backend requirements and fails closed without echoing secrets. Secrets are read only from process environment and never accepted as command arguments or hardcoded. `app/backup_storage.py` defines a storage interface with a local filesystem backend (default; no external credentials; atomic no-overwrite publication, private files, symlink/path-traversal rejection, interruption cleanup) and an optional S3-compatible HTTPS path-style SigV4 backend using only the standard library (encryption required, streamed upload, HEAD size/checksum verification, paginated listing, rollback cleanup and sanitized errors). S3-compatible providers have not been live-validated by this repository; local storage is not off-host protection.
- **Backup format and verified creation:** `app/backup.py create` uses PostgreSQL custom format via direct-endpoint `pg_dump` with bounded subprocesses, argument arrays, an allowlisted child environment, private partial files (`0600`), size/SHA-256 calculation, `pg_restore --list` verification, atomic local publication or verified upload, restrictive directory permissions and cleanup on failure/interruption. Encrypted local backups stage plaintext outside the destination and publish only ciphertext plus non-secret manifest. Non-secret manifests are versioned JSON (v1 unencrypted; v2 adds encryption format/cipher/key ID/plaintext size/SHA-256). Artifact/manifest names and storage prefixes are validated to reject path traversal, unsafe names and symlinks; partial files never match valid backup patterns.
- **Backup encryption:** `app/backup_crypto.py` implements streaming AES-256-GCM authenticated encryption (`ognivar-backup-encryption-v1`) using the existing `cryptography` library: bounded versioned header, 1 MiB default chunks, fresh random nonce per chunk, associated data binding header/chunk index/final flag, plaintext size/SHA-256 verification, tamper/truncation/trailing-data rejection and private temp outputs. Keys are 32-byte values encoded as base64/base64url/64 hex with a one-way key ID (domain-separated SHA-256 prefix). Current plus one optional previous key support rotation/recovery; encrypted backups are never uploaded to object storage without a key. Key material is never written to manifests, state, reports or logs. Backup keys are explicitly separate from MFA encryption keys and all deployment/database secrets; production secret-manager injection/backup remains external.
- **Verification:** `verify` independently checks artifact/manifest presence/type (rejecting symlinks), manifest structure/version/name/size/streaming SHA-256, PostgreSQL archive readability/tool compatibility, and for encrypted artifacts encryption metadata/key availability/authenticated decryption/plaintext checksum/archive readability. Checksums establish integrity relative to the manifest, not authenticity for unencrypted pairs or recoverability; encryption authenticates ciphertext under the key ring.
- **Scheduled orchestration:** `app/backup_service.py` integrates scheduling into the existing bounded worker cycle (no separate scheduler framework; backups are independent of API requests). Scheduling is disabled by default. Due checks use persisted state, cross-worker exclusion uses PostgreSQL `pg_try_advisory_lock` with a token-owned file-lock fallback, stale `running` state after restart is marked/recorded as interrupted rather than lost, stop events are honored, and lock contention skips duplicates. Private atomic state (`state.json`) and append-only ledger (`runs.jsonl`) record status/timestamps/failures/last artifact/encryption key ID/retention summary; failures are classified, logged sanitized and counted. Post-success retention runs only when configured and does not turn a successful backup into a failed one. Alert events use structured logs with persisted cooldown plus metrics/rules; no new notification system is introduced and notification/metric failures cannot crash the worker.
- **Retention:** `retention` is dry-run by default, requires `--apply` (or explicit schedule config), works with local/S3 storage, considers only OGNIVAR artifact/manifest regular-file pairs, verifies manifests/checksums/encryption key availability, protects newest valid/newest N/minimum-age backups, preserves invalid/incomplete/symlink/unrelated/key-unavailable objects, revalidates each candidate immediately before deletion, preserves objects changed during the run, reports retained/protected/expired/deletion outcomes, writes sanitized private audit records to `retention-audit.jsonl`, fails visibly on storage/deletion errors and never touches database contents. Concurrency with backup publication avoids overwriting/deleting newly created pairs.
- **Isolated restoration, smoke and rehearsal:** `restore` is fail-closed: explicit named target env, `--mode isolated-rehearsal`, explicit confirmation, nonlocal/Neon acknowledgements where applicable, rejects production aliases/configured app endpoints/suspicious DB names/Neon pooler/production defaults/source-target collisions/nonempty targets, revalidates before restore, verifies integrity/encryption first, decrypts to private temp, rejects schema mismatches unless explicitly accepted, never runs Alembic migrations and measures durations. `app/recovery_validation.py` validates database/schema/index/FK/invariants/counts, MFA key-dependent decryption and hash/replay integrity, bounded worker startup with external limits zero/checks forbidden/backup scheduling disabled, and in-process FastAPI `TestClient` health/readiness/auth/tenant-isolation/MFA flows. `rehearse` selects a local/object/latest eligible backup, verifies integrity/encryption, restores into an isolated target, runs all checks, and emits a private report with backup identifier/timestamp, verification/encryption results, restore result, database consistency, app recovery checks, total duration, errors, target scope and `rehearsal_classification: isolated_rehearsal_not_production_recovery` with production flags false; temporary materialized/decrypted files are cleaned up in `finally`. Local/nonlocal isolated rehearsal evidence never claims actual production recovery.
- **Monitoring:** worker metrics include bounded `ognivar_backup_events_total` plus enabled/interval/last-attempt/last-success/last-failure/consecutive-failures/duration/last-success gauges; structured logs emit sanitized backup lifecycle and alert events. Version-controlled Prometheus rules (4 total rule groups/25 rules) add consecutive-failure, stale-success, retention-failure and verification/upload/encryption/decryption/storage/recovery-validation alerts plus API/worker readiness, startup-failure and schema-incompatibility alerts with operator runbooks.
- **Container/deployment integration:** the runtime image installs PostgreSQL 17 client tools and creates a writable backup directory for the non-root user. Local Compose mounts a named backup volume and uses the local direct service as backup source; Neon Compose keeps worker `DATABASE_URL_UNPOOLED` blank and uses a dedicated direct `OGNIVAR_BACKUP_SOURCE_DATABASE_URL` placeholder for scheduled backups. `.env.example`/`.env.neon.example` document all backup settings with safe placeholders.
- **Validation boundary:** PostgreSQL 17 integration tests use disposable localhost `_test` databases from `template0` and dropped afterward with synthetic credentials/data and test-only MFA/backup keys; CI runs these, unit/storage/scheduler/retention/rehearsal tests, CLI checks, Prometheus rule tests, Compose validation and Docker image client-tool smoke checks. Live S3-compatible providers, live Neon/provider PITR/branch recovery, production-scale datasets and real target-environment isolated rehearsals remain external operator validation.

See [disaster recovery](disaster-recovery.md) for configuration, procedures, key lifecycle, recovery objectives and limitations.

## Supply chain and artifact integrity (Milestone 8.1)

Milestone 8.1 adds a GitHub Actions-based supply chain pipeline that builds, publishes, scans and attests container images. The pipeline is defined in `.github/workflows/release.yml` and consists of:

- **Build and publish:** Builds the image with commit-SHA-tagged identity, smoke-tests it, and pushes to GHCR (`ghcr.io/legionaka/ognivar-monitor`) with the full commit SHA as the immutable tag. Captures the resulting digest.
- **SBOM:** Generates a CycloneDX JSON SBOM from the final published image using Trivy.
- **Vulnerability scanning:** Scans the final image with Trivy. Critical and high findings block publication. Results are preserved as CI artifacts.
- **Provenance:** Generates GitHub artifact attestation using `actions/attest-build-provenance` and `docker/build-push-action` with `provenance: true`.
- **Release manifest:** Generates and validates a structured JSON release manifest (`app/supply_chain_manifest.py`) binding the image digest to its source commit, SBOM, scan, and provenance.

The release manifest tooling (`app/supply_chain_manifest.py`) provides `generate` and `validate` commands. The manifest schema version is `1.0`. Deployment and rollback continue to use digest-based image identity as established in Milestone 8.0.

See [docs/operations/production-artifact-publishing.md](operations/production-artifact-publishing.md) for the full design.

1. Password-first MFA with TOTP and recovery codes is implemented in Milestone 7.5; consider passkeys/phishing-resistant authenticators or external identity-provider integration before broad public rollout. Email verification and password recovery are implemented in Milestone 7.4. Known MFA limitations include no browser UI, no administrative MFA reset or support recovery, and no automatic key re-encryption.
2. Enforce external network egress policy in production infrastructure; application-level DNS pinning is not a firewall.
3. Add trusted-ingress global/per-client throttling and verify trusted proxy configuration; PostgreSQL-backed application throttling is implemented for sensitive identity, MFA, verification, recovery and bootstrap routes.
4. Configure and rehearse encrypted off-host backups, provider PITR/snapshots, retention and production-scale isolated restoration/rehearsal in the target environment, backing up MFA encryption keys and backup encryption keys separately from each other and from database backups; local/CI tooling, S3-compatible test doubles and synthetic PostgreSQL 17 round trips are implemented in Milestones 7.7/7.8 but do not substitute for live provider/target-environment validation. Validate live S3-compatible and Neon/hosted PostgreSQL behavior explicitly.
5. Configure production on-call schedules and escalation policies, integrate a real paging receiver, and rehearse acknowledgement, recovery and escalation-cancellation procedures.
6. Configure and verify live Resend email delivery, `OGNIVAR_PUBLIC_ACTION_BASE_URL` and `OGNIVAR_IDENTITY_TOKEN_KEY` in the target environment before relying on identity emails operationally.
7. Provision `OGNIVAR_MFA_ENCRYPTION_KEY` (at least 32 characters, no whitespace) on API processes from a secret manager, document current/previous key rotation and user re-enrollment procedures, verify backup/restore with matching key material, and define a user recovery/support policy for lost authenticators and exhausted recovery codes.

## Application request throttling

Sensitive identity and provisioning routes use atomic PostgreSQL-backed fixed-window counters shared across API replicas. Login is limited to 5 requests per transport peer per minute (plus the existing login account bucket); bootstrap/default-key/organisation provisioning shares a 3-per-5-minute bucket; invitation acceptance is limited to 5 per 5 minutes. Email verification request is limited to 5 per 5 minutes (plus a 5-per-5-minute user-ID account bucket); email verification confirm to 10 per 5 minutes; password reset request to 10 per 15 minutes (plus a 5-per-15-minute normalised-email HMAC account bucket); and password reset confirm to 10 per 15 minutes. MFA routes add exact method/path limits and account buckets: verify 10 per 5 minutes plus 10 per 15 minutes per challenged user ID after valid challenge lookup; enrollment and enrollment confirm 10 per 5 minutes plus 5 per 5 minutes per user ID; status 60 per minute; recovery-code regeneration and disable 5 per 15 minutes plus 5 per 15 minutes per user ID. Uvicorn's `ProxyHeadersMiddleware` ignores `X-Forwarded-For`, `X-Forwarded-Proto` and `Host` from untrusted peers, while a peer listed in `OGNIVAR_TRUSTED_PROXY_HOSTS` can supply client identity through those headers; the limiter therefore uses the effective client identity after trusted-proxy processing, not a blind trust of arbitrary forwarded headers. If the ingress overwrites those headers with the real client, per-client buckets remain meaningful; otherwise requests share the direct peer. HMACs bucket identifiers, returns `429` with retry guidance, and fails closed with `503` if the limiter database is unavailable. Raw email addresses, user IDs and tokens are never stored in limiter storage. The worker deletes expired buckets in bounded batches. Production ingress must still apply global and trusted per-client limits before traffic reaches the API.

## Deployment security requirements

The application provides shared PostgreSQL-backed fixed-window throttling for login, owner/bootstrap-key provisioning, organisation creation, invitation acceptance, email verification, password recovery and MFA routes. This is defense in depth, not a substitute for global ingress limits, account/organisation abuse controls, trusted proxy configuration or network-level protection. Before internet exposure, configure TLS, ingress-only API access, explicit proxy trust, egress controls, secret management and tested database backups. API processes serving MFA routes require a current `OGNIVAR_MFA_ENCRYPTION_KEY` stored in the secret manager and backed up separately from database backups; missing/mismatched key material fails closed on MFA cryptographic operations. The application-layer session and permission checks do not replace those controls. See [the production-readiness checklist](production-readiness.md), [operations runbook](operations-runbook.md), [disaster recovery](disaster-recovery.md) and [multi-factor authentication](multi-factor-authentication.md).


## Milestone 5.1 — signed webhook outbox

Webhook endpoints belong to one organisation, accept HTTPS destinations only, and subscribe to selected incident lifecycle events. Endpoint secrets are derived from the deployment's OGNIVAR_WEBHOOK_SIGNING_KEY and endpoint ID; the derived value is returned once at endpoint creation and is not persisted. Rotating the deployment key invalidates all previously issued endpoint secrets, so receivers must be updated as part of a coordinated key rotation.

Incident-opened, acknowledged and resolved transitions enqueue matching deliveries in the same database transaction as the state change. A delivery stores an immutable event payload and idempotency key. The worker claims due rows with row-level skip-locked semantics, uses a lease to recover abandoned attempts, and applies exponential retry delays up to one hour. Responses outside 2xx are retried; after eight attempts a delivery moves to dead. A delivery can be attempted more than once if a worker loses its lease after the receiver accepted the request, so receivers must deduplicate using the Idempotency-Key header.

Webhook delivery reuses the public-target validation boundary: each attempt resolves DNS once, rejects any non-public address in the answer, connects to a pinned IP and retains TLS verification for the configured hostname. Redirects and proxies are disabled. Endpoint deactivation prevents subsequent queued attempts; a request already in flight may finish. Delivery history remains tenant-scoped and records status, automatic attempts, manual retry count, timestamps and sanitized failure details. The API exposes an aggregate status summary and a detail view containing the immutable event payload. Only dead deliveries can be manually retried, and only while the endpoint remains enabled and subscribed to the event. Manual retries are capped at three per delivery, retain the original idempotency key and attempt count, and create an audit event. A manual retry schedules one additional attempt; if that attempt fails, the delivery returns to dead rather than silently entering an unbounded retry cycle.

The deployment signing key is not included in database backups. Store it in the deployment secret manager and back it up independently. A missing or weak key prevents webhook endpoint creation and delivery signing but does not affect monitor checks or API readiness.


## Reliability overview API

`GET /api/v1/reliability/overview` returns a read-only tenant snapshot. It requires both `monitor:read` and `slos:read`; the combined permission prevents a service-only API key from reading SLO information. Every aggregate and preview query is constrained to the authenticated organisation.

The response contains:

- Service counts: total, enabled/disabled and current up/down/unknown status. Status counts include paused services; enabled/disabled is reported separately.
- Incident counts: open, acknowledged, active total and incidents resolved during the preceding seven days.
- SLO counts: total and enabled/disabled objectives, plus enabled objectives meeting target, breaching target or lacking observations. SLI classification uses the same recorded-probe and five-decimal rounding rules as the SLI endpoint. Disabled objectives are not evaluated.
- Firing SLO alert counts, split by warning and critical policy severity. Disabled policies and disabled objectives are excluded from the firing summary.
- A preview of at most the 10 most recently started active incidents, including the service name and lifecycle timestamps. Use the incident and SLO APIs for full detail and pagination.

The endpoint calculates one generated-at timestamp per response. SLO calculations use up to three grouped database aggregates, one for each supported 7-, 30- and 90-day window, rather than issuing one query per objective. No overview-specific tables, migrations, caches or scheduled aggregates are introduced.


## Incident communications

Email preferences are user-owned within an organisation and default to disabled.
Incident and SLO state transitions enqueue minimal email payloads in the same
transaction as the source event. A dedicated worker claims email rows with
`SKIP LOCKED`, rechecks membership, account activity and opt-in state, resolves the
current address and applies bounded retries. The fixed Resend HTTPS destination is
DNS-pinned and cannot be supplied by an API caller. The email outbox is independent
of the existing signed-webhook outbox. Email verification and password recovery
reuse the same provider adapter and worker through the separate global
`identity_email_deliveries` table, bypassing tenant incident/SLO preferences. See
[docs/identity-lifecycle-security.md](identity-lifecycle-security.md).

Public incident updates are append-only rows tied to the incident's organisation by
a composite foreign key. Only Owner/Admin sessions can publish. The public status
read model queries updates only for explicitly selected services on an enabled page
and only while the incident is active or recently resolved. It exposes only the
approved message, state, service name and publication time. Internal event details,
check errors, raw telemetry, organisation IDs and author IDs remain private.
See [docs/incident-communications.md](incident-communications.md).

## Operational metrics and diagnostics

Internal runtime observability is strictly separate from customer telemetry ingestion (`/api/v1/services/{id}/telemetry`) and SLO analytics:

- **API HTTP metrics (process-local):** `ognivar_http_requests_total` (Counter), `ognivar_http_request_duration_seconds` (Histogram) and `ognivar_http_requests_in_progress` (Gauge), using bounded `method`, `route` (FastAPI route template or `unmatched`) and `status_class` (`2xx`–`5xx`, `other`) labels. Request bodies, query strings, credentials, tenant IDs and raw paths are never recorded.
- **Worker metrics (process-local):** `ognivar_worker_cycles_total` (Counter), `ognivar_worker_cycle_duration_seconds` (Histogram), `ognivar_worker_jobs_total` (Counter by supported `category` and bounded `outcome`: `success`, `retryable_failure`, `permanent_failure`, `cancelled`, `stale`), `ognivar_worker_last_success_timestamp_seconds`, `ognivar_worker_last_progress_timestamp_seconds`, `ognivar_worker_consecutive_failures`, `ognivar_worker_consecutive_job_failures` and `ognivar_worker_healthy` (Gauges). Idle polling cycles keep `ognivar_worker_healthy` at `1`; stale cycles, failing polling cycles or persistent consecutive job failures (>= 5 without a success) set it to `0`.
- **Queue diagnostics (database-backed):** `ognivar_queue_diagnostics_available`, `ognivar_queue_pending_jobs`, `ognivar_queue_oldest_pending_age_seconds`, `ognivar_queue_expired_leases` and `ognivar_notification_deliveries_dead`, computed via index-backed aggregate queries on existing status/schedule indexes (bounded by a 2-second PostgreSQL `statement_timeout`) without tenant identifiers.
- **Backup scheduler metrics (process-local worker):** `ognivar_backup_events_total{event}` with bounded lifecycle event labels plus `ognivar_backup_enabled`, `ognivar_backup_schedule_interval_seconds`, `ognivar_backup_last_attempt_timestamp_seconds`, `ognivar_backup_last_success_timestamp_seconds`, `ognivar_backup_last_failure_timestamp_seconds`, `ognivar_backup_consecutive_failures`, `ognivar_backup_last_duration_seconds` and `ognivar_backup_last_run_success`. Prometheus rules cover consecutive failures, stale success, retention failures and security/storage/verification failure events. Metrics contain no secrets, URLs, keys or artifact contents.
- **Prometheus export (`GET /metrics`):** Access checks (`OGNIVAR_METRICS_ENABLED`, `OGNIVAR_METRICS_ALLOWED_HOSTS=127.0.0.1,::1`, optional constant-time `OGNIVAR_METRICS_TOKEN`) run before database session acquisition. Process-local counters are never presented as fleet-wide totals across multiple API replicas or the separate worker process.


## Production deployment and release lifecycle (Milestone 7.9)

- **Role-aware configuration:** `app.runtime_config` validates settings for `api`, `worker`, `migration`, `backup` and `operations` roles in development/test/staging/production (and `prod` normalized to production). Production validation requires PostgreSQL with a host and password, TLS for remote hosts, direct non-pooled Neon migration URL, no placeholder secrets, bootstrap key when bootstrap is enabled, enabled schema compatibility checking and applicable backup encryption; `--summary --json` emits a sanitized, deterministic summary. Settings and release metadata are validated on load, and CLI failures return nonzero without echoing secret values.
- **Release identity:** `app.release` resolves app version, git revision, UTC-normalized build timestamp and release ID from explicit environment variables, falling back to local `.git` only when present and otherwise reporting the explicit `unavailable` sentinel rather than inventing metadata. Containers accept build args/metadata labels; runtime does not require `.git` or copy credentials. `/status`, startup logs and release tooling expose the same identity.
- **Application lifecycle:** `app.database` creates engines/sessions lazily (no import-time connection). API lifespan validates configuration, configures structured logging, logs release metadata, runs a bounded database/schema startup probe, marks lifecycle ready, serves requests, then drains, waits for in-flight requests, disposes the engine and stops. `/health` is process liveness independent of transient DB failures; `/ready` fails closed on lifecycle/DB/schema checks; `/status` is sanitized diagnostics. Worker startup validates configuration and probes dependencies before readiness, supports cancellation-aware cycles, releases resources on shutdown and records interrupted work as cancelled.
- **Migration safety:** `app.migrations` provides a read-only targeted preflight (revision/heads/classification and documented exit codes), a controlled `apply` command that refuses downgrades, uses a bounded PostgreSQL advisory lock and re-verifies, plus offline SQL and heads helpers. Alembic remains authoritative; API replicas never migrate or create tables implicitly. `alembic/env.py` supports the controlled in-process URL and direct migration settings.
- **Release/deployment tooling:** `app.release_tooling`, `app.smoke` and cross-platform `scripts/release-*` wrappers provide manifest, preflight, build-image dry-run/build, runtime-version verification and non-mutating explicit-target smoke checks. Containers run non-root with read-only root filesystems, dropped capabilities, signal-preserving exec entrypoints, health checks, graceful stop periods and release labels/args; Compose separates the one-shot migration job from API/worker and keeps worker metrics/internal ports private.
- **Operations guidance:** [operations documentation](operations/README.md) defines supported deployment patterns, release sequence/failure matrix, health contracts, rollback/forward-fix versus backup restore, troubleshooting, acceptance categories and local rehearsal evidence boundaries.

## Milestone 8.0 — production lifecycle and controlled launch

Milestone 8.0 extends the runtime with production lifecycle and controlled-launch contracts without adding a schema migration or changing application behavior:

- **Environment inventory and strict separation:** `app.environment_inventory` reports configured/optional/absent settings per role and environment, classifies placeholders and invalid formats, and supports staging/production separation without printing secret values. Environment-specific configuration and secret injection remain operator responsibilities.
- **Provider-neutral secret contract:** `app.secret_contract` validates required/optional secret presence, format and role applicability, and `app.runtime_config` applies role-aware validation for API, worker, migration, backup and operations roles. Production requires PostgreSQL host/password, TLS for remote hosts, a direct non-pooled migration URL, no placeholder secrets, bootstrap key when enabled, schema compatibility checks and applicable backup encryption. Validation summaries are sanitized and deterministic.
- **Read-only database preflight:** `app.database_preflight` checks connectivity, server/tool versions, schema compatibility and mutation-free preflight behavior with documented exit codes; it never performs DDL. Controlled migration execution remains a separate one-shot job using the advisory lock and post-verification.
- **Immutable production topology:** `docker-compose.production.yml` runs migrate/API/worker/backup services from an externally supplied immutable image, with non-root/read-only containers, dropped capabilities, no-new-privileges, private worker/metrics ports and a loopback-bound API listener. The local and Neon Compose topologies remain development/Neon-specific and are not presented as production HA.
- **Deployment manifest and preflight:** `app.deployment_manifest` produces a sanitized deterministic manifest and supports validation/comparison; `app.deployment_preflight` combines runtime/secret/config/database/backup/network/runtime checks and exits nonzero on failures. It does not publish, deploy or touch production infrastructure.
- **Release artifact validation without publication:** `app.release_artifacts` validates Dockerfile build args/labels, locked dependencies, role commands, single Alembic head and optional checksums for a candidate artifact. It reports `publication_performed=false`, `deployment_performed=false` and `local_candidate_preparation_only`; registry scanning/provenance and publication remain external pipeline controls.
- **Controlled launch and rollback runbooks:** `docs/operations/controlled-launch.md`, `production-acceptance-checklist.md`, `release-evidence.md` and `production-rollback.md` define the 15-category gate, evidence schema, evaluation rules, local-rehearsal limits, rollback/forward-fix policy and post-commit rehearsal requirements. The gate never emits `PRODUCTION_READY`; all-PASS production evidence yields `PRODUCTION_ACCEPTANCE_PENDING` and still requires explicit operator acceptance.
- **Verification and consistency:** the M8.0 commit `37c7447b30d52c862550234da42807eb7555d147` and corrected CI runs `52797525347` (push) and `52797536178` (pull request) are recorded in [docs/verification.md](verification.md); 694 passing tests, 86% coverage, 25 Prometheus rules across 4 groups, migration/offline/head checks, Compose validation, image build/smoke and monitoring checks are reported there. `docs/operations/production-rollback.md` labels the pre-commit local rehearsal as performed against base `a25bb7c717d5d5e049ae12308e563ace71baaf09` and marks post-commit rehearsal pending.

See [controlled launch](operations/controlled-launch.md), [production acceptance checklist](operations/production-acceptance-checklist.md), [release evidence](operations/release-evidence.md), [production rollback](operations/production-rollback.md), [production networking](operations/production-networking.md), [production secrets](operations/production-secrets.md), [production backups](operations/production-backups.md) and [production monitoring](operations/production-monitoring.md) for target-environment requirements and evidence boundaries.
