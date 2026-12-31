# OGNIVAR Monitor

**An OGNIVAR Systems product.** OGNIVAR Monitor is an application reliability foundation for engineering teams. It registers HTTP/HTTPS services, schedules health checks, records availability history and processes monitoring work through a durable background queue.

> **The reliability overview API is implemented.** OGNIVAR Monitor includes organisation identity and access management, email verification, enumeration-safe password recovery, password-first multi-factor authentication (TOTP and single-use recovery codes), tenant-scoped API keys, DNS-pinned checks, automatic incident detection, signed webhook and opt-in email notifications, owner/admin-authored public incident updates, GitHub deployment event ingestion, incident postmortems, tenant-scoped telemetry ingestion/query APIs, probe-based SLI and error-budget calculations, multi-window burn rates, scheduled SLO alert evaluation, alert lifecycle history, SLO webhook delivery analytics, configurable on-call rotations and timed incident escalation. The reliability overview and opt-in public status-page read models are implemented as JSON APIs. This repository does not ship a first-party browser frontend. GitHub deployments are temporally correlated to incidents through a preceding-release window and incident-overlap detection.

## Identity

- **Organisation / engineering division:** OGNIVAR Systems
- **Product:** OGNIVAR Monitor
- **Brand line:** Forging reliable systems. Building with purpose.
- **Name inspiration:** An original coined identity inspired by Slavic words associated with fire. OGNIVAR is a modern brand name, not a historical Slavic term or mythological figure.

See [the brand guide](docs/brand.md) for naming and visual direction.

## Features

- Register HTTP/HTTPS endpoints and configure monitoring intervals, failure/recovery thresholds and flapping detection.
- Enable or pause scheduled monitoring and request immediate checks.
- Process scheduled and manual jobs in a separate worker process.
- Store HTTP status, latency, result and timestamp for every completed check.
- Open one active incident per service after its configurable consecutive-failure threshold is met (default 2, range 1–10).
- Resolve incidents only after the configurable consecutive-recovery threshold is met (default 2, range 1–10), preventing single successful probes from clearing ongoing outages.
- Detect service flapping from recent up/down transitions in a configurable time window, expose the state through service APIs and audit flapping start/stop transitions without suppressing sustained outages.
- Record incident opening, acknowledgement, resolution, deployment-correlation and escalation events in an incident timeline and organisation audit history.
- Define organisation-scoped on-call rotations with ordered active members and configurable fixed-duration hand-offs.
- Configure per-service escalation policies with up to 10 timed steps, each targeting an on-call schedule; due steps resolve the current assignee, record audit/timeline events and queue idempotent signed webhook deliveries.
- Stop pending escalation automatically when an incident is acknowledged or resolved, or when its policy is disabled; changing steps during an active run requires disabling the policy first.
- Automatically associate same-service GitHub deployments from the preceding 30 minutes or overlapping the incident period; show linked incidents/deployments in both detail APIs without treating temporal proximity as proof of cause.
- Expose tenant-scoped incident list, detail, status filtering and acknowledgement endpoints.
- Create one postmortem per resolved incident, publish immutable narratives and track corrective actions with organisation-scoped assignees and due dates.
- Ingest bounded batches of gauge and cumulative-counter telemetry, with tenant-scoped metric catalogs, time-range queries, idempotent samples and configurable retention.
- Calculate rolling probe-based availability and latency SLIs from historical service checks, with explicit insufficient-data results.
- Manage per-service SLOs through tenant-scoped create, list, retrieve, update and delete endpoints; retrieve on-demand SLI results through a read-scoped reporting endpoint.
- Calculate remaining error budgets from rolling probe-based SLI observations using exact decimal arithmetic, preserving negative budgets when an allowance is exceeded.
- Aggregate tenant-scoped service health, incident activity, SLO compliance and firing SLO alerts through a bounded reliability overview endpoint.
- Manage opt-in public status-page definitions and expose privacy-limited service health, incident summaries, explicitly published incident updates and aggregated uptime through an anonymous JSON API.
- Configure organisation-scoped HTTPS webhook endpoints for incident lifecycle events, including `incident.escalated`.
- Queue signed webhook deliveries transactionally through a durable outbox with leases, idempotency keys, bounded retries and delivery history.
- Send opt-in plain-text incident and SLO emails through a separate Resend-backed durable outbox. Preferences default off, recipient addresses are resolved at send time and disabled recipients are cancelled before delivery.
- Publish append-only, owner/admin-authored incident updates to selected public status pages without exposing internal check errors, telemetry or event details. SMS and push still require an external receiver/provider.
- Inspect delivery details and tenant-scoped queue summaries; manually retry dead deliveries with audited, bounded recovery controls.
- Provision organisations with an initial owner API key and owner account.
- Create user accounts with Argon2id password hashes.
- Issue organisation-bound bearer sessions with a 12-hour lifetime and hashed token storage.
- Verify user email addresses with random, hashed, expiring, single-use tokens and extend `GET /api/v1/auth/me` with `email_verified` and `email_verified_at`.
- Provide enumeration-safe password recovery with the existing password policy and Argon2id hashing; a completed reset revokes every session for that user across all organisations and does not sign the user in.
- Queue identity verification and recovery emails through the existing durable Resend-backed outbox and worker, independent of tenant incident/SLO notification preferences, with a validated operator-configured public action base URL.
- Enroll RFC 6238 TOTP authenticators with encrypted secrets, generate ten single-use recovery codes stored only as hashes, and require a password-first login challenge completed through `POST /api/v1/auth/mfa/verify` before issuing a session for MFA-enabled users.
- Require an optional `mfa_code` from existing MFA-enabled users on owner bootstrap and invitation acceptance, revoke outstanding MFA login challenges on password reset while keeping MFA enabled, and expose signed-in management endpoints for enrollment, status, recovery-code regeneration and disable.
- Invite users, assign Owner/Admin/Member/Viewer roles, and revoke memberships.
- Resolve permissions from live membership records on every authenticated request.
- Apply shared PostgreSQL-backed fixed-window throttles to login, bootstrap, invitation acceptance, email verification, password recovery and MFA routes (including account-scoped MFA buckets), returning HTTP 429 with retry guidance, failing closed with 503 when the limiter is unavailable, and failing closed for key-dependent MFA operations when MFA encryption configuration is unavailable.
- Rotate MFA secret envelopes from the previous key to the current key with an explicit operator command (`python -m app.mfa_key_rotation --dry-run`, `--apply`, `--verify-retirement`) that preserves TOTP secrets, replay counters, confirmation state and timestamps, outputs only aggregate counts, is concurrency-safe and never runs automatically at startup. Worker maintenance also prunes unusable login challenges and abandoned unconfirmed enrollments in bounded batches without touching confirmed credentials.
- Run production backup infrastructure through the operator CLI (`python -m app.backup`) and optional existing worker scheduler: local filesystem or S3-compatible HTTPS storage, no-credential local development defaults, streaming AES-256-GCM backup encryption with separate current/previous key IDs, non-secret v1/v2 manifests, atomic local publication/verified uploads, advisory/file-locked scheduled backups with persisted state/ledger and cooldown alerts, conservative storage-aware retention with deletion audit records, fail-closed isolated restore/smoke, and a repeatable isolated recovery rehearsal readiness report that never claims production recovery. Never restores automatically on startup or production; see [docs/disaster-recovery.md](docs/disaster-recovery.md).
- Issue organisation-scoped API keys using any subset of the 13 registered scopes; user sessions derive scopes from their current organisation role, and full-access legacy keys are backfilled when new scopes are introduced by migrations.
- Store only API-key hashes and prefixes; return plaintext tokens only once at issuance.
- Record identity, membership, invitation and API-key security events in organisation-scoped audit history.
- Enforce organisation ownership for service, check-history, job, member and audit lookups.
- Resolve public monitor targets once and dial the validated IP directly, retaining hostname TLS verification for HTTPS.
- Reject local/reserved hostnames, non-public addresses, URL credentials and non-default ports.
- Version the schema with Alembic and run automated tests in GitHub Actions.

## API-key scopes

API keys carry an explicit, subset-scoped permission list; a key cannot grant a scope its owner does not possess. User sessions instead receive permissions from their live organisation role. The 13 registered scopes are:

| Scope | Grants |
|---|---|
| `monitor:read` | Read services, checks, incidents, reliability overview and monitoring metadata |
| `monitor:write` | Register/update services, queue checks, manage escalation policies |
| `keys:manage` | Issue and revoke API keys |
| `notifications:read` | Read webhook endpoint and notification delivery history |
| `notifications:manage` | Manage webhook endpoints and retry dead deliveries |
| `deployments:read` | Read GitHub integrations and deployment history |
| `deployments:manage` | Connect/disable GitHub integrations and receive deployment webhooks |
| `telemetry:read` | Read metric definitions, samples and SLO/SLI data |
| `telemetry:write` | Ingest telemetry samples |
| `slos:read` | Read SLO objectives, SLI/error-budget/burn-rate calculations and alert policy state/events |
| `slos:write` | Manage SLO objectives and alert policies |
| `oncall:read` | Read on-call schedules, assignees and escalation state |
| `oncall:manage` | Manage schedules and escalation policies |

Role-derived session scopes:

| Role | Scopes |
|---|---|
| Owner / Admin | All 13 scopes |
| Member | `monitor:read`, `monitor:write`, `telemetry:read`, `telemetry:write`, `slos:read`, `slos:write`, `oncall:read` |
| Viewer | `monitor:read`, `telemetry:read`, `slos:read`, `oncall:read` |

Admins cannot grant or manage Owner/Admin roles. Full-access legacy keys are the keys carrying `monitor:read`, `monitor:write` and `keys:manage`; migrations `0005_webhook_notifications`, `0007_github_deployments`, `0009_telemetry_ingestion`, `0010_service_level_objectives` and `0018_oncall_escalation` additively add `notifications:*`, `deployments:*`, `telemetry:*`, `slos:*` and `oncall:*` scopes respectively. Deliberately narrower keys are not upgraded. See [docs/identity-lifecycle-security.md](docs/identity-lifecycle-security.md) for credential handling and [docs/operations/production-secrets.md](docs/operations/production-secrets.md) for key/secret management.

## Stack

| Layer | Technology |
|---|---|
| API | Python 3.12, FastAPI, Pydantic |
| Identity | Argon2id, opaque bearer sessions, organisation role-based access |
| Database | PostgreSQL 17, SQLAlchemy 2, Alembic; telemetry metrics, series and timestamped samples |
| Outbound checks | DNS-pinned sockets, Python `http.client` and TLS |
| Jobs | PostgreSQL-backed queue, `SKIP LOCKED` claiming and worker leases |
| Runtime | Docker Compose |
| Quality | Pytest, Ruff, GitHub Actions |

A database-backed job queue is intentional for the early milestones: job state and service state share one transactional database. Redis/Celery can be introduced when workload and scheduling requirements justify a separate broker.

## Run locally

Prerequisites: Docker Desktop with Compose, or Python 3.12 and PostgreSQL.

```bash
cp .env.example .env
```

Set `OGNIVAR_BOOTSTRAP_KEY` in `.env` to a long random provisioning secret. Change `POSTGRES_PASSWORD` as well when using the Compose database, keeping `DATABASE_URL` in sync for running the app outside Compose. The default Compose database credentials are for local development only. To exercise the MFA API locally, also set `OGNIVAR_MFA_ENCRYPTION_KEY` to a random value of at least 32 characters containing no whitespace; MFA cryptographic routes return HTTP 503 until a current key is configured, while non-MFA authentication remains available. Keep real keys out of version control and back them up separately from database backups. Optional MFA lifecycle settings are `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` (one previous key during rotation), `OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS` (default 24), `OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS` (default 24) and `OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE` (default 500). The worker does not require MFA encryption keys; Compose explicitly blanks them for the worker. Key rotation is an explicit operator action described in [docs/operations-runbook.md](docs/operations-runbook.md).

Then run:

```bash
docker compose up --build
```

The API is available at `http://localhost:8000`. Process liveness is available at `/health`, database readiness at `/ready`, Prometheus operational metrics at `/metrics` (restricted to loopback by default; see [docs/operations-runbook.md](docs/operations-runbook.md)), and OpenAPI documentation at `http://localhost:8000/docs`. These local-development instructions are not a production deployment recipe; complete the [production-readiness checklist](docs/production-readiness.md) before internet exposure.

## First-time provisioning

After migrations have run, the `default` organisation contains any services carried forward from Milestone 1. Issue its first tenant API key once:

```bash
curl -X POST http://localhost:8000/api/v1/bootstrap/default-key \
  -H "X-OGNIVAR-Bootstrap-Key: $OGNIVAR_BOOTSTRAP_KEY"
```

The response contains a plaintext API key. Store it securely; OGNIVAR does not store the original token and cannot display it again.

Create the initial human owner account for the default organisation. The password must be at least 12 characters:

```bash
curl -X POST http://localhost:8000/api/v1/auth/bootstrap-owner \
  -H "X-OGNIVAR-Bootstrap-Key: $OGNIVAR_BOOTSTRAP_KEY" \
  -H "Content-Type: application/json" \
  -d '{"organization_slug":"default","email":"owner@example.com","display_name":"Organisation Owner","password":"replace-with-a-long-passphrase"}'
```

This endpoint can initialise an organisation only while it has no memberships. It returns a bearer session token once. The bootstrap key is for provisioning only; normal user and integration requests use their own credentials.

For another organisation, first create it through `POST /api/v1/organizations`, then run the owner bootstrap endpoint with that organisation's slug.

## User authentication

Sign in by providing the email, password and organisation slug:

```bash
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"organization_slug":"default","email":"owner@example.com","password":"your-passphrase"}'
```

Use the returned `token` as a bearer credential:

```bash
curl http://localhost:8000/api/v1/auth/me \
  -H "Authorization: Bearer ogns_your-session-token"
```

Sessions expire after 12 hours. Log out with `POST /api/v1/auth/logout`. A user who belongs to multiple organisations signs in separately for each organisation context.

Signed-in users can request email verification with `POST /api/v1/auth/email-verification/request` and confirm with `POST /api/v1/auth/email-verification/confirm`. Password recovery is available through `POST /api/v1/auth/password-reset/request` and `POST /api/v1/auth/password-reset/confirm`. Identity tokens are random, stored only as hashes, bound to the user's current email address, strictly expiring and single-use; requesting a replacement invalidates earlier tokens. Password reset is enumeration-safe, sends no message to unverified or disabled accounts, revokes all sessions for the user across organisations and requires a new sign-in. Verification and recovery messages are queued through the existing durable email outbox and worker; live delivery requires configured Resend credentials, a validated `OGNIVAR_PUBLIC_ACTION_BASE_URL` and a stable dedicated `OGNIVAR_IDENTITY_TOKEN_KEY`. Local development remains usable without live email credentials; queued identity messages are not processed until delivery is configured. Password reset also revokes outstanding MFA login challenges while keeping MFA enabled. See [docs/identity-lifecycle-security.md](docs/identity-lifecycle-security.md) for identity lifecycle details and known limitations.

### Multi-factor authentication

MFA is password-first. Users without a confirmed MFA credential, including users with only a pending enrollment, continue to receive the existing `AuthSessionOut` session from `POST /api/v1/auth/login`. When a confirmed credential exists, login returns HTTP 200 with `mfa_required: true`, a single-use `ogmc_` challenge token, an expiry and `methods: ["totp", "recovery_code"]`, and issues no session. Complete the challenge through `POST /api/v1/auth/mfa/verify`:

```bash
curl -X POST http://localhost:8000/api/v1/auth/mfa/verify \
  -H "Content-Type: application/json" \
  -d '{"challenge_token":"ogmc_challenge-token-from-login","code":"123456"}'
```

A successful verify returns the normal bearer session. Signed-in users manage MFA through `POST /api/v1/auth/mfa/enrollment` (returns the TOTP secret and `otpauth_uri` once), `POST /api/v1/auth/mfa/enrollment/confirm` (returns ten recovery codes once), `GET /api/v1/auth/mfa/status`, `POST /api/v1/auth/mfa/recovery-codes/regenerate` and `POST /api/v1/auth/mfa/disable`. TOTP secrets are AES-256-GCM encrypted with key-ID envelopes (`mfa1:<key_id>:<payload>`); recovery-code and challenge tokens are stored only as SHA-256 hashes. Existing MFA-enabled users must supply the optional `mfa_code` on owner bootstrap and invitation acceptance. MFA login for MFA-enabled users and cryptographic MFA operations require a current `OGNIVAR_MFA_ENCRYPTION_KEY` on the API and fail closed with HTTP 503 when MFA key configuration or rate limiting is unavailable; status remains a read-only state lookup. Operators rotate envelopes with `python -m app.mfa_key_rotation --dry-run`, `--apply` and `--verify-retirement` (no HTTP endpoint, no automatic startup rotation), and the worker prunes unusable login challenges and abandoned unconfirmed enrollments after configurable retention. Re-encryption after key compromise is containment only and requires user re-enrollment. There is no browser MFA UI, no passkey/SMS/OAuth login and no administrative MFA reset; see [docs/multi-factor-authentication.md](docs/multi-factor-authentication.md) for contracts, key rotation, cleanup, backup and limitations.

## Application request throttling

The API applies shared PostgreSQL-backed fixed-window limits before sensitive handlers run:

| Route group | Limit |
|---|---:|
| Login | 5 requests per transport-peer address per 60 seconds |
| Owner bootstrap, default-key bootstrap and organisation provisioning (shared bucket) | 3 requests per transport-peer address per 5 minutes |
| Invitation acceptance | 5 requests per transport-peer address per 5 minutes |
| Email verification request | 5 requests per transport-peer address per 5 minutes, plus 5 per user ID per 5 minutes |
| Email verification confirm | 10 requests per transport-peer address per 5 minutes |
| Password reset request | 10 requests per transport-peer address per 15 minutes, plus 5 per normalised email HMAC per 15 minutes |
| Password reset confirm | 10 requests per transport-peer address per 15 minutes |
| MFA login verify | 10 requests per transport-peer address per 5 minutes, plus 10 per challenge user ID per 15 minutes after valid challenge lookup |
| MFA enrollment | 10 requests per transport-peer address per 5 minutes, plus 5 per user ID per 5 minutes |
| MFA enrollment confirm | 10 requests per transport-peer address per 5 minutes, plus 5 per user ID per 5 minutes |
| MFA status | 60 requests per transport-peer address per 60 seconds |
| MFA recovery-code regeneration | 5 requests per transport-peer address per 15 minutes, plus 5 per user ID per 15 minutes |
| MFA disable | 5 requests per transport-peer address per 15 minutes, plus 5 per user ID per 15 minutes |

A rejected request returns HTTP 429 with `Retry-After` and rate-limit headers. If the rate-limit database operation fails, protected routes fail closed with HTTP 503 with retry guidance. MFA cryptographic configuration errors also fail closed with HTTP 503. Bucket identifiers are HMAC-SHA256 digests; raw client addresses are not stored. The worker removes expired buckets in bounded batches.

The limiter uses the effective transport peer after trusted-proxy header processing. Uvicorn's `ProxyHeadersMiddleware` ignores `X-Forwarded-For`, `X-Forwarded-Proto` and `Host` from untrusted peers, but a request whose peer is listed in `OGNIVAR_TRUSTED_PROXY_HOSTS` can supply client identity through those headers; the ingress must overwrite rather than append them. The application therefore uses the resulting peer/client identity for fixed-window buckets rather than blindly trusting arbitrary forwarded headers. When all requests arrive through one reverse proxy that overwrites `X-Forwarded-For` with the real client, per-client buckets are meaningful; if the proxy does not do so or the API is reached directly, requests share the direct peer identity. Keep per-client throttling at the trusted ingress as well. The database-backed limiter coordinates API replicas but does not replace global ingress limits, account-level abuse controls or network protection. Set a dedicated stable `OGNIVAR_RATE_LIMIT_HASH_KEY`; if it is blank, the configured bootstrap key is used.

## Invitations and roles

Owners and admins can list members and pending invitations. Invitations are created through `POST /api/v1/invitations` with an email and role. The response includes a one-time invitation token; deliver that token to the invitee through a trusted channel. Tokens expire after 72 hours and are stored only as hashes.

The invitee accepts through `POST /api/v1/invitations/accept` with the token and a password. A new user must also provide `display_name`. An existing user must verify their existing password; if that user already has confirmed MFA, they must also supply `mfa_code` (a TOTP or recovery code). Acceptance creates the organisation membership and a new organisation-scoped session.

| Role | Permissions |
|---|---|
| Owner | Full organisation control, including assigning any role |
| Admin | Manage member/viewer access, invitations, API keys and audit history |
| Member | Read and manage monitored services |
| Viewer | Read-only monitoring access |

Admins cannot grant or manage Owner/Admin roles. The API prevents removal or demotion of the last owner. Removing a member revokes that member's sessions for the organisation.

## API surface

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/bootstrap/default-key` | Issue the initial default-organisation key |
| POST | `/api/v1/auth/bootstrap-owner` | Create the first owner account for an organisation (existing MFA users supply `mfa_code`) |
| POST | `/api/v1/auth/login` | Create an organisation-scoped user session, or return an MFA login challenge when MFA is enabled |
| POST | `/api/v1/auth/mfa/verify` | Complete an MFA login challenge and create a session |
| POST | `/api/v1/auth/mfa/enrollment` | Start or replace a pending TOTP enrollment (user session required) |
| POST | `/api/v1/auth/mfa/enrollment/confirm` | Confirm TOTP enrollment and return one-time recovery codes |
| GET | `/api/v1/auth/mfa/status` | Read MFA enabled/pending state and remaining recovery-code count |
| POST | `/api/v1/auth/mfa/recovery-codes/regenerate` | Replace recovery codes after password and TOTP verification |
| POST | `/api/v1/auth/mfa/disable` | Disable MFA after password and TOTP/recovery-code verification |
| GET | `/api/v1/auth/me` | Read the current user (including `email_verified`) and organisation role |
| POST | `/api/v1/auth/logout` | Revoke the current session |
| POST | `/api/v1/auth/email-verification/request` | Queue a verification message for the signed-in user's email |
| POST | `/api/v1/auth/email-verification/confirm` | Verify email with a single-use token |
| POST | `/api/v1/auth/password-reset/request` | Queue a reset message if an eligible account exists |
| POST | `/api/v1/auth/password-reset/confirm` | Reset password, revoke all sessions and require sign-in |
| POST | `/api/v1/invitations` | Invite a user |
| POST | `/api/v1/invitations/accept` | Accept an invitation (existing MFA users supply `mfa_code`) |
| GET | `/api/v1/invitations` | List pending invitations |
| DELETE | `/api/v1/invitations/{id}` | Revoke a pending invitation |
| GET | `/api/v1/members` | List organisation members |
| PATCH | `/api/v1/members/{id}` | Change a member's role |
| DELETE | `/api/v1/members/{id}` | Remove a member |
| POST | `/api/v1/on-call/schedules` | Create an ordered on-call rotation |
| GET | `/api/v1/on-call/schedules` | List on-call schedules with the current assignee |
| GET | `/api/v1/on-call/schedules/{id}` | Read an on-call schedule and its current assignee |
| PATCH | `/api/v1/on-call/schedules/{id}` | Update rotation interval, start time, members or enabled state |
| DELETE | `/api/v1/on-call/schedules/{id}` | Disable a schedule not used by an enabled escalation policy |
| GET | `/api/v1/audit-events` | Read organisation security events |
| POST | `/api/v1/organizations` | Provision an organisation and issue its owner key (bootstrap key required) |
| GET | `/api/v1/organization` | Read the current organisation (requires `monitor:read`) |
| POST | `/api/v1/api-keys` | Issue a scoped integration key |
| GET | `/api/v1/api-keys` | List current-organisation key metadata |
| DELETE | `/api/v1/api-keys/{id}` | Revoke a key in the current organisation |
| POST | `/api/v1/services` | Register a service |
| GET | `/api/v1/services` | List current-organisation services |
| POST | `/api/v1/services/{id}/slos` | Create an SLO objective |
| GET | `/api/v1/services/{id}/slos` | List objectives for a service |
| GET | `/api/v1/services/{id}/slos/{slo_id}` | Read one objective |
| PATCH | `/api/v1/services/{id}/slos/{slo_id}` | Update an objective |
| DELETE | `/api/v1/services/{id}/slos/{slo_id}` | Delete an objective |
| GET | `/api/v1/services/{id}/slos/{slo_id}/sli` | Calculate the current probe-based SLI |
| GET | `/api/v1/services/{id}/slos/{slo_id}/error-budget` | Calculate allowed/consumed/remaining error budget |
| GET | `/api/v1/services/{id}/slos/{slo_id}/burn-rate` | Calculate error rate and burn rate across 1h/6h/24h/3d windows |
| POST | `/api/v1/services/{id}/slos/{slo_id}/alert-policies` | Create an SLO alert policy |
| GET | `/api/v1/services/{id}/slos/{slo_id}/alert-policies` | List alert policies |
| GET | `/api/v1/services/{id}/slos/{slo_id}/alert-policies/{policy_id}` | Read one alert policy |
| PATCH | `/api/v1/services/{id}/slos/{slo_id}/alert-policies/{policy_id}` | Update an alert policy |
| DELETE | `/api/v1/services/{id}/slos/{slo_id}/alert-policies/{policy_id}` | Delete an alert policy |
| GET | `/api/v1/services/{id}/slos/{slo_id}/alert-policies/{policy_id}/state` | Read the latest evaluator state |
| GET | `/api/v1/services/{id}/slos/{slo_id}/alert-policies/{policy_id}/events` | Read firing/resolution transition history |
| POST | `/api/v1/services/{id}/escalation-policy` | Create a service's timed escalation policy |
| GET | `/api/v1/services/{id}/escalation-policy` | Read a service's escalation policy and ordered steps |
| PATCH | `/api/v1/services/{id}/escalation-policy` | Enable, disable, rename or replace a service policy |
| GET | `/api/v1/reliability/overview` | Read tenant-wide reliability summaries and the 10 most recent active incidents (requires `monitor:read` and `slos:read`) |
| GET/PUT | `/api/v1/notification-preferences/me` | Read or update the signed-in user email preferences |
| GET/POST | `/api/v1/status-pages` | List or create public pages (owner/admin session required) |
| PATCH/DELETE | `/api/v1/status-pages/{id}` | Update or remove a public page (owner/admin session required) |
| GET | `/api/v1/public/status-pages/{slug}` | Anonymous public status data |
| GET | `/api/v1/services/{id}` | Read service details |
| PATCH | `/api/v1/services/{id}` | Enable or pause monitoring |
| POST | `/api/v1/services/{id}/checks` | Queue an immediate check |
| GET | `/api/v1/services/{id}/checks` | Read check history |
| GET | `/api/v1/jobs/{id}` | Inspect a current-organisation job |
| GET | `/api/v1/incidents` | List current-organisation incidents, optionally filtered by status |
| GET | `/api/v1/incidents/{id}` | Read an incident, event timeline and temporally correlated deployments |
| POST | `/api/v1/incidents/{id}/acknowledge` | Acknowledge an active incident |
| POST | `/api/v1/incidents/{id}/updates` | Publish an owner/admin incident update |
| GET | `/api/v1/incidents/{id}/updates` | Read incident updates |
| POST | `/api/v1/incidents/{id}/postmortem` | Create a draft postmortem for a resolved incident |
| GET | `/api/v1/incidents/{id}/postmortem` | Read an incident's postmortem |
| GET | `/api/v1/postmortems` | List organisation postmortems |
| GET | `/api/v1/postmortems/{id}` | Read a postmortem, incident context and corrective actions |
| PATCH | `/api/v1/postmortems/{id}` | Update a draft narrative |
| POST | `/api/v1/postmortems/{id}/publish` | Publish a complete postmortem |
| POST | `/api/v1/postmortems/{id}/actions` | Create a corrective action |
| PATCH | `/api/v1/postmortems/{id}/actions/{action_id}` | Update a corrective action |
| POST | `/api/v1/webhook-endpoints` | Create a signed incident webhook endpoint |
| GET | `/api/v1/webhook-endpoints` | List organisation webhook endpoints |
| PATCH | `/api/v1/webhook-endpoints/{id}` | Update endpoint events or enabled state |
| DELETE | `/api/v1/webhook-endpoints/{id}` | Disable an endpoint without deleting history |
| GET | `/api/v1/notification-deliveries` | List tenant-scoped webhook delivery history |
| GET | `/api/v1/slo-notification-deliveries` | List tenant-scoped SLO alert webhook delivery history |
| GET | `/api/v1/slo-notification-deliveries/analytics` | Summarize SLO alert delivery states and success rate |
| GET | `/api/v1/notification-deliveries/summary` | Summarize delivery states and oldest outstanding work |
| GET | `/api/v1/notification-deliveries/{id}` | Inspect a delivery and its event payload |
| POST | `/api/v1/notification-deliveries/{id}/retry` | Queue an audited, bounded retry of a dead delivery |
| POST | `/api/v1/github-integrations` | Connect a GitHub repository to a monitored service |
| GET | `/api/v1/github-integrations` | List current-organisation GitHub integrations |
| PATCH | `/api/v1/github-integrations/{id}` | Enable or disable a GitHub integration |
| DELETE | `/api/v1/github-integrations/{id}` | Disable a GitHub integration |
| POST | `/api/v1/github-integrations/{id}/webhook` | Receive signed GitHub deployment events |
| GET | `/api/v1/deployments` | Read tenant-scoped deployment history |
| GET | `/api/v1/deployments/{id}` | Read a deployment timeline and its correlated incidents |
| POST | `/api/v1/services/{id}/telemetry` | Ingest a bounded batch of gauge/counter samples (requires `telemetry:write`) |
| GET | `/api/v1/services/{id}/telemetry/metrics` | List tenant-scoped metric definitions and sample coverage (requires `telemetry:read`) |
| GET | `/api/v1/services/{id}/telemetry/points` | Query raw samples by metric and bounded time range (requires `telemetry:read`) |

The normal monitoring API accepts either `X-API-Key` or `Authorization: Bearer`. API keys retain their scope restrictions; user sessions receive permissions from their current organisation role. MFA management endpoints require an organisation user session and reject organisation API keys with HTTP 403. Telemetry uses dedicated `telemetry:read` and `telemetry:write` scopes: Owner/Admin/Member roles receive both and Viewer receives read-only access. On-call reads use `oncall:read`; Owner/Admin can manage schedules and policies through `oncall:manage`, while Member/Viewer sessions remain read-only. Existing full-access API keys receive the new on-call scopes through migration `0018_oncall_escalation`; deliberately narrower keys are unchanged. Supply only one credential type per request.

The table above is the main HTTP surface. Canonical contracts and pagination/error semantics for SLO, reliability-overview and telemetry live in [docs/slo.md](docs/slo.md), [docs/reliability-overview-api.md](docs/reliability-overview-api.md) and [docs/telemetry.md](docs/telemetry.md); those documents are authoritative for route-level details.

Telemetry accepts gauges and cumulative counters. A metric's type and unit cannot change after registration. Samples are grouped into attribute series and are unique by series and observation timestamp; identical retries are idempotent and conflicting values return 409. Each service may register up to 100 metrics, each metric up to 100 series, and each batch up to 500 points. Query ranges are limited to 31 days and use keyset pagination. The worker removes expired samples in bounded batches using the configured `TELEMETRY_RETENTION_DAYS` value (default 90 days, allowed range 7–365). Telemetry ingestion is JSON API only in this release; OTLP/Prometheus remote-write and histograms remain future work. The internal SLI engine calculates probe-based availability and latency against persisted SLO objectives. SLO management/reporting, error-budget and multi-window burn-rate calculations, alert-policy management, scheduled evaluation, alert-state history, SLO webhook delivery and delivery analytics are implemented. The reliability overview API aggregates tenant-scoped service health, incidents, SLO compliance and currently firing alerts; opt-in public status pages are exposed as an anonymous JSON API for separately hosted clients.

## One-shot worker execution

The worker can run as a persistent process or as a bounded one-shot task for manual diagnostics or an external scheduler. One-shot mode schedules due health checks and processes bounded check, escalation, webhook-delivery and email-delivery work, then exits:

```bash
python -m app.worker --once
```

The defaults are up to 10 check jobs, 10 escalation steps, 10 notification deliveries and a 45-second soft runtime budget. Override these with `--max-check-jobs`, `--max-escalation-jobs`, `--max-notification-jobs`, `--max-email-notification-jobs` and `--max-runtime-seconds`. Job state, leases and retries remain in PostgreSQL, so work left in the durable queues can be picked up by the next invocation. The runtime budget is checked between jobs and cannot interrupt an individual in-flight HTTP check or webhook request.

One-shot mode does not configure a scheduler or guarantee a particular monitoring interval; the external scheduler's cadence determines how often due services are discovered. The local `docker compose up --build` worker continues to use persistent polling for development.

## Neon PostgreSQL connection settings

For Neon, configure two connection strings in the private environment file or deployment secrets:

- `DATABASE_URL`: Neon pooled connection URL (its hostname contains `-pooler`) for the API and worker.
- `DATABASE_URL_UNPOOLED`: Neon direct connection URL (without `-pooler`) for Alembic schema migrations and direct database maintenance.

OGNIVAR normalizes standard `postgresql://` and `postgres://` URLs to SQLAlchemy's `postgresql+psycopg://` driver because this project uses SQLAlchemy 2.0 with Psycopg 3. For Neon hosts, it enforces `sslmode=verify-full`, the system CA store, and SCRAM channel binding. When the runtime URL uses Neon's `-pooler` hostname, SQLAlchemy uses `NullPool` to avoid layering a client-side connection pool on top of Neon's PgBouncer transaction pool. Local and other direct PostgreSQL connections use a small bounded pool with `pool_pre_ping`.

Alembic uses `DATABASE_URL_UNPOOLED` and rejects a Neon hostname containing `-pooler`; migrations require a direct connection. If the variable is blank or unset, it falls back to `DATABASE_URL` for local development. The local `docker-compose.yml` explicitly clears the unpooled variable in its migration container so local migrations always target the local Compose database, even if your private `.env` also contains Neon credentials.

Keep real connection strings in a private environment file or deployment secret manager. Never commit them or send them in chat. Use a separate least-privilege migration database role when creating the Neon credentials; this deployment path does not create roles or grant database privileges.

### Neon Compose deployment

The separate `docker-compose.neon.yml` runs OGNIVAR against Neon without starting a local PostgreSQL container. It uses the pooled URL for API and worker traffic and the direct URL for Alembic migrations. The API and worker containers explicitly clear `DATABASE_URL_UNPOOLED`; the migration container receives only the two database URL variables it needs.

Create a private Neon environment file from the template:

PowerShell:

```powershell
Copy-Item .env.neon.example .env.neon
```

macOS/Linux:

```bash
cp .env.neon.example .env.neon
```

Edit `.env.neon` and replace both example connection strings with the URLs from your Neon project's Connect dialog. Keep each URL enclosed in single quotes so Compose treats special characters in passwords literally. The `DATABASE_URL` hostname must contain `-pooler`; the `DATABASE_URL_UNPOOLED` hostname must not. Replace the bootstrap placeholder with a long random value before exposing the API. The real `.env.neon` file is ignored by Git.

Validate the configuration before starting containers:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml config --quiet
```

Start the Neon-backed API and continuously running worker; the worker starts after migrations complete:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml up -d api worker
```

Compose runs the migration service as a dependency before starting the API and worker. The worker uses Neon's pooled URL, clears `DATABASE_URL_UNPOOLED`, and restarts after unexpected exits. Docker's normal stop operation sends SIGTERM; the worker finishes its current operation and exits, with its durable job lease allowing recovery if Docker must eventually force-stop it. An explicit Compose stop remains stopped despite the `unless-stopped` restart policy.

Check worker state:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml ps worker
```

View worker logs:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml logs -f worker
```

Stop and later restart the worker:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml stop worker
docker compose --env-file .env.neon -f docker-compose.neon.yml restart worker
```

For a bounded one-shot diagnostic run while the persistent service is stopped, explicitly override the Compose command with the module and `--once` options:

```powershell
docker compose --env-file .env.neon -f docker-compose.neon.yml run --rm --no-deps worker python -m app.worker --once --max-check-jobs 10 --max-notification-jobs 10 --max-runtime-seconds 45
```

The one-shot mode remains available as `python -m app.worker --once` inside a running application environment. It uses the same durable queue and lease handling, then exits. The continuous worker polls at `WORKER_POLL_SECONDS` when there is no work, so it will keep Neon compute active while deployed; account for this in your Neon plan and compute-idle requirements.

If the source has changed and the deployment uses a locally built image, add `--build` before `-d` when bringing up the API and worker.

## Backup and recovery

Production backup infrastructure is available through the guarded operator CLI and optional worker scheduling (no public backup/restore API endpoint, no automatic restore or migration at startup, no paid infrastructure required):

```bash
uv run python -m app.backup --help
uv run python -m app.backup create --source-env DATABASE_URL_UNPOOLED --output-dir ./backups
uv run python -m app.backup verify --artifact ./backups/ognivar-backup-<timestamp>-<hex>.dump
```

The default `local` backend and `./backups` directory need no external credentials. Configure `OGNIVAR_BACKUP_ENCRYPTION_REQUIRED=true` and a secret-manager-provided `OGNIVAR_BACKUP_ENCRYPTION_KEY` to encrypt backups with streaming AES-256-GCM (manifest v2 records a non-secret key ID; optional `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` supports rotation). Backup keys must be separate from MFA encryption keys and all other secrets; never store keys alongside backups. An optional `s3` backend uses an HTTPS S3-compatible endpoint with SigV4 and requires encryption; no object-storage SDK or cloud credentials are required for local development or CI. All variables/defaults are documented in [docs/disaster-recovery.md](docs/disaster-recovery.md) and listed as safe placeholders in `.env.example` / `.env.neon.example`.

Scheduled backups are disabled by default. Enable `OGNIVAR_BACKUP_SCHEDULE_ENABLED=true` in the worker with a protected direct source URL variable (`OGNIVAR_BACKUP_SOURCE_ENV`), storage/destination, encryption, and a persistent `OGNIVAR_BACKUP_STATE_DIR`; the worker uses PostgreSQL advisory locking (file-lock fallback), state/run ledger, interrupted-run recovery, graceful shutdown and optional post-success retention. The runtime image includes PostgreSQL 17 client tools; local Compose mounts named backup volume `ognivar_backups`. The Neon Compose worker keeps `DATABASE_URL_UNPOOLED` blank and expects a dedicated direct `OGNIVAR_BACKUP_SOURCE_DATABASE_URL` when scheduling is enabled. Never use a Neon pooler URL for backups.

Verification checks integrity, encryption/key availability and PostgreSQL archive readability (use `--artifact-name` for configured local/object storage):

```bash
uv run python -m app.backup verify --artifact-name ognivar-backup-<timestamp>-<hex>.dump
```

Restores and rehearsals require a disposable empty target, explicit `--mode isolated-rehearsal` and `--confirm-isolated-target` acknowledgements, and matching backup/MFA keys kept separately from database backups. Use PostgreSQL 17-compatible client tools (`OGNIVAR_PG_DUMP` / `OGNIVAR_PG_RESTORE` may pin their paths). For a disposable local rehearsal, verify and run:

```bash
uv run python -m app.backup rehearse --latest \
  --target-env OGNIVAR_RESTORE_DATABASE_URL \
  --mode isolated-rehearsal \
  --confirm-isolated-target \
  --report-file ./reports/recovery-rehearsal.json
```

Never point the target at production. The report records backup identifier/timestamp, verification and encryption results, restore/target-scope details, database consistency, MFA/worker/API recovery checks, total duration and failures, and explicitly classifies the run as an isolated rehearsal rather than production recovery. Retention works on local or configured S3 storage, is dry-run by default (`uv run python -m app.backup retention --backup-dir ./backups --keep-newest 3 --min-age-hours 24`), requires `--apply` to delete, protects newest/known-good/key-available backups, revalidates before deletion, and writes sanitized deletion audit records to the state directory. See [docs/disaster-recovery.md](docs/disaster-recovery.md) and [docs/operations-runbook.md](docs/operations-runbook.md) for procedures, safety boundaries, configuration, key lifecycle, monitoring/alerts, Neon compatibility, limitations and production prerequisites. Local backups do not protect against host loss; copy verified backups to encrypted, access-controlled off-host storage and validate live S3-compatible/Neon/provider PITR behavior separately.

## Production deployment and release tooling

Milestone 7.9 and Milestone 8.0 add production deployment, provisioning and controlled-launch contracts. Validate role configuration and secret contracts without printing secrets:

```bash
uv run python -m app.runtime_config --role api --environment production --summary --json
uv run python -m app.secret_contract --role api --environment production --json
uv run python -m app.environment_inventory --role api --environment production --missing --json
uv run python -m app.deployment_manifest --environment production --role api --json
uv run python -m app.deployment_preflight --role api --environment production --mode config-only --json
uv run python -m app.release_artifacts --environment production --role api --json
uv run python -m app.launch_readiness --template --environment production --role api --json
docker compose config --quiet
```

The release/launch sequence is documented in [docs/operations/controlled-launch.md](docs/operations/controlled-launch.md) and [docs/operations/production-deployment.md](docs/operations/production-deployment.md) (including `docker-compose.production.yml` with an external immutable image and env file). Use `python -m app.migrations preflight --json` (read-only) before a controlled `python -m app.migrations apply --json` from the dedicated migration job/operator; API and worker processes validate configuration/dependencies at startup, fail closed on invalid configuration or incompatible schema, expose `/health` (liveness), `/ready` (lifecycle/DB/schema readiness) and sanitized `/status` diagnostics, and drain/clean up during bounded graceful shutdown. `python -m app.smoke --base-url <explicit-origin> --check-metrics --json` performs non-mutating deployment checks (TLS verification cannot be disabled; use `--allow-local-http` only for explicit loopback checks), and `python -m app.release_tooling verify-runtime` confirms the running release matches expected metadata. `scripts/release-*.sh` and `scripts/release-*.ps1` wrap these for Linux and Windows with fail-fast exit codes. See [docs/operations/README.md](docs/operations/README.md) for the full set: [production environment](docs/operations/production-environment.md), [configuration](docs/operations/production-configuration.md), [secrets](docs/operations/production-secrets.md), [database](docs/operations/production-database.md), [networking](docs/operations/production-networking.md), [monitoring](docs/operations/production-monitoring.md), [backups](docs/operations/production-backups.md), [rollback](docs/operations/production-rollback.md), [production acceptance checklist](docs/operations/production-acceptance-checklist.md), [release evidence](docs/operations/release-evidence.md), [health and readiness](docs/operations/health-and-readiness.md), [deployment troubleshooting](docs/operations/deployment-troubleshooting.md) and [release acceptance checklist](docs/operations/release-acceptance-checklist.md). Repository/isolated local evidence does not replace target infrastructure validation or authorized production acceptance; the launch gate never emits `PRODUCTION_READY`.

## Run tests locally

```bash
uv sync --all-groups
uv run ruff check app tests alembic
uv run ruff format --check app tests alembic
uv run pytest --cov=app --cov-report=term-missing
```

Most API tests use isolated SQLite databases. Migration coverage also generates PostgreSQL offline SQL and runs the full online upgrade/downgrade cycle in an isolated schema on PostgreSQL 17 CI. Production and Compose use PostgreSQL. `python -m app.migrations offline` requires a PostgreSQL migration URL; SQLite URLs fail rather than emitting misleading PostgreSQL SQL. MFA PostgreSQL-only concurrency and migration tests in `tests/test_mfa_postgres.py` and `tests/test_mfa_lifecycle_postgres.py` are gated on `OGNIVAR_TEST_POSTGRES_URL`, require a localhost test database whose name ends in `_test`, and skip when that variable is unset; the SQLite MFA migration tests run without PostgreSQL. Release-readiness PostgreSQL integration tests in `tests/test_release_readiness_postgres.py` use the same gating and exercise fresh/pending/current/unknown/multiple-revision/unversioned migration classification, preflight/apply CLI sanitization, offline SQL generation, advisory-lock timeout/release, API fail-closed startup then readiness and draining, sanitized database-unavailable startup failure, and worker schema-gated startup with no implicit schema mutation. Rotation and cleanup behaviour is covered by `tests/test_mfa_key_rotation.py` and `tests/test_mfa_maintenance.py`. Disaster recovery PostgreSQL tests in `tests/test_disaster_recovery_postgres.py` use the same gating, require PostgreSQL 17 server and compatible client tools, create/drop uniquely named disposable `_test` databases, and exercise backup, verification, corruption, restore guards, failure paths, synthetic MFA matching/wrong/missing keys, encrypted backup/verify/retention and rehearsal reports with worker/API smoke validation. `tests/test_backup_unit.py`, `tests/test_backup_infrastructure.py`, `tests/test_backup_service.py` and `tests/test_backup_operations.py` cover the CLI/safety guards, local/S3-compatible storage abstraction and faults, streaming encryption/key lifecycle, scheduler/locking/state/restarts, retention/audit and rehearsal behavior without external infrastructure.

## Repository layout

```text
app/                 FastAPI app, identity, target validation, database and worker
alembic/             Database migrations
tests/               API, identity, tenant isolation, migration, worker and SSRF tests
docs/                Brand guide, architecture, disaster recovery, reliability API and verification records
.github/workflows/   CI
Dockerfile
docker-compose.yml
```

## Security boundaries

Passwords use Argon2id. Session and invitation credentials are random bearer tokens whose hashes are stored in the database. The API enforces organisation membership and role permissions for user sessions, while integration API keys remain independently scoped. Security-sensitive identity, membership, invitation and API-key actions are written to the organisation audit log.

The API ships no first-party browser UI and does not issue cookie-based browser sessions; externally hosted clients must implement their own session, CSRF, content-security and output-escaping controls. Email verification and password recovery use random, hashed, expiring, single-use tokens stored only as hashes; raw tokens are never persisted, logged or exposed in delivery payloads or metrics. Password reset is enumeration-safe, revokes all sessions for the account across organisations and revokes outstanding MFA login challenges while keeping MFA enabled. Password-first MFA supports RFC 6238 TOTP and ten single-use recovery codes: TOTP secrets are AES-256-GCM encrypted with a user-bound environment-managed key and key-ID envelopes, recovery-code and `ogmc_` challenge tokens are stored only as SHA-256 hashes, challenges expire and are single-use with a five-failure cap, and MFA cryptographic routes fail closed with HTTP 503 when key configuration or rate limiting is unavailable. Key rotation is explicit via the operator CLI (dry-run, bounded concurrency-safe apply and retirement verification); there is no HTTP rotation endpoint, no automatic startup rotation, no administrative MFA reset and no password-only bypass. Re-encryption does not restore secrecy after key compromise; affected users must re-enroll. The worker prunes unusable MFA challenges and abandoned unconfirmed pending enrollments in bounded batches without deleting confirmed credentials. PostgreSQL-backed fixed-window throttling protects login, bootstrap, invitation acceptance, email verification, password recovery and MFA routes (including account-scoped MFA buckets), but production ingress must still enforce global and per-client limits. Email delivery requires explicit Resend configuration and a validated public action base URL; without them, identity messages remain queued and unrelated monitoring continues to operate. Passkeys, SMS, OAuth/social login and external identity-provider migration are not implemented. Protect bootstrap endpoints with network access controls. Do not expose development bootstrap credentials publicly. Production deployment also requires a network egress firewall that independently denies private, loopback, link-local, metadata and other non-public destinations. See [docs/identity-lifecycle-security.md](docs/identity-lifecycle-security.md) and [docs/multi-factor-authentication.md](docs/multi-factor-authentication.md) for identity and MFA details and known limitations.

## Roadmap

1. Service monitoring foundation
2. Organisation ownership, scoped API keys and DNS-pinned outbound checks
3. User accounts, invitations, member roles and audit events
4. Incident detection, deduplication, state transitions and history
5. Signed webhook notifications, GitHub deployment ingestion and incident postmortems
6. Telemetry ingestion, SLO analytics and reliability overview API (complete)
7. Reliability overview and public status-page JSON APIs (implemented; no first-party frontend).
8. Configurable incident failure/recovery thresholds and flapping detection (implemented in the historical Milestone 8 incident-detection PR #43, merge `dd4eb24`, whose merge title was "Milestone 8.1").
9. Milestone 7.4 identity lifecycle security: email verification and password recovery (implemented). Production readiness and deployment controls are tracked in [docs/production-readiness.md](docs/production-readiness.md) and [docs/operations-runbook.md](docs/operations-runbook.md).
10. Milestone 7.5 multi-factor authentication: password-first TOTP enrollment, login challenges, single-use recovery codes and MFA management (backend implemented in revision `0021_multi_factor_authentication`; no browser frontend). See [docs/multi-factor-authentication.md](docs/multi-factor-authentication.md) for contracts, key management and known limitations.
11. Milestone 7.6 MFA recovery and encryption key lifecycle hardening: operator key-rotation command with dry-run/apply/retirement verification, bounded worker cleanup of unusable challenges and abandoned pending enrollments, recovery/security review and PostgreSQL migration support (revision `0022_mfa_lifecycle_maintenance`). See [docs/multi-factor-authentication.md](docs/multi-factor-authentication.md) and [docs/operations-runbook.md](docs/operations-runbook.md).
12. Milestone 7.7 backup, restore and production recovery validation: operator logical backup/verification CLI, non-secret manifests, fail-closed isolated restore guards, recovery smoke validation, conservative local retention and PostgreSQL 17 round-trip/failure tests (no schema migration). See [docs/disaster-recovery.md](docs/disaster-recovery.md).
13. Milestone 7.8 production backup infrastructure and operational recovery readiness: local/S3-compatible storage abstraction, streaming AES-256-GCM backup encryption and key ring, validated environment configuration, worker scheduling with cross-worker locking/state/ledger, storage-aware retention/audit records, isolated rehearsal readiness reports, Prometheus backup alerts and PostgreSQL/Docker/Compose integration (no schema migration). Live S3-compatible/Neon/provider recovery validation and production-scale drills remain operator-owned. See [docs/disaster-recovery.md](docs/disaster-recovery.md) and [docs/operations-runbook.md](docs/operations-runbook.md).
14. Milestone 7.9 production deployment and release readiness: role-aware production configuration validation and redaction, explicit API/worker startup and graceful-shutdown lifecycle, separated liveness/readiness/diagnostics endpoints, read-only migration preflight plus controlled advisory-locked apply, release metadata/tooling/smoke/wrappers, hardened non-root read-only containers and Compose definitions, additional lifecycle/startup/schema Prometheus alerts and operations/release/rollback documentation (no schema migration). Repository and isolated local validation do not constitute production acceptance; see [docs/operations/README.md](docs/operations/README.md), [docs/operations/production-deployment.md](docs/operations/production-deployment.md), [docs/operations/release-acceptance-checklist.md](docs/operations/release-acceptance-checklist.md) and [docs/production-readiness.md](docs/production-readiness.md).
15. Milestone 8.0 production environment provisioning and controlled launch: environment inventory, staging/production strict separation, provider-neutral secret contract with MFA/backup key lifecycle guidance, read-only database connectivity preflight, immutable-image production Compose/topology hardening, deterministic deployment manifest and orchestrated preflight, local release-artifact validation without publication, controlled migration/launch runbooks, backup readiness assessment, conservative 15-category launch readiness gate (never `PRODUCTION_READY`) and focused security/docs/test coverage (no schema migration). See [docs/operations/README.md](docs/operations/README.md), [docs/operations/controlled-launch.md](docs/operations/controlled-launch.md), [docs/operations/production-acceptance-checklist.md](docs/operations/production-acceptance-checklist.md) and [docs/operations/release-evidence.md](docs/operations/release-evidence.md).


### Webhook notifications

Webhook endpoints are HTTPS-only and restricted to public destinations. The worker resolves each destination once, rejects non-public DNS answers, connects directly to a validated IP while retaining TLS hostname verification, and does not follow redirects or use environment proxies.

Set OGNIVAR_WEBHOOK_SIGNING_KEY in the private .env file to a cryptographically random value of at least 32 characters before creating endpoints. The endpoint creation response includes its derived signing secret once; save it in the receiving system because it is never stored or returned again. Requests contain X-OGNIVAR-Timestamp, X-OGNIVAR-Signature, X-OGNIVAR-Delivery-ID and Idempotency-Key headers. The signature is HMAC-SHA256 over timestamp + "." + raw request body. Receivers should validate the timestamp, compare signatures in constant time, and deduplicate by idempotency key.

Webhook management requires notifications:manage; reading endpoints and delivery history requires notifications:read. The `incident.escalated` event is emitted for every configured escalation step and carries the service, incident, policy, step and on-call assignee context. Existing full-access administrator API keys receive these permissions during migration; deliberately narrower keys remain unchanged. Failed deliveries use bounded exponential backoff and move to dead after eight attempts. Delivery is at-least-once, so receivers must handle idempotency. Operators can inspect the stored event payload and aggregate queue state. A dead delivery can be manually retried up to three times only while its endpoint is enabled and still subscribes to that event. Manual retry preserves the original idempotency key and lifetime attempt count, and records an organisation audit event. Queued, delivering, delivered and cancelled deliveries cannot be manually replayed. Each manual retry schedules one additional attempt; failure returns the delivery to dead for an explicit decision.


### GitHub deployment integration

Set `OGNIVAR_GITHUB_INTEGRATION_KEY` to a cryptographically random value of at least 32 characters before creating GitHub integrations. This key is separate from the incident-notification signing key. Integration creation returns a derived webhook secret once and the webhook path; OGNIVAR does not store the plaintext secret or return it from list operations.

Create an integration with `POST /api/v1/github-integrations`, supplying a monitored `service_id` and repository in `owner/repository` form. Configure a GitHub repository webhook using the returned path appended to the public OGNIVAR API origin. Subscribe to `deployment` and `deployment_status` events and select the `application/json` content type. GitHub's `X-Hub-Signature-256` HMAC-SHA256 header is verified against the raw request body before the payload is processed. Payloads larger than 1 MiB are rejected.

Deployment delivery IDs are unique per integration. Duplicate deliveries are acknowledged without applying the event twice. OGNIVAR stores a bounded deployment projection and an append-only event timeline rather than retaining the complete GitHub payload. The current deployment state and history are available through the deployment read endpoints. When an incident opens, deployments with activity in the preceding 30 minutes are associated with it; deployments received later are also matched against existing incidents when activity falls within that pre-incident window or overlaps the incident's active period. Correlations are tenant- and service-bound, idempotent, and visible from both incident and deployment detail APIs. The incident timeline records each link as `deployment_correlated`. This is a temporal investigation signal, not proof that a deployment caused the incident. Integration management requires `deployments:manage`; reading integrations and deployment history requires `deployments:read`. Owner and Admin sessions receive both permissions; legacy full-access API keys are upgraded by migration `0007_github_deployments`.

This integration records GitHub webhook events; it does not create deployments, invoke GitHub Actions, or prove that a release is healthy. Deployment event ingestion becomes active only after a repository webhook is configured against a publicly reachable OGNIVAR API.


Email notifications and public incident updates are documented in
[docs/incident-communications.md](docs/incident-communications.md). Email delivery
requires the optional Resend environment settings and explicit per-user opt-in;
preferences default off. Email verification and password recovery use the same
Resend-backed worker and durable outbox through a separate global account
delivery table that bypasses incident/SLO preferences; see
[docs/identity-lifecycle-security.md](docs/identity-lifecycle-security.md).
Public status pages continue to expose only JSON.
