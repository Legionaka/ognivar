# OGNIVAR Monitor architecture — milestone 2

**Product owner:** OGNIVAR Systems  
**Product:** OGNIVAR Monitor

## Scope

Milestone 2 adds organisation ownership, scoped and revocable API keys, tenant-filtered service access, and DNS-pinned outbound HTTP checks. User accounts, browser sessions, invitations, incidents, notifications, telemetry, SLOs and dashboards remain future milestones.

## Runtime components

- **FastAPI API:** provisions organisations, authenticates tenant API keys, enforces scopes, and exposes service/check/job endpoints.
- **PostgreSQL:** stores organisations, API-key metadata, services, jobs and immutable check results.
- **Worker:** claims due jobs with row locks, executes bounded HTTP checks, and persists results.
- **Alembic:** owns schema evolution; API startup does not mutate the schema.

The worker claims jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, allowing additional worker replicas without intentionally claiming the same queued row. A lease timestamp makes a job eligible for reclaim if a worker dies after claiming it.

## Identity and credential lifecycle

- Every service belongs to exactly one organisation. Migration `0002_tenant_identity` creates a `default` organisation and assigns existing services to it without deleting monitoring history.
- Tenant API keys are generated from cryptographically secure random material. Only a SHA-256 digest and a short lookup prefix are stored; the full token is returned only at issuance.
- Each key is bound to one organisation and carries explicit scopes: `monitor:read`, `monitor:write`, and `keys:manage`.
- Keys can be listed and revoked only by a key with `keys:manage` in the same organisation. A key cannot revoke itself or grant scopes it does not hold.
- `OGNIVAR_BOOTSTRAP_KEY` protects initial provisioning routes only. It is not a tenant API key and does not authenticate service/check/job requests.
- The default organisation's first key is issued once through `POST /api/v1/bootstrap/default-key`. New organisations are provisioned through `POST /api/v1/organizations`, which returns the initial owner key once.

## Tenant isolation

Every service lookup, list, history query and job lookup is filtered through the authenticated key's `organization_id`. Cross-organisation resource identifiers return HTTP 404, avoiding disclosure that another tenant's record exists. New services inherit their organisation from the credential; clients cannot submit an organisation identifier.

The worker operates across all tenants as an internal process. It claims jobs through services already associated with an organisation and does not expose cross-tenant job results through the API.

## Outbound HTTP security

- Only absolute HTTP/HTTPS URLs are accepted. URL credentials, local/reserved hostnames, non-public IPs and non-default ports are rejected.
- DNS is resolved once per check. Every returned address must be globally routable.
- The connection opens a socket directly to one of the validated IP addresses. It does not perform a second hostname lookup. HTTPS still validates the certificate and uses the original hostname for TLS SNI.
- Environment proxies are not used. Redirects are not followed. Response bodies are not buffered or stored, and exception details are sanitized.

This closes the validation-to-connection DNS rebinding gap at the application transport layer. It does **not** replace a deployment-level egress firewall: production network policy should independently deny private, loopback, link-local, metadata and other non-public destinations. The Docker Compose development setup does not install that firewall.

## Data model

- `organizations`: tenant identity and slug.
- `api_keys`: organisation-bound token hashes, scopes, prefix, usage timestamp and revocation timestamp.
- `services`: monitored endpoints, organisation ownership and latest status projection.
- `check_jobs`: durable work queue with attempts, lease and retry metadata.
- `service_checks`: append-only results for monitoring history.

The latest status on `services` is a fast read projection; `service_checks` remains the historical record.

## Remaining security and product work

1. Add user accounts, invitations, member roles and organisation audit events.
2. Enforce external network egress policy in production infrastructure.
3. Define incident grouping, state transitions, deduplication windows and audit events.
4. Add notification outbox delivery and retry policy.
5. Add telemetry ingestion, correlation IDs and SLO analytics.
