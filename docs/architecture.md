# OGNIVAR Monitor architecture — milestone 1

**Product owner:** OGNIVAR Systems  
**Product:** OGNIVAR Monitor

## Scope

Milestone 1 delivers service registration, authenticated service inventory, queued manual checks, scheduled checks, persisted check history and a worker that processes due jobs.

## Runtime components

- **FastAPI API:** validates monitor definitions, exposes service/check/job endpoints, and provides separate liveness (`/health`) and database readiness (`/ready`) probes.
- **PostgreSQL:** stores services, check jobs and immutable check results.
- **Worker:** claims due jobs with row locks, executes bounded HTTP checks and persists results.
- **Alembic:** owns schema evolution; API startup does not mutate the schema.

The worker claims jobs with `SELECT ... FOR UPDATE SKIP LOCKED`, allowing additional worker replicas without intentionally claiming the same queued row. A lease timestamp makes a job eligible for reclaim if a worker dies after claiming it.

## Initial security boundaries

- All API routes except `/health` require `X-API-Key`.
- An unset API key causes protected routes to fail closed with HTTP 503.
- Monitor targets must use HTTP or HTTPS and cannot contain URL credentials or obvious local hostnames/private IP literals.
- Before connecting, the worker resolves the hostname and rejects non-public addresses.
- Redirects are disabled; response bodies are not stored; network exception details are not returned to API clients.

**Known security limitation:** DNS validation and the subsequent HTTP connection are separate operations, so DNS rebinding is not fully prevented yet. IP pinning and a strict egress policy must be implemented before accepting arbitrary customer-provided monitor targets on a public multi-tenant deployment. The single bootstrap API key is also an initial development boundary, not the final organisation/user permission model.

## Data model

- `services`: monitored endpoints and latest status projection.
- `check_jobs`: durable work queue with attempts, lease and retry metadata.
- `service_checks`: append-only results for monitoring history.

The latest status on `services` is a fast read projection; `service_checks` remains the historical record.

## Next design decisions

1. Replace the bootstrap API key with organisations, users, API tokens and tenant-scoped queries.
2. Add IP-pinned HTTP transport and egress restrictions for SSRF resistance.
3. Define incident grouping, state transitions, deduplication windows and audit events.
4. Add notification outbox delivery and retry policy.
5. Add telemetry ingestion and correlation IDs.
