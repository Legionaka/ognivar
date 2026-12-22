# OGNIVAR Monitor

**An OGNIVAR Systems product.** OGNIVAR Monitor is an application reliability foundation for engineering teams. It registers HTTP/HTTPS services, schedules health checks, records availability history and processes monitoring work through a durable background queue.

> **Current milestone: tenant-aware service monitoring.** Organisations, scoped API keys, tenant-filtered service access and DNS-pinned outbound checks are implemented. User accounts, incidents, telemetry ingestion, deployment correlation, dashboards and public status pages are planned—not yet implemented.

## Identity

- **Organisation / engineering division:** OGNIVAR Systems
- **Product:** OGNIVAR Monitor
- **Brand line:** Forging reliable systems. Building with purpose.
- **Name inspiration:** An original coined identity inspired by Slavic words associated with fire. OGNIVAR is a modern brand name, not a historical Slavic term or mythological figure.

See [the brand guide](docs/brand.md) for naming and visual direction.

## Features

- Register HTTP/HTTPS endpoints and configure monitoring intervals.
- Enable or pause scheduled monitoring and request immediate checks.
- Process scheduled and manual jobs in a separate worker process.
- Store HTTP status, latency, result and timestamp for every completed check.
- Provision organisations with an initial owner API key.
- Issue organisation-scoped API keys with `monitor:read`, `monitor:write` and `keys:manage` scopes.
- Store only API-key hashes and prefixes; return plaintext tokens only once at issuance.
- Revoke keys, and prevent a key from revoking itself or granting scopes it does not hold.
- Enforce organisation ownership for service, check-history and job lookups.
- Resolve public monitor targets once and dial the validated IP directly, retaining hostname TLS verification for HTTPS.
- Reject local/reserved hostnames, non-public addresses, URL credentials and non-default ports.
- Version the schema with Alembic and run automated tests in GitHub Actions.

## Stack

| Layer | Technology |
|---|---|
| API | Python 3.12, FastAPI, Pydantic |
| Database | PostgreSQL 17, SQLAlchemy 2, Alembic |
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

Set `OGNIVAR_BOOTSTRAP_KEY` in `.env` to a long random provisioning secret. Change `POSTGRES_PASSWORD` as well when using the Compose database, keeping `DATABASE_URL` in sync for running the app outside Compose. The default Compose database credentials are for local development only.

Then run:

```bash
docker compose up --build
```

The API is available at `http://localhost:8000`. Process liveness is available at `/health`, database readiness at `/ready`, and OpenAPI documentation at `http://localhost:8000/docs`.

## First-time provisioning

After migrations have run, the `default` organisation contains any services carried forward from Milestone 1. Issue its first tenant key once:

```bash
curl -X POST http://localhost:8000/api/v1/bootstrap/default-key \
  -H "X-OGNIVAR-Bootstrap-Key: $OGNIVAR_BOOTSTRAP_KEY"
```

The response contains a plaintext API key. Store it securely; OGNIVAR does not store the original token and cannot display it again.

Create another organisation and its initial owner key:

```bash
curl -X POST http://localhost:8000/api/v1/organizations \
  -H "X-OGNIVAR-Bootstrap-Key: $OGNIVAR_BOOTSTRAP_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Example Engineering","slug":"example-engineering"}'
```

Use the returned `api_key.key` as that organisation's tenant credential. The bootstrap secret is for provisioning only; service, check, job and API-key management routes use `X-API-Key`.

On Windows PowerShell, set the secret with `$env:OGNIVAR_BOOTSTRAP_KEY = 'your-bootstrap-secret'` and use `curl.exe` if the `curl` alias causes issues.

## First service walkthrough

Set the tenant token in a shell:

```bash
export OGNIVAR_API_KEY='ogn_your-issued-tenant-token'
```

Register a monitor:

```bash
curl -X POST http://localhost:8000/api/v1/services \
  -H "X-API-Key: $OGNIVAR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Example website","url":"https://example.com/","monitor_interval_seconds":60}'
```

The response includes the service `id`. Request an immediate check:

```bash
curl -X POST "http://localhost:8000/api/v1/services/SERVICE_ID/checks" \
  -H "X-API-Key: $OGNIVAR_API_KEY"
```

Inspect recent results:

```bash
curl "http://localhost:8000/api/v1/services/SERVICE_ID/checks" \
  -H "X-API-Key: $OGNIVAR_API_KEY"
```

## API surface

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Process liveness |
| GET | `/ready` | Database readiness |
| POST | `/api/v1/bootstrap/default-key` | Issue the initial default-organisation key |
| POST | `/api/v1/organizations` | Provision an organisation and initial owner key |
| GET | `/api/v1/organization` | Read the authenticated organisation |
| POST | `/api/v1/api-keys` | Issue a scoped key for the current organisation |
| GET | `/api/v1/api-keys` | List current-organisation key metadata |
| DELETE | `/api/v1/api-keys/{id}` | Revoke a key in the current organisation |
| POST | `/api/v1/services` | Register a service |
| GET | `/api/v1/services` | List current-organisation services |
| GET | `/api/v1/services/{id}` | Read service details |
| PATCH | `/api/v1/services/{id}` | Enable or pause monitoring |
| POST | `/api/v1/services/{id}/checks` | Queue an immediate check |
| GET | `/api/v1/services/{id}/checks` | Read check history |
| GET | `/api/v1/jobs/{id}` | Inspect a current-organisation job |

Tenant routes require `X-API-Key` with the relevant scope. Provisioning routes require `X-OGNIVAR-Bootstrap-Key`.

## Run tests locally

```bash
uv sync --all-groups
uv run ruff check app tests alembic
uv run ruff format --check app tests alembic
uv run pytest --cov=app --cov-report=term-missing
```

Tests use an isolated in-memory SQLite database. Production and Compose use PostgreSQL.

## Repository layout

```text
app/                 FastAPI app, identity, target validation, database and worker
alembic/             Database migrations
tests/               API, tenant isolation, migration, worker and SSRF tests
docs/                Brand guide, architecture and verification records
.github/workflows/   CI
Dockerfile
docker-compose.yml
```

## Security boundaries

The API enforces tenant-scoped queries, hashes API keys, checks scopes and revocation, and pins each outbound connection to the address set validated for that request. Outbound targets are limited to public HTTP/HTTPS endpoints on ports 80/443.

This application-layer protection does not replace a network egress firewall. Production infrastructure should independently deny private, loopback, link-local, metadata and other non-public destinations. The development Compose configuration does not install that firewall. See [docs/architecture.md](docs/architecture.md) for design details and remaining limitations.

## Roadmap

1. Service monitoring foundation
2. Organisation ownership, scoped API keys and DNS-pinned outbound checks (current)
3. User accounts, invitations, member roles and audit events
4. Incident detection, deduplication, state transitions and history
5. Notifications and postmortems
6. GitHub deployment integration, telemetry ingestion and SLOs
7. Web dashboard and production deployment
