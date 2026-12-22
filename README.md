# OGNIVAR Monitor

**An OGNIVAR Systems product.** OGNIVAR Monitor is an application reliability foundation for engineering teams. It registers HTTP/HTTPS services, schedules health checks, records availability history and processes monitoring work through a durable background queue.

> **Current milestone: service monitoring foundation.** The API and worker can register endpoints, schedule checks, process queued jobs and persist check history. Incident management, telemetry ingestion, GitHub deployment correlation, team accounts, dashboards and public status pages are planned—not yet implemented.

## Identity

- **Organisation / engineering division:** OGNIVAR Systems
- **Product:** OGNIVAR Monitor
- **Brand line:** Forging reliable systems. Building with purpose.
- **Name inspiration:** An original coined identity inspired by Slavic words associated with fire. OGNIVAR is a modern brand name, not a historical Slavic term or mythological figure.

See [the brand guide](docs/brand.md) for naming and visual direction.

## Milestone 1 features

- Register HTTP/HTTPS endpoints and configure monitoring intervals.
- Enable or pause scheduled monitoring.
- Request an immediate check through a durable database-backed job queue.
- Process scheduled and manual jobs in a separate worker process.
- Store HTTP status, latency, result and timestamp for every completed check.
- Protect service and job endpoints with a bootstrap API key.
- Reject obvious local/private targets and disable redirects as an initial SSRF boundary.
- Version the schema with Alembic and run automated tests in GitHub Actions.

## Stack

| Layer | Technology |
|---|---|
| API | Python 3.12, FastAPI, Pydantic |
| Database | PostgreSQL 17, SQLAlchemy 2, Alembic |
| HTTP checks | HTTPX |
| Jobs | PostgreSQL-backed queue, `SKIP LOCKED` claiming and worker leases |
| Runtime | Docker Compose |
| Quality | Pytest, Ruff, GitHub Actions |

A database-backed job queue is intentional for the first milestone: job state and service state share one transactional database. Redis/Celery can be introduced when workload and scheduling requirements justify a separate broker.

## Run locally

Prerequisites: Docker Desktop with Compose, or Python 3.12 and PostgreSQL.

```bash
cp .env.example .env
```

For local development, change `OGNIVAR_API_KEY` to a long random value. Change `POSTGRES_PASSWORD` as well when using the Compose database, keeping `DATABASE_URL` in sync for running the app outside Compose. The default Compose database credentials are for local development only.

Then run:

```bash
docker compose up --build
```

The API is available at `http://localhost:8000`. Process liveness is available at `/health`, database readiness at `/ready`, and OpenAPI documentation at `http://localhost:8000/docs`.

## First API walkthrough

Set your local key in a shell:

```bash
export OGNIVAR_API_KEY='your-local-secret'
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

On Windows PowerShell, set the environment variable with `$env:OGNIVAR_API_KEY = 'your-local-secret'` and use `curl.exe` if the `curl` alias causes issues.

## API surface

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Unauthenticated process liveness |
| GET | `/ready` | Database readiness |
| POST | `/api/v1/services` | Register a service |
| GET | `/api/v1/services` | List services |
| GET | `/api/v1/services/{id}` | Read service details |
| PATCH | `/api/v1/services/{id}` | Enable or pause monitoring |
| POST | `/api/v1/services/{id}/checks` | Queue an immediate check |
| GET | `/api/v1/services/{id}/checks` | Read check history |
| GET | `/api/v1/jobs/{id}` | Inspect queued job state |

All `/api/v1/*` routes require `X-API-Key`.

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
app/                 FastAPI app, config, database, models, monitor and worker
alembic/             Database migrations
tests/               API, worker and monitor tests
docs/                Brand guide, architecture and verification records
.github/workflows/   CI
Dockerfile
docker-compose.yml
```

## Security and limitations

See [docs/architecture.md](docs/architecture.md) for the design, [docs/verification.md](docs/verification.md) for the checks completed so far and [docs/brand.md](docs/brand.md) for product identity. This first milestone uses a single bootstrap API key and does not yet provide multi-tenant organisation accounts. DNS rebinding protection and network egress isolation are also not complete. Do not expose this development deployment to untrusted users or use it to monitor internal/private infrastructure.

## Roadmap

1. Service monitoring foundation (current)
2. Organisation accounts, scoped API keys and hardened outbound HTTP
3. Incident detection, deduplication, state machine and audit history
4. Notifications and postmortems
5. GitHub deployment integration and telemetry ingestion
6. SLOs, reliability analytics and public status pages
7. Web dashboard and production deployment
