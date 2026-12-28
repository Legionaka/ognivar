# Runtime hardening and configuration

## Startup configuration validation

The API and worker load settings once per process. Invalid operational settings now fail at startup instead of silently producing an unsafe or unstable runtime.

- DATABASE_POOL_SIZE: 1–50 connections for direct/local PostgreSQL.
- DATABASE_MAX_OVERFLOW: 0–50 overflow connections; default 0.
- DATABASE_POOL_TIMEOUT_SECONDS: greater than 0 and at most 120 seconds.
- DATABASE_POOL_RECYCLE_SECONDS: 1–86,400 seconds.
- DATABASE_CONNECT_TIMEOUT_SECONDS: 1–60 seconds; passed to Psycopg.
- WORKER_POLL_SECONDS: greater than 0 and at most 300 seconds.
- WORKER_LEASE_SECONDS: 10–3,600 seconds.
- CHECK_TIMEOUT_SECONDS, WEBHOOK_TIMEOUT_SECONDS and EMAIL_TIMEOUT_SECONDS: greater than 0 and at most 60 seconds.
- MAX_CHECK_BATCH: 1–500.
- TELEMETRY_RETENTION_DAYS: 7–365.
- OGNIVAR_TRUSTED_PROXY_HOSTS: comma-separated IP addresses/CIDRs. Invalid values, wildcards and all-address networks (0.0.0.0/0, ::/0) are rejected.
- OGNIVAR_METRICS_ENABLED: boolean (`true` by default); when `false`, `GET /metrics` returns HTTP `503`.
- OGNIVAR_METRICS_ALLOWED_HOSTS: comma-separated IP addresses/CIDRs permitted to scrape `GET /metrics` (default `127.0.0.1,::1`). Invalid values, wildcards and all-address networks are rejected.
- OGNIVAR_METRICS_TOKEN: optional bearer token required on `GET /metrics` when set.
- OGNIVAR_WORKER_METRICS_HOST / OGNIVAR_WORKER_METRICS_PORT: optional internal-only HTTP metrics listener for the worker process (`0` disabled by default; `127.0.0.1` host by default). Unspecified wildcard bind addresses (`0.0.0.0`, `::`) are rejected unless `OGNIVAR_METRICS_TOKEN` is configured, and the listener enforces `OGNIVAR_METRICS_ALLOWED_HOSTS` and `OGNIVAR_METRICS_TOKEN`.

Use the example environment files as the canonical list of supported settings. Pool settings do not create a client-side pool for Neon PgBouncer connections.

## Database connection behaviour

Direct/local PostgreSQL uses SQLAlchemy's bounded queue pool, connection pre-ping, configurable acquisition timeout and connection recycling. Connection establishment is bounded by Psycopg's connect_timeout.

Neon pooled URLs continue to use NullPool: each checkout connects through Neon's PgBouncer endpoint without adding a second SQLAlchemy client pool. The connection timeout still applies. Do not point the API or worker at the direct Neon URL; reserve the direct URL for the controlled migration job.

The configured pool size is per process, not per deployment. When using direct PostgreSQL, calculate the maximum potential connections as:

replicas × (DATABASE_POOL_SIZE + DATABASE_MAX_OVERFLOW)

Include API, worker and any other processes in the database connection budget. For Neon PgBouncer, use the provider's pool/compute limits and avoid assuming the local pool-size settings cap server-side connections.

## Neon Compose network boundary

The Neon Compose stack publishes the API on host loopback by default:

127.0.0.1:${OGNIVAR_API_PUBLISHED_PORT:-8000}:8000

A reverse proxy running on the same host can forward to 127.0.0.1:8000. Do not change the published host to 0.0.0.0 on an internet-facing machine. If the ingress runs in another container or on another host, use a private container network or private interface and firewall rules that permit only the ingress; do not expose the application port publicly as a shortcut.

The API Compose health check calls GET /ready, which checks database connectivity. GET /health remains process liveness only. The API and worker have a 45-second stop grace period so Docker allows signal handling and in-flight work to finish before forced termination. Worker job leases remain the crash-recovery mechanism if a process is forcibly stopped.

## Worker lifecycle and logs

The worker handles SIGINT and SIGTERM by setting its stop event. It checks that event between processing operations and waits interruptibly while idle or backing off after a temporary cycle failure. An operation already in progress is allowed to finish; outbound operations remain bounded by their configured timeouts.

Worker failures include tracebacks, but log messages must not include monitored target URLs, authorization headers, request bodies, connection strings or secret values. API and worker processes emit newline-delimited JSON logs to stdout. API request records include a validated UUID request ID, method, path, status and duration; responses return the same value in `X-Request-ID`. Invalid caller-supplied IDs are replaced. Log fields use an explicit allowlist, and exception records retain the exception class without serialising potentially sensitive exception text. The application does not log query strings, request bodies, authorization headers, connection strings or monitored target URLs. Route container stdout/stderr to a restricted central logging service and configure retention and alerting there; durable log storage and alert routing remain hosting-platform responsibilities.

## Operator verification

After changing runtime settings:

1. Review the effective environment values without printing secret values.
2. Run docker compose --env-file .env.neon -f docker-compose.neon.yml config --quiet.
3. Confirm the API host binding is loopback-only and the worker has no published ports.
4. Start the stack and wait for the API health check to become healthy.
5. Confirm /health returns 200 and /ready returns 200 while the database is available.
6. Stop the stack and confirm API/worker exit cleanly within the configured grace period.
7. Inspect logs for startup validation errors, database connection timeouts, worker cycle exceptions and repeated restarts.

These checks validate runtime configuration and process behaviour. They do not prove production ingress, egress firewall, database-role, secret-manager, backup/PITR or restore-drill controls. Those remain explicit launch gates in production-readiness.md.