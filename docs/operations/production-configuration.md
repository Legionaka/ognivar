# Production configuration

**Status:** Repository validation tooling is implemented and tested. Production values, secret-manager integration and hosting topology must still be supplied and verified in the target environment.

Runtime configuration is loaded from environment variables by `app.config.get_settings()`. `app.runtime_config` adds deterministic, role-aware validation, optional sanitized configuration summaries and an operator CLI. It never prints secret values, database credentials or raw connection URLs.

## Role-aware validation

Roles: `api`, `worker`, `migration`, `backup`, `operations`. Environments: `development`, `test`, `staging`, `production` (`prod` normalizes to `production`).

    uv run python -m app.runtime_config --role api --environment production --json
    uv run python -m app.runtime_config --role worker --environment production --summary --json
    uv run python -m app.runtime_config --role migration --environment production --json
    uv run python -m app.runtime_config --role backup --environment production --json

Exit code `0` means valid; `1` means validation errors. Errors identify the setting name, a stable issue code, a redacted explanation and whether the issue is an error or warning. The command uses `OGNIVAR_RUNTIME_ROLE` as the default role when `--role` is omitted.

Production validation checks:

- `DATABASE_URL` (or `DATABASE_URL_UNPOOLED` for `migration`/`backup`) must be PostgreSQL, include a host and a non-placeholder password, and use `sslmode=require`, `verify-ca` or `verify-full` for remote hosts. Loopback hosts and the local Compose service hostname `db` are treated as local for runtime validation; backup/restore CLI transport validation is stricter and treats only `localhost`, `127.0.0.1` and `::1` as local, so non-loopback backup sources such as Compose `db` require explicit TLS configuration (or an approved loopback-published source). Migration URLs must not use Neon `-pooler` hostnames.
- `OGNIVAR_SCHEMA_COMPATIBILITY_CHECK` must remain enabled. Production defaults it to true.
- Configured secret fields must not contain example/placeholder markers (`replace-with`, `changeme`, `change-me`, `ognivar_dev_password`).
- Enabled bootstrap provisioning requires a non-empty `OGNIVAR_BOOTSTRAP_KEY`.
- Backup operations (`backup`) require backup encryption key material in production. Worker scheduled backups validate the configured source environment variable as a direct PostgreSQL URL and require backup encryption key material in production.
- Warnings call out unset metrics bearer token, public action base URL, MFA encryption key on `api`, and missing release revision/build timestamp. Warnings do not fail validation but should be resolved or explicitly accepted before launch.

Development/test validation warns rather than failing for local-only defaults; migration still rejects a pooled migration URL. Validation is deterministic for the same settings and makes no network or database connection.

API and worker startup call the same validator before dependency initialization. API startup additionally probes database connectivity and, when schema compatibility checking is enabled, verifies that the database is at the single repository Alembic head.

## Sanitized configuration summary

`build_sanitized_summary()` / `--summary` reports:

- environment, role and release metadata;
- database backend, TLS mode, pool sizes/timeouts, schema-check flag and readiness timeout;
- booleans for whether each secret is configured;
- bootstrap/metrics/public-URL flags, log level, shutdown grace, worker poll/lease/batch values;
- sanitized backup settings without keys, credentials or S3 endpoint/bucket values.

It never includes database hosts, usernames, passwords, URLs, keys or tokens.

## Runtime settings added for production deployment

| Variable | Default | Roles | Secret | Restart required | Validation / behavior |
|---|---|---|---|---|---|
| `OGNIVAR_LOG_LEVEL` | `INFO` | api, worker | No | Yes | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. Structured JSON logs remain sanitized. |
| `OGNIVAR_SHUTDOWN_GRACE_SECONDS` | `30` | api, worker | No | Yes | Integer 1–300. API drains in-flight requests up to this window before disposing the engine. Compose stop grace is 45s; increase it if this value is raised above 40s. |
| `OGNIVAR_READINESS_TIMEOUT_SECONDS` | `5` | api, worker | No | Yes | Integer 1–30. Bounds database `SELECT 1` (PostgreSQL `statement_timeout`) and startup/schema probes. |
| `OGNIVAR_SCHEMA_COMPATIBILITY_CHECK` | true in production/prod, false otherwise | api, worker | No | Yes | Boolean. When true, startup fails and `/ready` returns 503 unless the database Alembic revision equals the single repository head. |
| `OGNIVAR_APP_VERSION` | `0.3.0` | api, worker | No | Build/deploy | Safe version identifier. |
| `OGNIVAR_APP_REVISION` | git commit when present, else `unavailable` | api, worker | No | Build/deploy | Immutable commit/revision identifier. Validated; never fabricated when unavailable. |
| `OGNIVAR_BUILD_TIMESTAMP` | `unavailable` | api, worker | No | Build/deploy | ISO-8601 with timezone, normalized to UTC `Z`; invalid values fail settings loading. |
| `OGNIVAR_RELEASE_ID` | `version+revision[:12]` when revision available, else `unavailable` | api, worker | No | Build/deploy | Safe release identifier. |

Existing settings (database, bootstrap, MFA, identity, webhook, GitHub, email, metrics, backup) keep their documented defaults and validation. `.env.example` and `.env.neon.example` document every variable with placeholders; production values must come from the deployment secret manager or protected environment, not source control or image layers. The repository does not integrate a KMS/Vault client; storing, injecting, rotating and auditing secret-manager values is an operator/hosting responsibility.

## Release metadata

Release identity is read from environment or build-time image defaults in `app.release`, without requiring `.git` in production containers. A container without injected revision/timestamp explicitly reports `unavailable` rather than guessing. Build-time Docker arguments are `APP_VERSION`, `APP_REVISION`, `BUILD_TIMESTAMP` and `RELEASE_ID`; `python -m app.release_tooling build-image` injects them and OCI labels. Inject matching runtime values for non-image deployments and verify them against `/status` with `verify-runtime`.

## Related documents

- [Production environment](production-environment.md)
- [Production secrets](production-secrets.md)
- [Controlled launch](controlled-launch.md)
- [Production deployment](production-deployment.md)
- [Release management](release-management.md)
- [Health and readiness](health-and-readiness.md)
- [Deployment troubleshooting](deployment-troubleshooting.md)
- [Operations runbook](../operations-runbook.md)
