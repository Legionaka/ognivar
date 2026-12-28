# Security and operations hardening

## Authentication protections

Login performs one Argon2id verification for every syntactically valid login attempt. Unknown and disabled accounts use a fixed dummy Argon2id hash so account existence does not skip the expensive password-verification step. Keep the dummy hash parameters aligned with the production password hasher when its cost is changed.

Login attempts are limited by both the source address (route middleware) and a separate account-identifier bucket. Account identifiers are HMACed before storage; raw email addresses are not written to rate-limit bucket keys. The account bucket is shared across API instances through PostgreSQL.

The limiter fails closed for protected routes when its database is unavailable. Its synchronous SQLAlchemy work runs in Starlette's thread pool so it does not block the ASGI event loop. Ordinary unprotected routes do not consult the limiter.

## Trusted proxies

Set `OGNIVAR_TRUSTED_PROXY_HOSTS` to a comma-separated list of exact proxy IPs or CIDR ranges that are allowed to supply forwarded client information. Do not use `*` on a public deployment. Include only the private ingress addresses that directly connect to the API. If no proxy is used, retain the loopback defaults and do not publish forwarded headers from arbitrary clients.

The API applies Uvicorn's proxy-header middleware only to peers in this configured allow-list. Network policy should independently prevent untrusted clients from reaching the API around the ingress.

## Worker diagnostics

Worker cycle failures now include Python tracebacks and a retry interval. Avoid adding request bodies, target URLs, authorization headers, database URLs or secret values to worker log messages. Route logs to the deployment's central log service and restrict access.

## Logical backup

Run the backup script from a trusted operator environment with PostgreSQL client tools installed:

```bash
export DATABASE_URL_UNPOOLED='[direct PostgreSQL URL from secret manager]'
BACKUP_DIR=./backups bash scripts/backup-postgres.sh
```

The script creates a custom-format archive with restrictive local permissions, verifies it can be listed by `pg_restore`, and writes a SHA-256 checksum. Upload the archive and checksum to encrypted, access-controlled storage separate from the database provider. Never commit backups or connection strings.

## Isolated restore drill

Provision a new, empty database/branch with credentials limited to that isolated target. Set the source direct URL, restore URL and backup path through the operator's protected environment:

```bash
export DATABASE_URL_UNPOOLED='[source direct PostgreSQL URL]'
export RESTORE_DATABASE_URL='[new isolated empty database URL]'
export BACKUP_FILE='./backups/ognivar-YYYYMMDDTHHMMSSZ.dump'
bash scripts/restore-drill.sh
```

The script refuses a destination that resolves to the same host/database identity as the source, restores with errors treated as fatal, and checks the Alembic revision plus representative tenant, service, check and incident tables. Review counts against the backup point and perform application-level read-only smoke tests before recording the drill as successful. The script deliberately does not delete the destination; retain it until evidence has been reviewed, then destroy it through the database provider.

A successful restore drill record includes UTC start/end, backup timestamp/checksum, source and destination identifiers (never credentials), Alembic revision, representative row counts, restore duration, observed recovery point and operator.
