#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

: "${DATABASE_URL_UNPOOLED:?Set DATABASE_URL_UNPOOLED to the direct PostgreSQL URL}"

BACKUP_DIR="${BACKUP_DIR:-./backups}"

# Delegate to the guarded backup CLI so credentials stay in the environment,
# manifests are written atomically, and pg_dump/pg_restore output is sanitized.
exec uv run --quiet python -m app.backup create \
  --source-env DATABASE_URL_UNPOOLED \
  --output-dir "$BACKUP_DIR"
