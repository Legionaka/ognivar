#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

: "${DATABASE_URL_UNPOOLED:?Set DATABASE_URL_UNPOOLED to the source direct database URL}"
: "${RESTORE_DATABASE_URL:?Set RESTORE_DATABASE_URL to a NEW, isolated empty database}"
: "${BACKUP_FILE:?Set BACKUP_FILE to the custom-format backup archive}"

if [[ ! -s "$BACKUP_FILE" ]]; then
  echo "Backup archive does not exist or is empty: $BACKUP_FILE" >&2
  exit 1
fi

# Refuse an accidental in-place restore. Compare parsed host/database components,
# not raw URLs, so harmless query-string differences cannot bypass the guard.
python - "$DATABASE_URL_UNPOOLED" "$RESTORE_DATABASE_URL" <<'PY'
import sys
from urllib.parse import urlsplit

def target(value: str) -> tuple[str, str, int | None, str]:
    parsed = urlsplit(value)
    return (
        (parsed.hostname or "").lower(),
        (parsed.username or "").lower(),
        parsed.port,
        parsed.path.lstrip("/"),
    )

source, destination = map(target, sys.argv[1:])
if source == destination:
    raise SystemExit("Refusing restore: source and destination identify the same database.")
if not destination[3]:
    raise SystemExit("RESTORE_DATABASE_URL must identify a specific database.")
PY

echo "Checking backup archive integrity..."
pg_restore --list "$BACKUP_FILE" >/dev/null

echo "Restoring into the isolated destination database..."
pg_restore --no-password --exit-on-error --no-owner --no-acl \
  --dbname="$RESTORE_DATABASE_URL" "$BACKUP_FILE"

echo "Verifying restored schema and representative data..."
psql --no-password --set=ON_ERROR_STOP=1 --dbname="$RESTORE_DATABASE_URL" <<'SQL'
SELECT version_num FROM alembic_version;
SELECT count(*) AS organizations FROM organizations;
SELECT count(*) AS services FROM services;
SELECT count(*) AS service_checks FROM service_checks;
SELECT count(*) AS incidents FROM incidents;
SQL

echo "Restore drill completed. Keep this database isolated until verification evidence is recorded."
