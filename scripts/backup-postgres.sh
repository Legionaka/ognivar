#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

: "${DATABASE_URL_UNPOOLED:?Set DATABASE_URL_UNPOOLED to the direct PostgreSQL URL}"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
mkdir -p "$BACKUP_DIR"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
archive="$BACKUP_DIR/ognivar-$timestamp.dump"

echo "Starting OGNIVAR PostgreSQL backup: $archive"
pg_dump --no-password --format=custom --no-owner --no-acl \
  --file="$archive" "$DATABASE_URL_UNPOOLED"
test -s "$archive"
sha256sum "$archive" > "$archive.sha256"
pg_restore --list "$archive" >/dev/null
printf 'Backup verified: %s\nChecksum: %s\n' "$archive" "$(cut -d ' ' -f1 "$archive.sha256")"
