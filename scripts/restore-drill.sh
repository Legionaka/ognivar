#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

: "${DATABASE_URL_UNPOOLED:?Set DATABASE_URL_UNPOOLED to the source direct database URL}"
: "${RESTORE_DATABASE_URL:?Set RESTORE_DATABASE_URL to a NEW, isolated empty database}"
: "${BACKUP_FILE:?Set BACKUP_FILE to the custom-format backup archive}"

if [[ "${CONFIRM_ISOLATED_RESTORE:-}" != "yes" ]]; then
  echo "Refusing restore. Verify that RESTORE_DATABASE_URL is a disposable, empty, isolated" >&2
  echo "database, then rerun with CONFIRM_ISOLATED_RESTORE=yes." >&2
  exit 3
fi

if [[ ! -s "$BACKUP_FILE" ]]; then
  echo "Backup archive does not exist or is empty: $BACKUP_FILE" >&2
  exit 1
fi

export OGNIVAR_RESTORE_DATABASE_URL="$RESTORE_DATABASE_URL"

args=(
  restore
  --artifact "$BACKUP_FILE"
  --target-env OGNIVAR_RESTORE_DATABASE_URL
  --mode isolated-rehearsal
  --confirm-isolated-target
)
if [[ -n "${OGNIVAR_SMOKE_API_KEY:-}" ]]; then
  args+=(--smoke-api-key-env OGNIVAR_SMOKE_API_KEY)
fi
if [[ -n "${OGNIVAR_SMOKE_SESSION_TOKEN:-}" ]]; then
  args+=(--smoke-session-token-env OGNIVAR_SMOKE_SESSION_TOKEN)
fi

# Restores to nonlocal or Neon targets are intentionally not auto-confirmed here;
# use the CLI directly with the explicit isolation acknowledgement flags when needed.
exec uv run --quiet python -m app.backup "${args[@]}"
