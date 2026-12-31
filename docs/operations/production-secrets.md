# Production secrets and key lifecycle

**Status:** Provider-neutral environment-variable contract and validation tooling only. No secret manager, KMS/Vault client, production credential or production key material is included in this repository.

## Injection contract

OGNIVAR consumes secrets from process environment variables injected by the hosting platform or an operator-managed secret store at deploy time. The repository does not support committing `.env` files, baking secrets into images, passing secrets as Docker build arguments, reading arbitrary secret files/frameworks, or fetching remote secret-manager objects. File-based injection was deliberately avoided so the runtime contract stays provider-neutral and compatible with any environment-variable injector.

Rules:

- Keep real `.env*` files out of Git and out of image build contexts (`.dockerignore` excludes `.env` and `.env.*`).
- Inject only the variables required by each process role. Production Compose blanks API-only values for migration/backup and blanks direct database URLs for API/worker.
- Never place secrets in URLs passed on the command line, logs, metrics labels, release evidence or support tickets. Validation reports contain names, classifications and reasons only.
- Rotate credentials through the external secret store and a controlled restart; no HTTP or automatic startup secret rotation exists (MFA key rotation is an explicit operator CLI action).
- Use synthetic credentials in tests, CI and local rehearsals.

## Role-specific validation and classification

`python -m app.secret_contract` validates presence, format, placeholder markers and role applicability without exposing values:

```bash
uv run python -m app.secret_contract --role api --environment production --json
uv run python -m app.secret_contract --role worker --environment production --json
uv run python -m app.secret_contract --role migration --environment production --json
uv run python -m app.secret_contract --role backup --environment production --json
```

Classifications include database credentials, bootstrap credential, API auth/rate-limit HMAC key, identity HMAC key, MFA encryption keys, webhook secret, integration API keys, metrics token, backup S3 credentials and backup encryption keys. Reports mark each requirement configured, absent required/optional, placeholder, invalid format or invalid configuration, with severity and remediation guidance. Exit code `0` means no blocking error; `1` means errors; `2` means invalid usage.

Important distinctions:

- **Database roles:** API/worker use the runtime/pooled `DATABASE_URL`; migration/backup use the direct `DATABASE_URL_UNPOOLED` (or configured backup source env). The migration URL must not use a Neon `-pooler` hostname. Database credentials are validated for role-specific settings and never printed.
- **MFA key ring:** `OGNIVAR_MFA_ENCRYPTION_KEY` is required for API processes serving MFA routes; routes fail closed with 503 when missing. `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` is optional during rotation and requires a distinct current key. Worker/migration/backup processes do not receive MFA keys in Compose.
- **Backup keys:** `OGNIVAR_BACKUP_ENCRYPTION_KEY` and optional `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` must be independent of MFA keys. Backup encryption keys are validated for `backup` and scheduled-backup `worker` roles. S3 credentials are required only when the storage backend is `s3`.
- **Bootstrap:** `OGNIVAR_BOOTSTRAP_KEY` is required when bootstrap provisioning is enabled in strict environments; `OGNIVAR_BOOTSTRAP_ENABLED` must stay `false` outside a controlled provisioning window. Default production behavior is disabled.
- **Auth/notification keys:** webhook signing key, GitHub integration key, email API key and rate-limit HMAC key are separate secrets; absent optional integration secrets are reported and corresponding features fail closed or stay disabled rather than silently substituting another key. Identity token key has documented deterministic fallbacks (below).

## Key fallback and backup source selection

- **Rate-limit HMAC key:** effective value is `OGNIVAR_RATE_LIMIT_HASH_KEY`, falling back to `OGNIVAR_BOOTSTRAP_KEY` when the former is blank/unset. The rate limiter uses this effective key for HMAC bucket derivation.
- **Identity-token HMAC key:** effective value is `OGNIVAR_IDENTITY_TOKEN_KEY`, falling back to `OGNIVAR_RATE_LIMIT_HASH_KEY`, and then to `OGNIVAR_BOOTSTRAP_KEY`, in that order. Settings resolve this before `secret_contract`/runtime validation, so a blank dedicated identity key can still yield an effective key from the fallbacks. Configure dedicated keys in production; if all three are empty, identity routes fail closed with 503 rather than creating unverifiable tokens.
- **Backup source URL:** `OGNIVAR_BACKUP_SOURCE_ENV` names the environment variable containing the direct PostgreSQL source URL (default `DATABASE_URL_UNPOOLED`). For a dedicated least-privilege source, set it to that variable's name, for example `OGNIVAR_BACKUP_SOURCE_ENV=OGNIVAR_BACKUP_SOURCE_DATABASE_URL`, and provide that variable in the backup/worker environment. The value must be a direct non-pooler URL; the pooled runtime URL is not reused. The named variable is read by the backup process, not by API/worker runtime unless that role needs it.

## MFA encryption key rotation and backup decryption

MFA TOTP secrets are encrypted with the current MFA key using key-ID envelopes. Backup artifacts are encrypted separately with the backup key ring and record their own key ID.

MFA rotation (operator action, no HTTP endpoint):

1. Keep the current key in `OGNIVAR_MFA_ENCRYPTION_KEY`; inject the new key as current and the old key as `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` (or follow the established dual-key sequence in [operations runbook](../operations-runbook.md)), ensuring the two key IDs differ.
2. Run `python -m app.mfa_key_rotation --dry-run --json` (and review the bounded report) before applying.
3. Run the rotation without `--dry-run` with bounded batches; keep serving API/worker versions compatible with both envelopes.
4. Run `python -m app.mfa_key_rotation --verify-retirement --json`; remove the previous key only after every envelope is confirmed under the current key. Re-encryption does not restore secrecy after key compromise; affected users must re-enroll.

Backup decryption and restore:

- Backups encrypted with the key ring require the matching key ID. During key rotation, keep `OGNIVAR_BACKUP_ENCRYPTION_KEY_PREVIOUS` available until old backups are re-encrypted/expired or retention confirms they are no longer needed.
- Never use the MFA key as a backup encryption key or vice versa. Losing MFA keys makes MFA operations fail closed with 503 even if the database/backup restores successfully; plan to store MFA keys separately from database backups in the external secret manager with controlled recovery access.
- Restore an encrypted backup only to an isolated target with matching backup keys and MFA key material as required by the recovery procedure; see [production backups](production-backups.md) and [production rollback](production-rollback.md). The repository does not upload, delete, rotate or restore live production secrets/backups.

## Rotation and incident guidance

- Prefer overlapping credential validity in the provider, update the secret store, then roll API/worker/migration jobs in a controlled order and verify readiness/smoke. Revoke old credentials only after all processes have restarted and old sessions/keys are no longer required.
- Rotating database passwords requires updating every role that uses them and ensuring pool reconnect (`pool_recycle` / connection disposal during graceful shutdown). Migration/backup direct credentials may differ from runtime credentials.
- If a secret is exposed, revoke/rotate it externally first, then assess logs/evidence for leakage. Never copy a leaked secret into a report or ticket.
- Validation/evidence tooling can confirm presence and format, not provider-side rotation, access policy or audit logging; those remain external controls.

## Related documents

- [Production environment](production-environment.md)
- [Production configuration](production-configuration.md)
- [Production database](production-database.md)
- [Production backups](production-backups.md)
- [Operations runbook](../operations-runbook.md)
