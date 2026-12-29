# Multi-factor authentication

**Status:** Backend implementation through Milestone 7.6 (MFA recovery and
encryption key lifecycle hardening), Alembic revision
`0022_mfa_lifecycle_maintenance`. MFA uses password-first login followed by a
TOTP authenticator code or a one-time recovery code. It is implemented as API
endpoints; no browser frontend is included. This document describes the
implemented contracts and operational considerations. PostgreSQL 17 migration
and concurrency tests are gated behind `OGNIVAR_TEST_POSTGRES_URL` and run in
CI; live authenticator-app and Resend validation is not claimed here.

Related documents:

- [Identity lifecycle security](identity-lifecycle-security.md)
- [Architecture](architecture.md)
- [Operations runbook](operations-runbook.md)
- [Production readiness](production-readiness.md)

## Scope and security model

Implemented:

- Password-first, MFA-second login with short-lived single-use login challenges.
- RFC 6238 TOTP (HMAC-SHA1, six digits, 30-second period, ±1 time step) with
  replay protection using a strictly increasing time-step counter.
- AES-256-GCM encryption of TOTP secrets with user-bound authenticated data and
  current/previous encryption key rotation.
- Ten single-use recovery codes per confirmed credential, stored only as SHA-256
  hashes.
- Account-scoped enrollment, status, recovery-code regeneration and disable
  endpoints for signed-in organisation users.
- Shared PostgreSQL-backed fixed-window rate limits, fail-closed rate-limit and
  MFA cryptography behaviour, and audit events without secrets.
- MFA enforcement for existing MFA-enabled users on owner bootstrap and
  invitation acceptance, and MFA challenge revocation on password reset.
- Operator-driven AES-256-GCM encryption-key rotation with dry-run, apply and
  retirement-verification modes, and bounded worker maintenance cleanup of
  unusable login challenges and abandoned unconfirmed enrollments.

Not implemented in this milestone: browser UI or QR rendering, passkeys/WebAuthn,
SMS, push or hardware tokens, OAuth/social login, external identity provider
migration, trusted-device remember-me, administrative/support MFA reset or any
exceptional account recovery flow that bypasses both factors, an HTTP key
rotation endpoint, a key-management service integration, and automatic key
rotation at application startup or deployment.

## Login flow and password-only behaviour

### Password-first login

`POST /api/v1/auth/login` retains the existing organisation slug, email, password,
disabled-user and membership checks and the existing login throttles. After those
checks succeed:

- If the user has **no confirmed `MFACredential`**, login creates and returns the
  normal `AuthSessionOut` session. This includes users with no credential and
  users with only a pending (unconfirmed) enrollment. The response shape and
  behaviour are unchanged.
- If the user has a **confirmed `MFACredential`**, login creates a single-use
  login challenge and returns HTTP 200 with `MFAChallengeOut` and **no session or
  bearer token**. If no current MFA encryption key is configured, login fails
  closed with HTTP 503 and does not create a session or challenge.

Example MFA challenge response:

```json
{
  "mfa_required": true,
  "challenge_token": "ogmc_<opaque-token>",
  "expires_at": "2026-01-01T00:05:00+00:00",
  "methods": ["totp", "recovery_code"]
}
```

The `challenge_token` is not a session token and cannot be used as a bearer
credential. It is prefixed with `ogmc_` and generated with
`secrets.token_urlsafe(32)`. Only its SHA-256 hash is stored in
`mfa_login_challenges`; the raw token is returned once and is not logged, audited
or persisted.

Challenges expire after `OGNIVAR_MFA_CHALLENGE_MINUTES` minutes (default 5,
allowed range 1–30). A challenge is single-use, is bound to the user and
organisation, and is revoked after five failed second-factor attempts. Expired,
consumed, revoked or unknown challenges are rejected with the same generic HTTP
401 detail. A successful verify consumes the challenge and creates the bearer
session.

### Completing MFA login

`POST /api/v1/auth/mfa/verify` is unauthenticated and accepts
`MFAVerifyRequest`:

```json
{
  "challenge_token": "ogmc_<opaque-token>",
  "code": "123456"
}
```

`challenge_token` is bounded to 20–256 characters and `code` to 6–32
characters. The request schema uses `extra="forbid"`.

On success the endpoint returns the normal `AuthSessionOut` bearer session and
sets `Cache-Control: no-store`. A TOTP code or a recovery code is accepted as the
second factor. An invalid TOTP/recovery code returns HTTP 401 with the generic
detail `Invalid or expired multi-factor authentication challenge`; a failed
attempt atomically increments the challenge attempt count, and the fifth failed
attempt revokes the challenge. The endpoint does not distinguish an unknown,
expired, revoked, consumed or wrong-code challenge in its response. Users who
became disabled or lost their membership after the challenge was issued receive
the generic 401 and the challenge is revoked.

If the challenge is valid, the account-scoped verify rate limit is applied under
the challenge's user ID before second-factor verification. A request with an
invalid challenge token is rejected before consuming that account bucket, but
the route-level transport-peer limit still applies.

MFA verification errors caused by missing or mismatched encryption key material
return HTTP 503 with `Retry-After: 5`, `Cache-Control: no-store` and the detail
`Multi-factor authentication is temporarily unavailable`; the challenge is not
consumed.

### Bootstrap-owner and invitation acceptance

`POST /api/v1/auth/bootstrap-owner` and `POST /api/v1/invitations/accept` keep
their existing password and workflow checks. Both request schemas accept an
optional `mfa_code` field (6–32 characters).

- Existing users with no confirmed MFA credential, and newly created users,
  continue without an MFA code.
- Existing users with confirmed MFA must supply `mfa_code`. A missing code
  returns HTTP 400 `MFA code is required`; codes outside 6–32 characters fail
  request validation with HTTP 422; an invalid TOTP or recovery code returns HTTP
  401 `Invalid authentication code`; key configuration errors return HTTP 503.
- A valid code accepts either TOTP or a recovery code. On success, the existing
  bootstrap/invitation audit details include `mfa_method` (`totp` or
  `recovery_code`).
- Failed code verification is atomic: no membership, invitation acceptance,
  session or audit success is persisted, and a recovery code is not consumed on a
  failed attempt.

### Password reset interaction

Completing a password reset revokes the user's outstanding MFA login challenges
in the same transaction. The `identity.password_reset_completed` audit details
include `mfa_challenges_revoked`. The user's confirmed MFA credential and
recovery codes remain enabled and are not removed by password reset. Resetting a
password therefore does not bypass MFA on the next login.

## TOTP and encryption

### TOTP contract

- RFC 6238 TOTP using HMAC-SHA1, six digits and a 30-second time step.
- Verification accepts the current time step and one step of drift in either
  direction (`-1`, `0`, `+1`). Codes are compared in constant time; input may
  contain whitespace or hyphens but must normalize to exactly six ASCII digits.
- TOTP secrets are 20 random bytes encoded as uppercase base32 without padding
  (32 characters).
- The `otpauth://totp/...` URI uses issuer `OGNIVAR Monitor`, algorithm `SHA1`,
  six digits and a 30-second period, and binds the account using the user's
  email address.
- `mfa_credentials.last_used_totp_counter` records the last accepted time-step
  counter. Confirmation, login verification, recovery-code regeneration and MFA
  disable with TOTP accept only a counter strictly greater than the stored
  counter. Replaying a TOTP code from the same or an earlier time step is
  rejected, including across different login challenges.

### Secret encryption and key handling

TOTP secrets are encrypted with AES-256-GCM before persistence. The encryption
key is derived as SHA-256 of the configured `OGNIVAR_MFA_ENCRYPTION_KEY` string.
The stored envelope is:

```text
mfa1:<key_id>:<base64url(nonce + ciphertext + tag)>
```

- `mfa1` is the envelope version.
- The 12-byte nonce is random per encryption.
- The key ID is the first 16 hex characters of SHA-256 over
  `ognivar-mfa-key-id:` followed by the derived key bytes. It selects a
  configured key during decryption.
- Authenticated additional data (AAD) is
  `ognivar-mfa-secret:{user_id}`. Moving a ciphertext to another user or
  tampering with the envelope fails decryption.
- Decryption tries the configured current key, then
  `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` when present and matching the envelope
  key ID. A current key is always required for MFA cryptographic operations; a
  previous key alone is not sufficient.
- There is no automatic re-encryption on use, startup or deployment. Existing
  ciphertexts remain encrypted under their original key until an operator runs
  the rotation command described below. Only one previous key is supported at a
  time.
- Key rotation is performed with the operator command
  `python -m app.mfa_key_rotation`. There is no HTTP rotation endpoint. The
  command never prints key material, derived keys, TOTP plaintext secrets,
  ciphertexts, recovery codes, session/challenge tokens, database URLs, user IDs,
  email addresses or raw database exceptions; its output is aggregate JSON
  counts.
- Encrypting secrets under a new key does not restore secrecy after key
  compromise. If a key is believed compromised, treat the affected TOTP secrets
  as disclosed: rotate keys, run incident response, and require affected users
  to re-enroll their authenticator (which replaces the credential secret and
  existing recovery codes) rather than relying on re-encryption alone.

### Operator key rotation command

The rotation command re-encrypts `mfa_credentials.secret_ciphertext` envelopes
from the configured previous key to the configured current key. It preserves
the authenticator secret, TOTP replay counter, confirmed/pending state, user
ownership, recovery codes, sessions, login challenges, audit records and
`updated_at`. Pending (unconfirmed) enrollments are included in scans and apply.

Both `OGNIVAR_MFA_ENCRYPTION_KEY` (current) and
`OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` (previous) must be configured with valid,
distinct key IDs for rotation modes. Missing, malformed, identical or mismatched
key configuration fails closed with a nonzero exit; no secret material is
printed.

Modes:

```bash
# Strictly read-only scan (also the default when no mode flag is supplied).
python -m app.mfa_key_rotation --dry-run

# Explicitly re-encrypt previous-key envelopes in bounded batches.
python -m app.mfa_key_rotation --apply --batch-size 100

# Fail unless no previous-key, unknown-key, malformed or undecryptable
# envelopes remain (including pending enrollments).
python -m app.mfa_key_rotation --verify-retirement
```

- `--dry-run` performs read-only queries only and never modifies ciphertexts or
  timestamps. It reports aggregate counts, including `eligible` rows encrypted
  under the previous key, and `complete` is true only when no unknown-key,
  malformed or undecryptable envelopes exist (previous-key rows may still exist
  until `--apply`).
- `--apply` scans in deterministic keyset order using short read transactions and
  migrates each credential in its own short transaction. On PostgreSQL it uses
  `FOR UPDATE SKIP LOCKED`; a conditional update checks the original ciphertext
  before writing, so concurrent changes cannot be overwritten. A bounded number
  of retry passes handles rows skipped because they were locked; skipped rows
  remain counted. The command is safely repeatable and restartable, and an
  already-current row is never rewritten. `--apply` exits nonzero if the run is
  incomplete, has conflicts/errors, or malformed/unknown/undecryptable rows
  remain.
- `--verify-retirement` is read-only and fails (nonzero exit) if any
  previous-key, unknown-key, malformed or undecryptable envelope remains,
  including a pending enrollment. Remove `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS`
  from the API environment only after this succeeds; keep historical backups
  and the secret manager rotation record according to policy.
- Rotation is intentionally not part of API startup or worker startup. API
  processes need the current key and (during a rotation window) the previous
  key. The background worker does not need MFA encryption keys and the Compose
  configurations explicitly blank both key variables for the worker.
- Use the copy-paste-safe procedure in the
  [Operations runbook](operations-runbook.md), which includes backup and secret
  manager steps and placeholders rather than real secrets.

Plaintext TOTP secrets are returned only by the enrollment-start response (and
via its `otpauth_uri`) with `Cache-Control: no-store`. Secrets are never stored
in plaintext, logged, audited or returned by status. `GET /api/v1/auth/mfa/status`
does not decrypt the secret.

Missing, malformed, mismatched or tampered key material fails closed: affected
MFA operations (MFA-enabled login, login verification for either factor,
enrollment/confirmation, recovery-code regeneration and MFA disable) return HTTP
503 with `Retry-After: 5` and `Cache-Control: no-store`. Non-MFA password login
remains available for users without confirmed MFA. `GET /api/v1/auth/mfa/status`
does not decrypt the secret, but MFA login and second-factor verification for
enabled users are unavailable until matching key material is restored. See
[Operations runbook](operations-runbook.md) for provisioning, rotation, backup
and incident handling.

## Recovery codes

- Confirming enrollment generates ten recovery codes. Regenerating replaces the
  previous set with ten new codes.
- Each code is generated from 10 random bytes, base32-encoded as uppercase
  without padding (16 characters), and displayed as four hyphen-separated groups
  of four characters: `XXXX-XXXX-XXXX-XXXX`.
- Input is normalized by uppercasing and removing whitespace and hyphens before
  hashing. Only the SHA-256 hash is stored in `mfa_recovery_codes.code_hash`.
  Plaintext codes are returned once, with `Cache-Control: no-store`, and are not
  logged, audited or returned by status.
- Recovery codes are single-use. Consumption locks matching unconsumed codes and
  applies a conditional update with `consumed_at IS NULL`; the database is not
  updated if another transaction consumed the code first.
- Recovery codes are accepted for MFA login verification and for MFA disable.
  They are not accepted to confirm enrollment, and recovery-code regeneration
  requires a current TOTP code (a recovery code cannot regenerate recovery
  codes).
- `GET /api/v1/auth/mfa/status` exposes only `enabled`, `enabled_at`,
  `pending_enrollment` and `recovery_codes_remaining`.

### Recovery limits

There is no administrative, support or tenant-admin MFA reset and no
password-only bypass once MFA is confirmed. Password reset revokes challenges
and sessions but keeps MFA enabled. If a user loses both their authenticator and
all recovery codes, the supported remediation is an operator-controlled
credential recovery or disable process outside the application (for example
verified account recovery plus audited manual database remediation), not an
application bypass endpoint. Because the database intentionally stores only
hashes of recovery codes and encrypted TOTP secrets, neither operators nor the
application can reconstruct lost codes or secrets for the user. Keep audit
records and follow your incident/identity-proofing policy before any manual
credential removal.

## MFA management API

All management endpoints require an authenticated organisation **user session**
with role `owner`, `admin`, `member` or `viewer`; organisation API keys are
rejected with HTTP 403 (`An organisation user session is required`), and anonymous
requests are rejected with HTTP 401. Request schemas for these endpoints use
`extra="forbid"` and bounded fields. Successful responses set
`Cache-Control: no-store`. Cryptographic/key configuration errors return the
generic MFA 503 described above.

| Endpoint | Request | Result and notable statuses |
| --- | --- | --- |
| `POST /api/v1/auth/mfa/enrollment` | `{"password": "..."}` | Requires fresh password verification (401 `Invalid credentials` otherwise) before creating or replacing a pending TOTP enrollment. Returns `secret`, `otpauth_uri`, `algorithm: "SHA1"`, `digits: 6`, `period_seconds: 30`. Existing confirmed MFA returns 409 `Multi-factor authentication is already enabled`. Starting again while pending replaces the pending secret and invalidates the old pending secret. Audits `mfa.enrollment_started`. |
| `POST /api/v1/auth/mfa/enrollment/confirm` | `{"password": "...", "code": "..."}` | Requires fresh password verification and a pending enrollment with an unused TOTP code. Confirms MFA, creates recovery codes, and revokes every existing session belonging to the user in the same transaction. The current session is revoked too; the user must sign in again using MFA. Returns `mfa_enabled: true`, `enabled_at`, the ten plaintext `recovery_codes` once, and `remaining_recovery_codes`. No pending enrollment returns 409; already enabled returns 409; invalid/reused code returns 400. Audits `mfa.enabled` with the number of revoked sessions. |
| `GET /api/v1/auth/mfa/status` | none | Returns `enabled`, `enabled_at`, `pending_enrollment` and `recovery_codes_remaining`. Never returns secrets or recovery codes. |
| `POST /api/v1/auth/mfa/recovery-codes/regenerate` | `{"password": "...", "code": "..."}` | Verifies the current password (401 `Invalid credentials` otherwise) and a current, unused TOTP code only. Replaces all recovery codes and returns the new ten codes once with the original `enabled_at`. Not enabled returns 409 `Multi-factor authentication is not enabled`; invalid code returns 400. Audits `mfa.recovery_codes_regenerated`. |
| `POST /api/v1/auth/mfa/disable` | `{"password": "...", "code": "..."}` | Verifies the current password (401 `Invalid credentials` otherwise) and either TOTP or a recovery code. Deletes the confirmed credential and recovery codes, revokes outstanding MFA login challenges, and returns `IdentityActionOut` with a generic detail. Not enabled returns 409; invalid code returns 400. Audits `mfa.disabled` with the method and revoked challenge count. |

Both enrollment-start and enrollment-confirm operations require fresh password
verification in addition to the authenticated user session. This prevents a
stolen session alone from registering an attacker-controlled authenticator.
Successful confirmation revokes all existing sessions for that global user
account atomically with MFA activation and recovery-code creation. Other users' sessions are unaffected. Pending enrollment does not enable MFA and does not
change password-only login until confirmation. There is no endpoint to cancel a
pending enrollment; starting enrollment again replaces its pending secret.

## Rate limiting

MFA uses the existing shared PostgreSQL-backed fixed-window limiter and
method/path middleware policies. The middleware keys requests by the transport
peer address using HMAC-SHA256-pseudonymized bucket keys and applies the
existing 429/503 headers: exceeded limits return HTTP 429
`Too many requests. Try again later.` with `Retry-After` and `Cache-Control:
no-store`; limiter failures return HTTP 503
`Request protection is temporarily unavailable` with `Retry-After: 5` and
`Cache-Control: no-store`. Successful policed responses carry
`Cache-Control: no-store` and rate-limit headers.

| Route | Route/transport-peer policy | Account-scoped bucket |
| --- | --- | --- |
| `POST /api/v1/auth/login` | Existing `auth-login` policy (5 per 60 seconds) | Existing `auth-login-account` bucket (8 per 900 seconds) |
| `POST /api/v1/auth/mfa/verify` | `auth-mfa-verify`, 10 per 300 seconds | `auth-mfa-verify-account`, 10 per 900 seconds, keyed by challenge user ID after valid challenge lookup |
| `POST /api/v1/auth/mfa/enrollment` | `auth-mfa-enrollment`, 10 per 300 seconds | `auth-mfa-enrollment-user`, 5 per 300 seconds |
| `POST /api/v1/auth/mfa/enrollment/confirm` | `auth-mfa-enrollment-confirm`, 10 per 300 seconds | `auth-mfa-enrollment-confirm-user`, 5 per 300 seconds |
| `GET /api/v1/auth/mfa/status` | `auth-mfa-status`, 60 per 60 seconds | None |
| `POST /api/v1/auth/mfa/recovery-codes/regenerate` | `auth-mfa-recovery-regenerate`, 5 per 900 seconds | `auth-mfa-recovery-regenerate-user`, 5 per 900 seconds |
| `POST /api/v1/auth/mfa/disable` | `auth-mfa-disable`, 5 per 900 seconds | `auth-mfa-disable-user`, 5 per 900 seconds |

Account-scoped buckets are applied inside authenticated handlers using the user
ID as the client identifier. Raw IP addresses, user IDs, tokens, secrets and
recovery codes are not stored in rate-limit bucket keys. See
[Architecture](architecture.md) for the shared throttling implementation.

## Audit events

MFA audit events are organisation-scoped and contain identifiers, timestamps,
methods and counts only; they never contain raw challenge tokens, TOTP secrets,
TOTP codes or recovery codes.

| Event | Target | Details |
| --- | --- | --- |
| `mfa.enrollment_started` | user | `{"method": "totp"}` |
| `mfa.enabled` | user | `{"method": "totp", "recovery_code_count": 10, "sessions_revoked": <count>}` |
| `mfa.login_challenge_issued` | user | Expiry timestamp and `["totp", "recovery_code"]` methods |
| `mfa.login_verified` | user | `{"method": "totp"}` or `{"method": "recovery_code"}` |
| `identity.session_created` | user session | After MFA verify: role, `"mfa": true` and `mfa_method` |
| `mfa.recovery_codes_regenerated` | user | `{"recovery_code_count": 10}` |
| `mfa.disabled` | user | `{"method": "...", "challenges_revoked": <count>}` |
| `identity.owner_bootstrapped` | user | Includes `mfa_method` when MFA was used for an existing user |
| `membership.invitation_accepted` | user | Role, invitation ID, and `mfa_method` when MFA was used |
| `identity.password_reset_completed` | user | Includes `mfa_challenges_revoked` alongside session/token revocation counts |

## Persistence and migration 0021

Alembic revision `0021_multi_factor_authentication` has down revision
`0020_identity_lifecycle_security` and is implemented in
`alembic/versions/0021_multi_factor_authentication.py`. It creates three tables
without modifying existing user, membership, session or API-key rows:

- `mfa_credentials`: one credential row per user (`user_id` unique FK to users
  with cascade delete), encrypted TOTP secret ciphertext, creation/update
  timestamps, nullable `confirmed_at` and `last_used_at`, and nullable
  `last_used_totp_counter` constrained to be null or non-negative. Unique index
  `ux_mfa_credentials_user`.
- `mfa_recovery_codes`: credential FK with cascade delete, unique SHA-256
  `code_hash`, creation timestamp, nullable `consumed_at`, and index
  `ix_mfa_recovery_codes_credential_consumed`. Unique index
  `ux_mfa_recovery_codes_code_hash`.
- `mfa_login_challenges`: user and organisation FKs with cascade delete, unique
  SHA-256 `token_hash`, creation/expiry timestamps, nullable `consumed_at` and
  `revoked_at`, non-null `attempt_count` defaulting to `0` with a non-negative
  check constraint, and indexes on token hash (unique), user plus expiry, and
  expiry.

Downgrade drops only the three MFA tables and their indexes; existing users,
memberships, sessions and other data are preserved.

## Persistence and migration 0022

Alembic revision `0022_mfa_lifecycle_maintenance` has down revision
`0021_multi_factor_authentication` and is implemented in
`alembic/versions/0022_mfa_lifecycle_maintenance.py`. It adds the partial index
`ix_mfa_credentials_pending_updated` on `mfa_credentials (updated_at, id)`
where `confirmed_at IS NULL`, supporting bounded abandoned pending-enrollment
cleanup without indexing confirmed credentials. It does not modify existing
rows or column definitions. Downgrade drops only this index and preserves all
MFA tables and data. Existing challenge indexes (including expiry) are
sufficient for bounded challenge cleanup, so no other schema change is needed.

## Retention maintenance

The existing background worker (`python -m app.worker`, `run_forever` and
`run_once`) performs bounded cleanup at most every 300 seconds in continuous
mode and once per one-shot cycle. Each cleanup is isolated so a failure in one
category is logged with a structured event (`mfa.maintenance.failed`, task and
exception type only) and does not stop monitoring work or the other cleanup.

- **Unusable login challenges** (`prune_expired_mfa_challenges`): deletes
  challenges that expired, were consumed, or were revoked at least
  `OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS` (default 24, range 1–720) ago, up to
  `OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE` rows per pass. Active, unexpired,
  unconsumed, unrevoked challenges are never deleted, nor are terminal
  challenges within the retention window.
- **Abandoned pending enrollments** (`prune_pending_mfa_enrollments`): deletes
  unconfirmed `mfa_credentials` rows whose `updated_at` is older than
  `OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS` (default 24, range 1–720) and
  any attached recovery codes, up to the configured batch size. Confirmed
  credentials are never deleted. Deletion rechecks `confirmed_at IS NULL` and
  the retention cutoff in the same statement, and on PostgreSQL selects rows
  with `FOR UPDATE SKIP LOCKED`; a concurrent confirmation therefore results in
  the credential and its recovery codes surviving. A stale-snapshot replacement
  or confirmation cannot be deleted. Deleting an abandoned pending credential
  does not make an MFA-enabled user password-only because confirmed credentials
  are untouched.

Both cleanup functions are bounded, idempotent, safe to repeat and safe to run
concurrently with enrollment, confirmation, rotation and account deletion. They
return only integer counts; worker logs contain counts and error types, never
secrets, tokens, ciphertexts or user identifiers.

## Concurrency and failure behaviour

- Credential mutations lock the user's MFA credential row with
  `SELECT ... FOR UPDATE` where supported, and recovery-code verification locks
  candidate unconsumed code rows before a conditional consumption update.
  Challenge consumption and failure accounting use conditional updates and
  rowcount checks.
- The login verification path locks/updates the credential before the
  conditional challenge consumption update, avoiding a challenge-then-credential
  lock reversal with disable operations that lock the credential first.
- Concurrent verification of the same login challenge, the same TOTP step or the
  same recovery code is designed to allow at most one successful consumption.
  Concurrent verify and disable must not deadlock or return an unhandled 500.
- Failed second-factor attempts do not consume recovery codes, do not create
  sessions, and do not advance the accepted TOTP counter on failure.
- Key rotation uses per-credential conditional updates against the originally
  read ciphertext and original `updated_at`, so concurrent verification,
  confirmation, enrollment replacement, disable or another rotation worker
  cannot lose a newer ciphertext or overwrite newer state. Locked rows are
  skipped and retried in later passes; incomplete/conflicted runs exit nonzero.
- Retention cleanup uses conditional deletes and bounded keyset selection.
  Pending-enrollment deletion rechecks eligibility and leaves concurrent
  confirmations and their recovery codes intact.
- Transaction errors roll back partial state; cryptographic/configuration errors
  leave MFA state unchanged and return the fail-closed 503.

## Configuration and operations summary

| Variable | Default | Validation and use |
| --- | --- | --- |
| `OGNIVAR_MFA_ENCRYPTION_KEY` | empty | Required current key for MFA operations on API processes serving MFA routes. When set, must be at least 32 characters and contain no whitespace; invalid values fail settings loading. An empty value is accepted at startup so non-MFA authentication can run, but MFA login for enabled users, login verification, enrollment/confirmation, regeneration and MFA disable fail closed with 503 until a current key is configured. |
| `OGNIVAR_MFA_ENCRYPTION_KEY_PREVIOUS` | empty | Optional old key for decrypting envelopes during a rotation window. Same validation as the current key. Only usable alongside a non-empty current key; does not by itself satisfy the current-key requirement. Only one previous key is supported. Remove only after `python -m app.mfa_key_rotation --verify-retirement` succeeds. |
| `OGNIVAR_MFA_CHALLENGE_MINUTES` | `5` | Bounded integer from 1 to 30 controlling login challenge lifetime. |
| `OGNIVAR_MFA_CHALLENGE_RETENTION_HOURS` | `24` | Bounded integer from 1 to 720; retention after a login challenge becomes unusable before worker cleanup deletes it. |
| `OGNIVAR_MFA_PENDING_ENROLLMENT_RETENTION_HOURS` | `24` | Bounded integer from 1 to 720; retention after an unconfirmed pending enrollment was last updated before worker cleanup deletes it. |
| `OGNIVAR_MFA_MAINTENANCE_BATCH_SIZE` | `500` | Bounded integer from 1 to 5000; maximum rows processed per cleanup category per pass. |

Generate keys as random values of at least 32 characters with no whitespace (for
example `openssl rand -hex 32`), store them in the secret manager and never commit
real values. `OGNIVAR_MFA_CHALLENGE_MINUTES` and the retention/batch settings
are not secret. The API process (and any other process serving MFA endpoints or
running `python -m app.mfa_key_rotation`) needs the encryption key; the
background worker does not perform MFA encryption/decryption and does not
require either key variable. In the Compose deployments both encryption key
variables are explicitly empty for the worker even though an `env_file` may
define them for the API.

See [`.env.example`](../.env.example), [`.env.neon.example`](../.env.neon.example),
[Operations runbook](operations-runbook.md) and
[Production readiness](production-readiness.md) for provisioning, rotation,
backup/restore, rollback and incident procedures.

## Verification and test coverage

Repository test modules added with the implementation:

- `tests/test_mfa.py`: configuration, crypto round-trip/tamper/user-binding/key
  rotation, RFC 6238 test vector and drift, enrollment/login/recovery-code flows,
  replay rejection, attempt limits, password reset and bypass-path enforcement,
  audit and rate-limit/503 behaviour.
- `tests/test_mfa_migrations.py`: SQLite migration upgrade, constraint/index
  checks, downgrade preserving legacy data, and re-upgrade behaviour. These tests
  do not require PostgreSQL.
- `tests/test_mfa_postgres.py`: PostgreSQL-only concurrency and PostgreSQL 17
  migration tests, including revision 0022 upgrade/downgrade/re-upgrade. They
  skip unless `OGNIVAR_TEST_POSTGRES_URL` is set, require a localhost test
  database whose name ends in `_test`, and skip unless the server reports major
  version 17. The repository CI workflow configures a PostgreSQL 17 service and
  sets `OGNIVAR_TEST_POSTGRES_URL`.
- `tests/test_mfa_key_rotation.py`: envelope helpers, dry-run read-only
  guarantees, apply state/timestamp preservation for confirmed and pending
  credentials, repeat/restart/batch behaviour, malformed/unknown/undecryptable
  blocking, conflict handling, operator CLI modes/exit codes/output redaction
  and configuration failures.
- `tests/test_mfa_maintenance.py`: challenge and pending-enrollment cleanup
  retention/batching/idempotence, stale-confirmation safety, worker one-shot and
  continuous integration, failure isolation, structured-log redaction and
  new configuration bounds.
- `tests/test_mfa_lifecycle_postgres.py`: PostgreSQL 17 concurrency tests for
  competing rotation workers, rotation with TOTP login/recovery-code use,
  confirmation, enrollment replacement, disable and interrupted resume, plus
  cleanup races with challenge use, confirmation and rotation.

No live PostgreSQL 17, Docker, authenticator-app or Resend validation is claimed
by this document; the repository's local test results and CI workflow status
should be consulted for current evidence.
