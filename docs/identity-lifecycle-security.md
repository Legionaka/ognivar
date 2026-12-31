# Identity lifecycle security

**Status:** Backend implementation for Milestone 7.4, Alembic revision
`0020_identity_lifecycle_security`. Email verification and password recovery are
implemented as API endpoints backed by durable identity email delivery.
Multi-factor authentication (TOTP and single-use recovery codes) is implemented
separately in Milestone 7.5, Alembic revision `0021_multi_factor_authentication`;
see [multi-factor-authentication.md](multi-factor-authentication.md). Passkeys,
SMS, OAuth/social login and IdP migration are not part of this milestone. No
browser frontend is shipped.

## Overview

OGNIVAR accounts are global identities that may hold memberships in one or more
organisations. Identity lifecycle actions therefore operate on the user account
and its sessions, not on an organisation role or tenant membership. Completing
email verification does not grant permissions, change a role, create a membership
or alter tenant boundaries.

Password recovery is enumeration-safe: the request endpoint returns the same
status and response body whether the email is unknown, unverified, disabled or
eligible for a reset message. Only active, email-verified accounts receive a
reset token, a queued message and identity audit events. A completed password
reset revokes every active session for that user across all organisations,
revokes other outstanding reset tokens for that user and does not sign the user
in. The user must authenticate again with the new password. It also revokes any
outstanding MFA login challenges while leaving the user's confirmed MFA
credential and recovery codes enabled; see
[multi-factor-authentication.md](multi-factor-authentication.md).

## API endpoints

| Method | Endpoint | Authentication | Success | Purpose |
|---|---|---|---|---|
| POST | `/api/v1/auth/email-verification/request` | Bearer user session | 202 generic detail | Queue a verification message for the signed-in user's current email address |
| POST | `/api/v1/auth/email-verification/confirm` | None (token in body) | 200 generic detail | Consume a verification token and mark the bound email verified |
| POST | `/api/v1/auth/password-reset/request` | None | 202 generic detail | Queue a reset message if the email belongs to an active, verified account |
| POST | `/api/v1/auth/password-reset/confirm` | None (token and new password in body) | 200 generic detail | Consume a reset token, replace the password and revoke all sessions and outstanding MFA login challenges |

`GET /api/v1/auth/me` remains the single current-identity endpoint and now
includes `email_verified` and `email_verified_at` in its `user` object.

Request/response fields:

- Verification request body is empty or omitted. Unknown fields, including
  redirect-style fields, are rejected with 422. The action link is built only
  from the configured `OGNIVAR_PUBLIC_ACTION_BASE_URL`; callers cannot supply a
  redirect or callback URL.
- Verification confirm body: `{"token": "ogev_..."}`.
- Password reset request body: `{"email": "user@example.com"}` (normalised to
  trimmed lowercase).
- Password reset confirm body:
  `{"token": "ogpr_...", "password": "<12-128 characters>"}`.
- Identity actions return `{"detail": "..."}` with `Cache-Control: no-store`.
  Invalid, expired, revoked, already-consumed or email-mismatched tokens return
  the same generic 400 detail for the route.

Example flow:

```json
POST /api/v1/auth/email-verification/request
Authorization: Bearer <session-token>
{}
```

```json
HTTP/1.1 202 Accepted
Cache-Control: no-store

{"detail": "If your email address requires verification, a verification message has been queued."}
```

```json
POST /api/v1/auth/email-verification/confirm
{"token": "ogev_<token-id>_<signature>"}
```

```json
HTTP/1.1 200 OK
Cache-Control: no-store

{"detail": "Email address verified."}
```

```json
POST /api/v1/auth/password-reset/request
{"email": "user@example.com"}
```

```json
HTTP/1.1 202 Accepted
Cache-Control: no-store

{"detail": "If an eligible account exists for that email, a password reset message has been queued."}
```

```json
POST /api/v1/auth/password-reset/confirm
{"token": "ogpr_<token-id>_<signature>", "password": "a sufficiently long new password"}
```

```json
HTTP/1.1 200 OK
Cache-Control: no-store

{"detail": "Password reset completed. Sign in with your new password."}
```

## Token security design

- Token identifiers are generated with `secrets.token_urlsafe(24)`.
- The raw token is deterministically derived from the token ID and a server-side
  HMAC key:
  `{prefix}_{token_id}_{base64url(HMAC-SHA256(key, "ognivar-identity:{purpose}:{token_id}"))}`.
  The `email_verification` prefix is `ogev` and the `password_reset` prefix is
  `ogpr`.
- Only the token ID and `SHA-256(raw_token)` are stored in
  `email_verification_tokens` and `password_reset_tokens`. The raw token and
  the HMAC key are never persisted, logged, returned by the API or included in
  the delivery payload. The worker re-derives the raw token immediately before
  provider delivery, using the configured `OGNIVAR_IDENTITY_TOKEN_KEY`.
- Tokens are bound to the user's email address at issuance. Verification or
  reset fails if the account's current email no longer matches the token's
  bound email, so an email change invalidates links sent to the previous
  address.
- Tokens have strict UTC expiry configured by
  `OGNIVAR_EMAIL_VERIFICATION_TOKEN_MINUTES` and
  `OGNIVAR_PASSWORD_RESET_TOKEN_MINUTES` (default 30 minutes, validated
  5-1440 minutes).
- Tokens are single-use. Redemption uses row locks and a conditional bulk update
  guarded by `consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now`.
  A partial unique index permits at most one outstanding token per user and
  purpose (`consumed_at IS NULL AND revoked_at IS NULL`). Concurrent redemption
  attempts on PostgreSQL therefore result in at most one accepted request.
- Requesting a replacement token revokes any earlier outstanding token for the
  same user and purpose and cancels its queued identity email.
- A missing `OGNIVAR_IDENTITY_TOKEN_KEY` (or fallback keys) makes identity
  action routes fail closed with 503 rather than creating unverifiable tokens.

## Email delivery

Identity emails use the existing Resend-backed outbox and worker architecture.
There is no second provider abstraction and no separate worker process.

Identity messages are stored in `identity_email_deliveries`, a global account
outbox that is independent of `email_notification_deliveries` and tenant
notification preferences. Identity messages bypass the incident/SLO
`EmailNotificationPreference` switches: verification and recovery are account
security messages, not optional tenant alerts. Each row stores the user ID,
event type, token ID, minimal payload (`expires_at`, `expires_minutes`),
idempotency key (`f"{event_type}:{token_id}"`), status, attempt count and
lease/retry metadata. It does not store the recipient address or raw token.

The existing worker processes identity deliveries with `FOR UPDATE SKIP LOCKED`
leases, bounded exponential backoff and the same eight-attempt dead-letter
limit as tenant notification email. Before sending, the worker checks that the
user is still active, that the token is still unconsumed, unrevoked and
unexpired, and that the token's bound email still matches the user's current
email. Messages use the fixed Resend endpoint with DNS pinning, TLS hostname
verification and no redirects or environment proxies. The action link is built
only from `OGNIVAR_PUBLIC_ACTION_BASE_URL` plus the route path and the token query
parameter.

Delivery configuration requirements:

- `OGNIVAR_EMAIL_API_KEY` and `OGNIVAR_EMAIL_FROM` (existing provider settings).
- `OGNIVAR_PUBLIC_ACTION_BASE_URL`: absolute public HTTPS base URL used in
  action links. In production it must be HTTPS. It must not contain
  credentials, query strings or fragments; a trailing slash is normalised.
- `OGNIVAR_IDENTITY_TOKEN_KEY`: stable dedicated random HMAC key shared by the
  API and worker. If it is blank, the effective key falls back to
  `OGNIVAR_RATE_LIMIT_HASH_KEY` and then to `OGNIVAR_BOOTSTRAP_KEY`, in that
  order; if `OGNIVAR_RATE_LIMIT_HASH_KEY` is blank it falls back to the bootstrap
  key. Dedicated configuration is required for predictable API/worker derivation
  because the Compose worker deliberately leaves `OGNIVAR_BOOTSTRAP_KEY` blank.
  If all three are empty, identity routes fail closed with 503.

When email delivery or identity link configuration is missing, processing is
disabled rather than simulated: rows remain queued and unrelated monitoring,
checks, webhooks and tenant notifications continue to run. Missing credentials
never cause the API to report that a message was sent; the request detail states
that a message "has been queued". Worker logs record event types, statuses and
exception class names only, never tokens, recipient addresses or email bodies.

Rotating `OGNIVAR_IDENTITY_TOKEN_KEY` is a coordinated operation: already-issued
tokens and stored hashes remain redeemable because only their hash is checked,
but queued identity emails not yet delivered derive their raw token with the
new key and would no longer match the stored hash. Drain the identity outbox (or
let outstanding links expire) before rotating the key.

## Session and account behaviour

- Password reset sets an Argon2id hash using the existing policy
  (`time_cost=3`, `memory_cost=65536`, `parallelism=2`, `Type.ID`) and password
  rules (12-128 characters).
- All active `UserSession` rows for the resetting user are revoked in the same
  transaction, across every organisation. Sessions belonging to other users are
  untouched. Existing API keys are not revoked by a password reset.
- Outstanding MFA login challenges for the resetting user are revoked in the same
  transaction, and `identity.password_reset_completed` details include
  `mfa_challenges_revoked`. The MFA credential and recovery codes remain enabled,
  so password reset does not bypass MFA on the next login; see
  [multi-factor-authentication.md](multi-factor-authentication.md).
- Password reset does not return a session token and does not sign the user in.
- Outstanding reset tokens other than the redeemed one are revoked, and queued
  password-reset identity emails are cancelled.
- Verification confirms the user's current email address and records
  `email_verified_at`. It does not change roles, permissions, memberships or
  organisation scoping.
- The request detail for verification is also generic and is returned without
  a new token when the address is already verified.

## Rate limiting and abuse controls

All four routes are protected by the existing PostgreSQL-backed fixed-window
limiter, enforced by the API middleware by exact method/path before the handler
runs. Limits apply per source address with HMAC-SHA256 pseudonymised bucket keys;
raw email addresses and raw tokens are never stored in limiter storage. Requests
over the limit return 429 with `Retry-After` and `Cache-Control: no-store`.
Limiter failures fail closed with 503 and `Retry-After: 5`.

| Route | Middleware policy limit / window | Additional account bucket |
|---|---|---|
| `POST /api/v1/auth/email-verification/request` | 5 requests / 300 s | User ID, 5 / 300 s |
| `POST /api/v1/auth/email-verification/confirm` | 10 requests / 300 s | None |
| `POST /api/v1/auth/password-reset/request` | 10 requests / 900 s | Normalised email HMAC, 5 / 900 s |
| `POST /api/v1/auth/password-reset/confirm` | 10 requests / 900 s | None |

Middleware and account buckets are independent and both must allow a request.
The limiter does not protect against globally distributed attacks; production
ingress limits remain required as described in
[production-readiness.md](production-readiness.md).

## Audit events

Identity audit events use the existing `audit_events` schema and are written in
the same transaction as the state change. Details include token expiry,
superseded-token counts and reset revocation counts, including
`mfa_challenges_revoked`; they never include token values, password values,
password hashes or email payload bodies.

- `identity.email_verification_requested`
- `identity.email_verification_tokens_superseded`
- `identity.email_verified`
- `identity.password_reset_requested`
- `identity.password_reset_tokens_superseded`
- `identity.password_reset_completed`
- `identity.password_reset_tokens_revoked`

Because `audit_events` is organisation-scoped, global account events are written
once to every organisation where the user currently holds a membership. No
synthetic organisation or membership is created. A user with no organisation
membership still receives verification and password recovery, but their global
account audit events are not stored in any tenant audit stream; this is a
documented limitation of the existing audit model.

## Configuration reference

| Variable | Default | Notes |
|---|---|---|
| `OGNIVAR_IDENTITY_TOKEN_KEY` | empty (fallback) | Dedicated stable random HMAC key for identity tokens; shared by API and worker. |
| `OGNIVAR_PUBLIC_ACTION_BASE_URL` | empty | Public base URL for verification/reset links; validated absolute HTTP/HTTPS URL, HTTPS required in production, no credentials/query/fragment. |
| `OGNIVAR_EMAIL_VERIFICATION_TOKEN_MINUTES` | 30 | Verification token lifetime, 5-1440 minutes. |
| `OGNIVAR_PASSWORD_RESET_TOKEN_MINUTES` | 30 | Password reset token lifetime, 5-1440 minutes. |
| `OGNIVAR_EMAIL_API_KEY` / `OGNIVAR_EMAIL_FROM` | empty | Existing Resend configuration; identity email delivery is disabled when missing. |

Never commit real values. Keep identity and provider secrets in the deployment
secret manager and restrict them to API and worker workloads.

## Database changes

Alembic revision `0020_identity_lifecycle_security` (down revision
`0019_incident_communications`) is forward-only for rollout:

- `users.email_verified_at` nullable UTC timestamp. Existing users remain
  unverified after upgrade and are preserved; sessions and memberships are
  untouched.
- `email_verification_tokens` and `password_reset_tokens`: user foreign key with
  `ON DELETE CASCADE`, bound email, SHA-256 token hash unique index, timestamps,
  user/expiry indexes and a partial unique outstanding-token index per user.
- `identity_email_deliveries`: user foreign key with `ON DELETE CASCADE`, event
  type and status checks, idempotency uniqueness, claim and age indexes, lease
  and attempt metadata.

Upgrade instructions:

1. Take a database backup/PITR snapshot.
2. Deploy the Alembic revision with the direct migration URL:
   `alembic upgrade head`.
3. Configure the identity/email/public URL variables before enabling delivery.
4. Roll out compatible API and worker instances.

Existing user accounts can request verification after upgrade. Password reset
messages are sent only to accounts that have verified their email address after
the upgrade. Downgrade drops the three identity tables and the
`email_verified_at` column; it does not alter existing users, sessions or
memberships.

## Operational guidance

- Confirm the worker is running and identity email rows are progressing from
  `queued` to `delivered`. Missing provider or URL configuration leaves rows
  queued without crashing unrelated monitoring.
- Use the queue diagnostics metrics (`ognivar_queue_pending_jobs{category="email_notification"}`,
  expired leases and dead delivery gauges) and worker logs. Delivery records do
  not expose recipient addresses in logs or metrics.
- If users report missing messages, check provider credentials, verified sender
  domain, `OGNIVAR_PUBLIC_ACTION_BASE_URL` and worker polling. Provider acceptance
  does not prove inbox delivery; there are no provider webhooks or a separate
  identity delivery history API.
- Unexpected verification or reset messages should be treated as a possible
  credential-stuffing or phishing signal. Tokens are single-use and expire; a
  password reset invalidates all sessions across organisations.
- Do not lower token lifetimes or rate limits without reviewing abuse and
  operator-support implications.

## Known limitations and out of scope

- Passkeys, SMS, OAuth/social login and IdP migration are not implemented or
  claimed. MFA/TOTP with single-use recovery codes is implemented separately in
  Milestone 7.5; see
  [multi-factor-authentication.md](multi-factor-authentication.md).
- Identity action links are delivered through the backend outbox; this
  repository does not ship frontend pages to consume them.
- Global account audit events require at least one existing organisation
  membership to be recorded (see above).
- Rotating `OGNIVAR_IDENTITY_TOKEN_KEY` before queued identity messages are
  delivered requires draining or expiring the queue first.
- Live production Resend delivery has not been verified as part of this
  milestone; automated tests use a stub sender. Production email delivery must be
  configured and verified in the target environment.
- PostgreSQL concurrency tests run in CI with PostgreSQL configured; locally they
  are skipped unless `OGNIVAR_TEST_POSTGRES_URL` points at a disposable
  PostgreSQL database.
