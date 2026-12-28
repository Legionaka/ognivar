# Incident communications

**Status:** Backend API and durable worker outbox implemented in Alembic revision
`0019_incident_communications`. Email delivery is optional and is not enabled by
default. Public status pages remain JSON read models; this repository does not ship
a browser frontend.

## Email provider configuration

OGNIVAR uses the fixed Resend HTTPS API endpoint. Configure these environment
variables in both the API and worker environments:

- `OGNIVAR_EMAIL_API_KEY`: provider API key.
- `OGNIVAR_EMAIL_FROM`: verified sender address/name accepted by the provider.
- `EMAIL_TIMEOUT_SECONDS`: outbound request timeout (default 8 seconds).

Keep the API key in the deployment secret manager. Do not put it in the repository,
a Docker image, API response, notification payload or logs. The API key is required
only by the worker for delivery; the API uses configuration presence to prevent
users opting into a channel that cannot currently be delivered. Use a verified
sender/domain before enabling preferences in a real environment.

Email delivery uses a fixed HTTPS provider host, resolves and pins public destination
addresses, retains TLS hostname verification, and does not follow redirects or
honour environment proxy settings. Only plain-text messages are sent. OGNIVAR does
not accept a caller-supplied provider URL.

## User preferences

A signed-in user configures their own settings in the current organisation context:

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/notification-preferences/me` | Read current user's preferences |
| PUT | `/api/v1/notification-preferences/me` | Replace current user's preferences |

Example:

```json
{
  "incident_notifications_enabled": true,
  "slo_alert_notifications_enabled": false
}
```

Both switches default to `false`. Preferences are organisation-scoped and bound
to an active membership by a composite foreign key. API keys cannot manage personal
preferences. Enabling a preference returns 503 until provider configuration is
present. Disabling preferences is always permitted. A queued message is cancelled
when the worker finds that the recipient has since opted out or their account is
disabled.

## Delivery semantics

Incident opened, acknowledged, resolved and escalated transitions, plus SLO alert
firing/resolution transitions, enqueue email rows in the same transaction as the
event transition. Only users who opted into the matching category receive a row.
The outbox stores a minimal subject and plain-text body, organisation and recipient
user IDs, an event idempotency key, status, attempt count and lease/retry metadata.
It does not store the recipient's email address; the worker reads the current
address from the user record immediately before sending.

The worker claims rows with `FOR UPDATE SKIP LOCKED`, uses a lease to recover
abandoned attempts, and retries unsuccessful provider responses with bounded
exponential backoff. After eight attempts a row becomes dead. Provider acceptance
does not prove delivery to an inbox. The outbox does not yet expose a separate
email delivery-history API or provider webhooks; operators should monitor worker
logs and the database queue using their authorised operational tooling.

The email subject/body intentionally exclude monitor error messages, raw telemetry,
webhook signing material and internal evaluator snapshots. Messages direct the
recipient to sign in for detail. A missing provider configuration leaves queued
work untouched for a later configured worker run.

Account email verification and password recovery reuse this worker and Resend
adapter but are stored in a separate global `identity_email_deliveries` outbox
that bypasses tenant incident/SLO preferences and requires a validated public
action base URL plus an identity token key. They do not store recipient
addresses or plaintext tokens and are documented in
[identity-lifecycle-security.md](identity-lifecycle-security.md).

## Public incident updates

Owners and admins can publish short, append-only incident updates:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/incidents/{incident_id}/updates` | Publish a public update |
| GET | `/api/v1/incidents/{incident_id}/updates` | Read tenant-scoped updates |

Allowed states are `investigating`, `identified`, `monitoring` and `resolved`.
The message is plain text, trimmed, non-blank and limited to 2,000 characters.
A `resolved` update is accepted only after the incident itself is resolved.
There is no edit or delete route: a published update remains in the incident history.
Audit records store the update ID, status and message length, never the message body.

Only updates associated with services explicitly selected for an enabled public status
page are returned in its anonymous `updates` array. The feed is ordered newest first
and bounded to 100 records. It includes only active incidents and incidents resolved
within the last 30 days. The public fields are service name, update state, approved
message and publication timestamp. No incident, service, organisation or author IDs,
service URLs, check errors, telemetry, webhook payloads or internal event details are
included.

Public messages are authored by organisation staff and are intended for public
publication. Keep them factual and do not include credentials, personal data,
unpublished root-cause analysis or internal diagnostic text. Any separately hosted
client must render the message as text and escape it; the API returns JSON only.
