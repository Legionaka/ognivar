
# Production readiness and security checklist

**Status:** Engineering review and deployment requirements documented. This document does not certify a deployed environment or authorise public exposure.

## Scope and current assessment

Milestone 7.1 reviews the repository's current controls and records the infrastructure work required before a first public deployment. The application already provides tenant-scoped API keys and sessions, role-derived permissions, Argon2id password hashing, hashed session/invitation/API-key/identity-token storage, email verification and enumeration-safe password recovery, audit events, DNS-pinned outbound HTTP checks, signed webhook delivery, privacy-limited public status JSON read models and PostgreSQL-backed durable queues.

The following controls remain external or incomplete and must be implemented and verified in the chosen hosting environment:

| Control | Current repository position | Required before public exposure |
|---|---|---|
| HTTPS and HSTS | TLS terminates outside FastAPI | Use a managed certificate at the trusted ingress; redirect HTTP to HTTPS; add HSTS only after HTTPS is confirmed for the entire hostname scope. |
| Request throttling | PostgreSQL-backed fixed-window limits protect login, bootstrap, invitation acceptance, email verification and password recovery. Login and identity request routes also have HMAC-pseudonymised account buckets; source-address buckets remain in place. | Keep global and per-client limits at a trusted reverse proxy/API gateway. Application limits complement, but do not replace, ingress protection. |
| Trusted proxy headers | Uvicorn proxy-header middleware is configured with an explicit IP/CIDR allowlist; settings validation rejects invalid entries, wildcards and all-address networks. Defaults trust loopback only. | The ingress must overwrite forwarded headers. Set OGNIVAR_TRUSTED_PROXY_HOSTS to the exact private ingress addresses that connect directly to the API. |
| Network egress | Application DNS pinning is not a network boundary | Enforce an independent egress firewall for API and worker workloads. Deny private, loopback, link-local, metadata and other non-public destinations. |
| Database security | Neon TLS verification is enforced; Psycopg connection establishment is bounded; direct/local PostgreSQL uses a bounded SQLAlchemy pool and Neon PgBouncer uses NullPool. | Tune pool budgets per process, use least-privilege app and migration roles, restrict network access, keep direct migration credentials out of API/worker containers and rotate credentials. |
| Backups and recovery | Provider backup/PITR is external to this repository | Configure retention and recovery objectives, perform encrypted logical backups where appropriate, and rehearse restore to an isolated database. |
| Secrets | Environment variables are used; example files contain placeholders | Use the hosting platform's secret manager. Never deploy example values or commit real credentials. Define rotation procedures. |
| Observability | Liveness/readiness routes, structured JSON logs, Prometheus-compatible `/metrics` (HTTP, worker, bounded queue diagnostics) restricted to loopback by default, and traceback-bearing worker logs exist. | Restrict `/metrics` to private scrapers/trusted ingress (never expose publicly), configure optional `OGNIVAR_METRICS_TOKEN`, centralise logs, and alert on restarts, readiness failures, `ognivar_queue_diagnostics_available == 0`, queue age/depth, expired leases, dead deliveries, database capacity and backup failures. Application metrics do not replace external monitoring, alert routing, backups or infrastructure-level observability. |
| Browser protections | No first-party browser frontend or cookie-based session is shipped. Public status data is a JSON read model; authenticated API access uses explicit bearer/API-key credentials. | Any separately hosted client must implement HTTPS, CSP, session storage/cookie, CSRF and output-escaping controls independently. |

## Findings from the repository review

1. **Rate limiting is layered.** The application applies shared PostgreSQL-backed fixed-window limits to sensitive routes, with HMAC-pseudonymised account throttling for login, verification requests and password reset requests. A trusted edge must still enforce global and per-client limits before traffic reaches FastAPI.
2. **Bootstrap provisioning is disabled by default in production.** `OGNIVAR_BOOTSTRAP_ENABLED=false` blocks default-key issuance, organisation creation and first-owner setup even when a valid bootstrap key is supplied. Enable it only for a controlled provisioning window, then disable it again and restart the API. Development remains enabled by default.
3. **The Neon Compose API is loopback-bound by default.** The API port is published on 127.0.0.1 only, with a database-backed readiness health check and a 45-second stop grace period. A same-host reverse proxy can connect to it; a remote/container ingress needs a private network path and firewall rules rather than a public API listener.
4. **Outbound destination validation is not a firewall.** DNS pinning rejects non-public targets at the application layer, but production network policy must independently deny internal and metadata ranges. Apply the policy to every process that can initiate user-influenced outbound requests, especially the worker.
5. **No restore rehearsal is encoded in CI.** CI validates Compose, builds the runtime image, runs tests and smoke-tests imports; it does not prove that a production backup can be restored. The operator must run and record a restore drill.
6. **Browser security is client-owned.** The repository no longer ships a browser frontend or stores bearer credentials in browser storage. Any separately hosted console must choose and document its own session/cookie, CSRF, CSP and output-escaping design; the API continues to accept bearer sessions or scoped API keys.

## Required ingress controls

Put FastAPI behind a maintained reverse proxy or API gateway. The ingress must:

- Terminate modern TLS, renew certificates automatically and redirect HTTP to HTTPS.
- Set forwarded protocol, client address and host headers itself; discard untrusted incoming forwarded headers.
- Permit access to the API listener only from the ingress.
- Apply a global request limit and stricter per-client limits to expensive or sensitive routes, including routes already protected by the application limiter.
- Return HTTP 429 when a limit is exceeded and avoid logging request bodies or credentials.
- Set HSTS only after the hostname is HTTPS-only and all relevant subdomains are ready for the selected includeSubDomains policy.
- Preserve webhook request bodies exactly; signature verification depends on the raw body.
- Set request-body and request-time limits appropriate to bounded telemetry and webhook payloads.

Example Nginx policy fragment (illustrative; adapt and test in the correct http/server contexts):

    # Inside http {}. Starting values only; tune to observed legitimate traffic.
    limit_req_zone $binary_remote_addr zone=ognivar_general:10m rate=20r/s;
    limit_req_zone $binary_remote_addr zone=ognivar_login:10m rate=5r/m;
    limit_req_zone $binary_remote_addr zone=ognivar_bootstrap:10m rate=2r/m;
    limit_req_status 429;

    server {
        location = /api/v1/auth/login {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_login burst=5 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location ~ ^/api/v1/auth/(email-verification|password-reset)/ {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_login burst=5 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/auth/bootstrap-owner {
            limit_req zone=ognivar_general burst=40 nodelay;
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/bootstrap/default-key {
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location = /api/v1/organizations {
            limit_req zone=ognivar_bootstrap burst=2 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
        location / {
            limit_req zone=ognivar_general burst=40 nodelay;
            proxy_pass http://127.0.0.1:8000;
        }
    }

This fragment is not a complete virtual host: production configuration must also define TLS, upstream health, timeouts, forwarding headers and access logging. The example applies a stricter limit to the invitation-acceptance route and identity verification/recovery routes as well. IP limits alone do not prevent distributed abuse; add account/organisation controls at a gateway or dedicated rate-limit service. If multiple ingress instances are used, use shared counters rather than independent local buckets.

Do not enable proxy-header trust for arbitrary client networks. Uvicorn must trust only the actual proxy address(es); never use an unrestricted trusted-host setting on a publicly reachable listener.

## Network and workload isolation

- Keep the API and worker in private application networks. Expose only the ingress.
- Permit API egress only to the database and explicitly approved dependencies.
- Permit worker egress to the database, DNS resolver and required public HTTP/HTTPS destinations. Apply an independent deny policy for private, loopback, link-local, IPv6 unique-local, IPv4-mapped private, multicast, reserved and cloud metadata destinations.
- Enforce destination restrictions at the network layer; do not assume application DNS checks are sufficient.
- Restrict database ingress to application and migration workloads. Do not expose PostgreSQL publicly.
- Run API and worker as non-root users, use read-only filesystems where practical, drop unnecessary Linux capabilities and keep images patched.
- Keep migration credentials separate from runtime credentials. API and worker receive only the pooled application URL; the migration job alone receives the direct URL.

## Secret management and rotation

Required secrets include DATABASE_URL, DATABASE_URL_UNPOOLED for migrations only, OGNIVAR_BOOTSTRAP_KEY, OGNIVAR_BOOTSTRAP_ENABLED, OGNIVAR_WEBHOOK_SIGNING_KEY, OGNIVAR_GITHUB_INTEGRATION_KEY, OGNIVAR_IDENTITY_TOKEN_KEY and, when email delivery is enabled, OGNIVAR_EMAIL_API_KEY. Also configure the non-secret OGNIVAR_PUBLIC_ACTION_BASE_URL for identity action links.

- Generate secrets with a cryptographically secure generator; do not use example placeholders.
- Inject secrets from the deployment secret manager, not source control, image layers, command-line arguments or public build logs.
- Restrict secret read access to the smallest set of workloads and operators.
- Assign an owner and rotation procedure for every secret.
- Treat signing-key rotation as coordinated: existing derived webhook secrets depend on the configured signing key, so coordinate receiver updates and verify deliveries after rotation.
- Keep `OGNIVAR_IDENTITY_TOKEN_KEY` stable and shared between API and worker. Drain or let queued identity emails expire before rotating it, because queued deliveries derive the raw token at send time; already-issued token hashes remain redeemable. Configure a separate key rather than relying on the bootstrap key, which the Compose worker deliberately leaves blank.
- Configure `OGNIVAR_PUBLIC_ACTION_BASE_URL` as an absolute HTTPS base URL with no credentials, query string or fragment. Never accept redirect URLs from API callers; links are built only from this configured value.
- Identity email delivery requires Resend credentials plus the identity token key and public action base URL. Missing configuration leaves identity messages queued and does not block unrelated monitoring; do not claim delivery is enabled until configured and verified in the target environment.
- Rotate database credentials and revoke old credentials after confirming the new credentials work.
- Restrict bootstrap endpoints at the network edge. Keep the bootstrap secret out of the worker environment. Production defaults to `OGNIVAR_BOOTSTRAP_ENABLED=false`; enable it only during a controlled provisioning window, disable it again and restart the API after provisioning. Rotate the bootstrap secret according to deployment policy.
- Never paste production secrets into issues, pull requests, logs or chat.

## Database and migration safeguards

- Use separate least-privilege database roles for runtime and schema migration. Runtime should not own the schema or have DDL privileges unless explicitly required.
- Keep the migration URL direct (not Neon pooler) and available only to the migration job/operator.
- Take a recoverable backup or provider snapshot before every production schema migration.
- Review generated migration SQL and test upgrade/downgrade behaviour on a disposable PostgreSQL database. Do not assume every production data migration is safely reversible.
- Run migrations as a controlled, single deployment step before rolling out compatible application instances.
- Do not run destructive migrations or restore operations against production as part of an ordinary application restart.
- Define recovery point objective (RPO) and recovery time objective (RTO) before accepting customer data.

## Public launch gate

Do not mark the service production-ready until an operator has checked every item below in the target hosting environment:

- [ ] HTTPS is enforced and certificate renewal is monitored.
- [ ] Ingress is the only public network entry point; direct API listener access is blocked.
- [ ] Forwarded headers are overwritten by the trusted proxy and only trusted proxy addresses are accepted.
- [ ] Global and route-specific ingress throttles return 429 under controlled tests; application-backed limits are also verified against the shared database, including email verification and password recovery limits.
- [ ] Bootstrap routes are network-restricted, `OGNIVAR_BOOTSTRAP_ENABLED=false` is verified after provisioning, and bootstrap secrets are rotated.
- [ ] Email delivery is configured with verified sender/provider credentials, `OGNIVAR_PUBLIC_ACTION_BASE_URL` is HTTPS-only and `OGNIVAR_IDENTITY_TOKEN_KEY` is a stable dedicated secret shared by API and worker; verification and reset messages have been tested end-to-end in the target environment (provider acceptance does not prove inbox delivery).
- [ ] API and worker egress restrictions are tested against private and metadata destinations.
- [ ] Runtime and migration database credentials are separate and least-privilege.
- [ ] Production secrets are stored in a secret manager and rotation ownership is assigned.
- [ ] Automated backup/PITR retention is configured and a restore drill has succeeded.
- [ ] Logs, readiness, worker health, queue delays, delivery failures and backup failures alert an operator.
- [ ] Incident response, rollback and recovery contacts/runbooks are available.
- [ ] A final security review is completed against the actual deployed configuration.

A green GitHub Actions run validates repository checks; it does not satisfy these infrastructure gates.
