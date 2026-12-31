# Production networking and trust boundaries

**Status:** Configuration validation and local topology checks only. Target ingress, firewall, DNS/TLS, load balancer and egress policy must be configured and tested in the target environment; they are not verified by this repository.

## Trust boundaries

| Boundary | Control | Repository behavior |
|---|---|---|
| Public client → ingress proxy/LB | TLS termination, WAF/rate limits, authentication, request size/timeouts | External; API listens on loopback in Compose and must sit behind a TLS-terminating proxy. |
| Ingress proxy → API | Trusted proxy addresses and forwarded headers | `OGNIVAR_TRUSTED_PROXY_HOSTS` accepts exact IPs/CIDRs only; `*` and `/0` are rejected. Uvicorn `ProxyHeadersMiddleware` only trusts configured peers. |
| Scraper/operator → `/metrics` | Network restriction + bearer token | Source IP allowlist (`OGNIVAR_METRICS_ALLOWED_HOSTS`, exact IP/CIDR; no `*`/`/0`) and `OGNIVAR_METRICS_TOKEN` (constant-time bearer check). Missing token returns 401; invalid/forbidden client returns 403; authorized scraper returns 200. Worker metrics stay private (no public listener) and wildcard host requires a token. |
| API/worker → PostgreSQL | TLS + least-privilege credentials | Remote production URLs require `sslmode=require|verify-ca|verify-full`; Neon URLs are forced to `verify-full` with CA bundle and channel binding. Direct migration/backup URL is not given to API/worker. |
| Application → outbound targets (monitoring/webhooks/email/backup) | Egress policy/SSRF controls | Target URLs are operator-managed; production requires an egress firewall denying private/loopback/link-local/metadata/non-public destinations. Repository does not prove egress isolation. |
| Client → public action links | HTTPS and URL validation | `OGNIVAR_PUBLIC_ACTION_BASE_URL` requires HTTPS in production, no credentials/query/fragment, bounded length. |
| Operators → containers | Non-root, read-only rootfs, dropped capabilities | See [production deployment](production-deployment.md); no Docker socket, privileged mode or host networking in production Compose. |

## Forwarded headers and client identity

Do not trust arbitrary `X-Forwarded-*` headers. Configure the ingress proxy to overwrite (not append) `X-Forwarded-For`, `X-Forwarded-Proto` and `Host`, and list only the exact proxy IPs/CIDRs that connect directly to the API in `OGNIVAR_TRUSTED_PROXY_HOSTS`. Do not use wildcard or whole-address-family trust; runtime validation rejects `*` and `/0`.

Requests from an untrusted peer have forwarded headers ignored. A request whose peer is a configured trusted proxy can supply client identity through those headers, and Uvicorn's `ProxyHeadersMiddleware` rewrites the effective client address accordingly. Sensitive-route rate limiting uses that effective peer/client address after middleware processing, so a correctly configured overwriting ingress yields per-client buckets; if the ingress does not overwrite the headers or the API is reached directly, requests share the direct peer bucket. Global and per-client rate limits must therefore be enforced at the ingress/LB as well; the application limiter is a defense-in-depth control, not a substitute.

## TLS, ingress and exposure

- Put a TLS-terminating reverse proxy/LB in front of the loopback-published API port. Never bind the API to `0.0.0.0` or a public interface directly in production Compose.
- Preserve raw webhook request bodies at the proxy (signature verification depends on exact bytes) and avoid buffering/timeouts that break long-running legitimate requests.
- Use `/health` for liveness and `/ready` for readiness; keep `/ready` and `/status` protected from untrusted public callers as required by your exposure model (`/status` is sanitized diagnostics but exposes release/component metadata).
- Restrict `/metrics` to the monitoring network/source allowlist with token authentication; never publish worker metrics ports publicly.
- Keep database ports private to application/migration/backup networks. Neon/PostgreSQL TLS and least-privilege roles remain external configuration.

## Network validation checklist

1. Validate settings locally: `uv run python -m app.runtime_config --role api --environment production --json` (rejects wildcard/whole-family proxy or metrics lists, invalid public URL, insecure remote DB TLS).
2. Validate Compose topology with synthetic config: `docker compose --env-file <synthetic.env> -f docker-compose.production.yml config`; confirm API host IP is `127.0.0.1`, worker/migrate/backup have no published ports and no service uses host networking.
3. In the target environment, verify ingress TLS/HSTS/forwarded-header overwrite, source allowlists, firewall/egress denies, DB private reachability, metrics token enforcement (401/403/200) and absence of public worker ports. Record sanitized results in release evidence.
4. Treat all external network testing as **NOT VERIFIED** until performed by an authorized operator with target access. Local smoke tests with `--allow-local-http` prove only local behavior, never production ingress or firewall correctness.

## Related documents

- [Production deployment](production-deployment.md)
- [Production monitoring](production-monitoring.md)
- [Production configuration](production-configuration.md)
- [Health and readiness](health-and-readiness.md)
