# Production monitoring, metrics and alerts

**Status:** Prometheus configuration, alert rules and PromQL tests are version-controlled and validated in CI with synthetic data. Live collection, alert routing, notification delivery and operator acknowledgement are external and unverified by this repository.

## Observability path

Production visibility requires every stage to work; repository validation covers only emission, rule/config syntax and PromQL test evaluation:

1. **Emission:** API and worker expose Prometheus metrics; lifecycle/readiness/schema/worker/backup gauges and counters are updated in-process.
2. **Collection:** Prometheus scrapes API and worker with bearer token from an authorized source IP. Production Compose does not embed Prometheus; provide an external/private Prometheus or agent. The local `monitoring` profile is for development/CI topology rehearsal only.
3. **Evaluation:** Prometheus loads `monitoring/alerts/ognivar-alerts.yml` and evaluates rules over scraped series. CI validates 4 rule groups and 25 rules with `promtool`, including `monitoring/tests/ognivar-alerts.test.yml`.
4. **Routing:** Alertmanager/notification routing policy is external; rule labels (`severity: critical|warning`) are inputs only.
5. **Delivery:** Email/chat/pager delivery and deduplication are external and not proven by the repository.
6. **Acknowledgement/inhibition:** On-call ownership, runbook execution, acknowledgement and incident closure are external operational controls and must be exercised separately.

## Metrics and label hygiene

Metrics must not expose secrets, credentials, tokens, raw URLs, tenant identifiers, user identities or unbounded exception text. Existing metrics use bounded labels:

- HTTP: standard method verbs, matched route templates (`unmatched` for unknown paths), status class (`2xx`/`4xx`/`5xx` etc.), bounded lifecycle state and startup outcome.
- Worker: bounded mode/outcome/category/event allowlists; bounded worker categories and backup events; no raw job payloads/errors.
- Queue/backup: bounded category/channel labels and numeric gauges; no payload content or object URLs.

When adding a metric/label, verify cardinality is bounded, no user/tenant/secret data is present, and the signal is measurable from existing scrapes before adding an alert. Do not add rules based on unexported metrics or unmeasured thresholds.

## Alert coverage and expectations

Alert rules are grouped for API, worker, queue/notification delivery, and backup operational/security failures. Each rule has a severity, measurable expression, `for` duration, summary/description and runbook annotation pointing to [operations runbook](../operations-runbook.md):

- API: target missing, high 5xx rate, p95 latency, database readiness stale/failing, lifecycle not ready, startup failure, schema incompatible.
- Worker: target missing, heartbeat stale/unhealthy, cycle failures, consecutive/persistent/category/permanent job failures, worker not ready, startup failure.
- Queue/notifications: webhook pending backlog, oldest pending age, webhook delivery failures, dead deliveries, expired leases, queue diagnostics unavailable.
- Backup: consecutive failures, stale success, retention failures, security/storage failures (see [production backups](production-backups.md)).

Alerts are conservative starting thresholds; production calibration requires real traffic and capacity data. Alert noise, missing scrapes, routing failures and delivery failures can make a healthy system appear healthy or unhealthy—validate end-to-end with owned alert routing and record evidence (sanitized) in the target environment. Never trigger production alerts from repository tests or rehearsals.

## Monitoring configuration and verification

```bash
# Local/CI Prometheus config, rules and unit tests (Docker prom/prometheus:v3.2.1)
docker run --rm --entrypoint promtool \
  -v "$PWD/monitoring:/etc/prometheus:ro" \
  -v "/path/to/metrics_token:/run/secrets/ognivar_metrics_token:ro" \
  prom/prometheus:v3.2.1 check config /etc/prometheus/prometheus.yml
docker run --rm --entrypoint promtool \
  -v "$PWD/monitoring:/etc/prometheus:ro" \
  prom/prometheus:v3.2.1 check rules /etc/prometheus/alerts/ognivar-alerts.yml
docker run --rm --entrypoint promtool \
  -v "$PWD/monitoring:/etc/prometheus:ro" \
  prom/prometheus:v3.2.1 test rules /etc/prometheus/tests/ognivar-alerts.test.yml
```

Metrics endpoint checks (use synthetic/local target; non-mutating):

```bash
uv run python -m app.smoke --base-url https://monitor.example.test --check-metrics \
  --metrics-token-env OGNIVAR_METRICS_TOKEN --expected-environment production --json
```

`/metrics` enforcement: missing bearer token returns 401, invalid token or disallowed source returns 403, authorized scraper returns 200. Worker metrics must not be publicly published; in Compose set `OGNIVAR_WORKER_METRICS_HOST=0.0.0.0` only with a configured `OGNIVAR_METRICS_TOKEN` inside a private network (CI validates this topology locally).

## Production verification checklist

- [ ] Prometheus/agent scrapes API and worker over private networking with token auth; 401/403/200 behavior verified from target clients.
- [ ] All 4 rule groups/25 rules loaded; alert expression thresholds calibrated against observed workload.
- [ ] API/worker lifecycle, readiness, schema and startup series present; queue/backup series present when features enabled.
- [ ] Alert routing to an owned destination tested with a non-production or approved drill; delivery and acknowledgement recorded.
- [ ] Dashboards/log queries do not expose secrets, tenant data, tokens or raw database URLs; logs use sanitized structured events.
- [ ] Monitoring stack version, retention, resource limits and availability are operator-managed and recorded in evidence.

All target monitoring/routing/delivery items remain **NOT VERIFIED** until completed with target access; see [production acceptance checklist](production-acceptance-checklist.md).
