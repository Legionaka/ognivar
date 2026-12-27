# Reliability dashboard overview API

**Status:** Milestone 6.4 — implemented on the API branch.

## Endpoint

| Method | Path | Permissions | Purpose |
|---|---|---|---|
| GET | `/api/v1/reliability/overview` | `monitor:read` and `slos:read` | Read a tenant-wide reliability snapshot |

The endpoint is read-only and introduces no migration, stored aggregate, cache or scheduled job. Both permissions are required because the response combines service/incident information with SLO compliance and alert state. A credential with only one of the two scopes receives 403. Owner/Admin/Member/Viewer sessions inherit the existing role scopes.

## Response

The response contains one `generated_at` timestamp and five sections:

- `services`: total services, monitoring-enabled/disabled counts, and current `up`, `down` and `unknown` status counts. Status counts include paused services; enabled/disabled is reported separately.
- `incidents`: counts of open and acknowledged incidents, their active total, and incidents whose `resolved_at` falls within the seven days ending at `generated_at`.
- `slos`: total and enabled/disabled objective counts, plus enabled objectives meeting target, breaching target or having insufficient observations. Disabled objectives are not evaluated.
- `slo_alerts`: currently firing alert-state counts split into warning and critical severity. Disabled policies and disabled SLOs are excluded.
- `active_incidents`: at most the 10 most recently started open or acknowledged incidents, including service name, failure count and lifecycle timestamps. This is a preview, not a paginated replacement for `GET /api/v1/incidents`.

## SLO calculation semantics

Compliance uses the existing probe-based SLI rules. Only recorded `service_checks` within each objective's inclusive rolling window are observations; missed probes are not synthesized as failures. Availability counts `up` probes as good. Latency counts `up` probes with a finite, non-negative latency at or below the objective threshold as good. Percentages are rounded to five decimal places using decimal half-up rounding before target comparison. Enabled SLOs with no observations count as `insufficient_data`, never as compliant. The supported objective windows are 7, 30 and 90 days.

The implementation issues at most three grouped SLO/check queries (one per supported window), rather than one query per objective. The active-incident preview has a fixed limit of 10. All queries are filtered by the authenticated organisation; no tenant identifier is accepted from the request.

Use the existing service, incident, SLO, SLO alert-state and SLO event APIs for detailed records and their existing pagination controls. The overview is a current snapshot, not a historical dashboard or immutable reporting record.
