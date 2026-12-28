# Service Level Objectives and indicators

## SLO configuration

The `service_level_objectives` table stores tenant-owned SLO configuration against an existing monitored service. Objective names are unique within an organisation/service pair. Targets are exact decimals greater than 0 and less than 100; rolling windows are 7, 30 or 90 days.

Availability objectives have no latency threshold. Latency objectives require a positive integer `latency_threshold_ms`. An update that changes either the indicator type or latency threshold must provide both fields together; empty update objects are rejected.

## Management API

All routes require an organisation credential and enforce the dedicated `slos:read` or `slos:write` permission. Owner, Admin and Member sessions have both permissions; Viewer sessions have read-only access. API keys must carry the corresponding explicit scope.

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| POST | `/api/v1/services/{service_id}/slos` | `slos:write` | Create an objective |
| GET | `/api/v1/services/{service_id}/slos` | `slos:read` | List objectives for a service |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}` | `slos:read` | Retrieve one objective |
| PATCH | `/api/v1/services/{service_id}/slos/{slo_id}` | `slos:write` | Update an objective |
| DELETE | `/api/v1/services/{service_id}/slos/{slo_id}` | `slos:write` | Delete an objective |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/sli` | `slos:read` | Calculate its current SLI |

The service and objective are both resolved inside the authenticated organisation. Cross-tenant or mismatched service/objective identifiers return 404. Duplicate objective names within a service return 409. Creation, updates and deletion create organisation-scoped audit events. Disabled objectives cannot be evaluated and return 409 from the SLI route.

## Probe-based SLI calculation

The SLI route calculates directly from historical `service_checks` rows on demand. It does not create scheduled aggregates, cached rollups or new database tables.

For an objective's rolling window, only recorded probes are observations. The window includes checks at its start and calculation time. Missed or unscheduled probes are not synthesized as failures.

- **Availability:** `up` checks divided by all recorded checks, multiplied by 100. A successful check remains available for this indicator even if its latency value is absent.
- **Latency:** `up` checks with a finite, non-negative `latency_ms` at or below the configured threshold, divided by all recorded checks, multiplied by 100. Failed checks and checks with missing or unusable latency count as bad observations.
- **Insufficient data:** a window with no recorded checks returns `status=insufficient_data`, with no percentage and no target result. It must never be represented as 100% reliability.

Calculated percentages are rounded to five decimal places using decimal arithmetic before comparison with the objective's exact-decimal target. This is a probe-based indicator, not end-user request availability or a latency percentile. Histogram/percentile and request-based SLI semantics remain outside this probe-based engine. Scheduled alert evaluation and public status-page JSON APIs are implemented separately; this repository intentionally ships no browser dashboard.

The SLI endpoint returns the calculation timestamp/window, total and good observation counts, calculated percentage, configured target, status and whether the target is met. Results are calculated on demand and are not persisted.

## Error-budget calculation

The internal `app.error_budget.calculate_error_budget` function derives an error budget from the same rolling observations and window used by the SLI engine. It is an on-demand calculation: it adds no database tables, scheduled aggregates, cache or API route.

For a calculated window:

- **Allowed bad observations:** `total_checks × (100 - target_percentage) / 100`.
- **Consumed budget:** the count of observations that did not qualify as good for the objective's indicator type.
- **Remaining budget:** allowed bad observations minus consumed bad observations.
- **Budget remaining percentage:** remaining budget divided by allowed bad observations, multiplied by 100.

The allowance can be fractional because the configured SLO target is an exact decimal percentage. Decimal arithmetic is used throughout. Remaining budget is deliberately not clamped at zero: a negative value and a percentage below zero show how far the objective has exceeded its allowance. Values above 100% are not expected from the current probe-count model.

An empty window returns `status=insufficient_data` and null allowance/remaining-budget values. It is never interpreted as a fresh or fully available budget. The calculation inherits the SLI engine's probe-based semantics: recorded checks are observations, missed probes are not synthesized, and latency objectives count failed or unusable-latency checks as bad. The output is not a request-based error budget and does not imply a latency percentile.


## Burn-rate calculation

The internal `app.burn_rate.calculate_burn_rate` function evaluates the objective's observed error rate against its allowed error rate over multiple independent rolling windows. It is an on-demand calculation over `service_checks`; it creates no aggregates, scheduled jobs, cache, database migration or API route.

For each evaluation window:

- **Observed error rate:** bad recorded probes divided by all recorded probes, multiplied by 100.
- **Allowed error rate:** `100 - target_percentage`.
- **Burn rate:** observed error rate divided by allowed error rate. A value of `1` consumes budget at the sustainable average rate; values above `1` consume it faster, and `0` means no bad observations in that window.

The default windows are 1 hour, 6 hours, 24 hours and 3 days. Callers may supply their own unique positive `timedelta` windows, provided none exceeds the SLO's configured 7-, 30- or 90-day objective window. Each window is evaluated independently against the same target and calculation timestamp. The implementation uses one bounded aggregate query spanning the longest requested window rather than loading individual check rows.

Only recorded probes are observations, preserving the SLI engine's availability and latency classification. Missing probes are not synthesized as failures. A window without observations returns `status=insufficient_data` and a null error rate and burn rate. A zero allowed error rate (a 100% target, which persisted SLO constraints currently prohibit) returns `status=zero_budget`; the observed error rate remains available, but no finite burn-rate ratio is fabricated. An exhausted *remaining* error budget does not itself make the burn-rate denominator zero: burn rate is based on the SLO's allowed error rate, not its remaining balance.

Error-rate percentages and burn-rate ratios use Decimal arithmetic and are rounded to five decimal places. These are probe-based rates, not request-based error rates. This calculation stage does not define alert thresholds, policy evaluation, notification delivery or scheduled evaluation.

## SLO alert policy management API

The `slo_alert_policies` table stores tenant-safe, per-objective burn-rate policy configuration. A policy identifies its organisation, service and SLO, has a unique name within that SLO, and records a `warning` or `critical` severity. It stores independent short- and long-window durations in seconds and their corresponding positive burn-rate thresholds, plus an enabled flag and UTC creation/update timestamps.

The short window must be positive and shorter than the long window. The long window is capped at 90 days and the API additionally ensures it does not exceed the owning SLO's configured window. Both thresholds use exact `Numeric(9, 4)` values and API requests must supply JSON numbers rather than numeric strings.

A composite foreign key ties `(slo_id, organization_id, service_id)` to the owning SLO's identity. The database therefore rejects policies that pair an SLO with a different tenant or service, and deleting an SLO cascades to its policies. Policy names are unique per SLO, and a tenant/service/SLO/enabled index supports evaluation queries.

All routes reuse the existing `slos:read` and `slos:write` scopes. Owner/Admin/Member sessions have both permissions; Viewer sessions have read-only access. API keys must carry the corresponding explicit scope. Each request resolves the service, SLO and policy inside the authenticated organisation; mismatched or cross-tenant identifiers return 404. Duplicate names return 409. Create, update and delete write organisation-scoped audit events.

| Method | Endpoint | Permission | Purpose |
|---|---|---|---|
| POST | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies` | `slos:write` | Create a policy |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies` | `slos:read` | List policies (default 50, maximum 200) |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}` | `slos:read` | Retrieve one policy |
| PATCH | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}` | `slos:write` | Update a policy |
| DELETE | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}` | `slos:write` | Delete a policy |

Policy create and update validate the effective short/long window pair and ensure the long window fits inside the SLO period. SLO updates that would shrink the objective window below an attached policy's long window return 409. Policy writes and SLO window changes lock the owning SLO row so concurrent requests cannot bypass this cross-table invariant.

Policy configuration is complemented by scheduled worker evaluation, durable alert-state/transition history and SLO webhook delivery, described in the following sections.


## Scheduled SLO alert evaluation and lifecycle state

The worker evaluates enabled SLO alert policies on a 60-second interval. The first evaluation is due immediately. Each policy has one persisted alert-state row that tracks its latest short- and long-window burn rates, observation counts, evaluation timestamps and current state. A due policy is claimed by locking its policy row with `FOR UPDATE SKIP LOCKED`; concurrent worker processes therefore cannot evaluate and transition the same policy simultaneously.

A policy fires only when **both** measured windows are valid and each burn rate is greater than or equal to its configured threshold. A firing alert resolves only when both windows have valid observations and the paired threshold condition is no longer met. This avoids flapping on a single window and avoids resolving an active alert merely because a short window has no observations. Insufficient-data and zero-budget windows do not create firing transitions and do not clear an existing firing state.

Every transition is written to `slo_alert_events` with a monotonically increasing per-policy transition number, a timestamp and the threshold/measurement snapshot (or an explicit disable reason). The unique state/transition constraint prevents duplicate history entries. Repeated evaluations while an alert remains firing update measurements but do not create additional firing events. Disabling a policy or its SLO resolves an active state with a recorded reason. Deleting a policy cascades to its state and transition history.

This implementation persists alert lifecycle state and transition history inside the worker. Tenant-scoped read APIs expose state/events, and transitions enqueue signed SLO webhook deliveries through the durable outbox. Incident webhook delivery remains unchanged.


## SLO alert state and transition read API

The evaluator's current state and append-only transition history are available through tenant-scoped read-only routes under the owning service, SLO and alert policy. Both endpoints require the existing `slos:read` permission; API keys containing only `slos:write` cannot read the state or history.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}/state` | Retrieve the latest evaluator state and measurements |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/alert-policies/{policy_id}/events` | Retrieve firing/resolution transitions |

The state endpoint returns 404 until the worker has evaluated the policy for the first time. The events endpoint returns an empty page before any transition exists. Event pages are ordered newest-first and support `limit` (default 50, maximum 200) and `offset` (default 0) parameters. The response includes the total event count and the requested page bounds.

Both routes resolve the service, SLO and alert policy within the authenticated organisation before querying state or events. State and event rows are reached through the policy's foreign-key relationship, preventing cross-tenant identifiers from exposing another organisation's alert lifecycle.



## Error-budget and burn-rate reporting API

Both calculations are available on demand through tenant-scoped, read-only routes. They use the same recorded-probe window and classification rules as the SLI endpoint; no scheduled aggregates, cache or persistence are introduced.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/error-budget` | Calculate allowed, consumed and remaining bad observations |
| GET | `/api/v1/services/{service_id}/slos/{slo_id}/burn-rate` | Calculate observed error rate and burn rate across default windows |

Both endpoints require `slos:read`, return 404 for cross-tenant or mismatched service/objective identifiers, and return 409 when the objective is disabled. Insufficient-data windows retain null measurements rather than being represented as healthy. Error-budget values may be negative when the objective has exceeded its allowance.

The burn-rate response includes four independent rolling windows: 1 hour, 6 hours, 24 hours and 3 days. Each window reports its duration in seconds, observation counts, observed and allowed error rates, burn-rate ratio and calculation status. These are probe-based measurements, not request-based SLOs or latency percentiles.


## SLO webhook delivery history

`GET /api/v1/slo-notification-deliveries` requires `notifications:read` and returns
only the authenticated organisation's SLO alert webhook outbox records. Incident
deliveries are excluded. Optional filters: `status` (queued, delivering, delivered,
dead or cancelled), `event_type` (slo.alert.firing or slo.alert.resolved), and
`endpoint_id`. Pagination uses `limit` (1–200, default 50) and `offset` (default 0);
the response includes items, total, limit and offset. Results are ordered by
creation time and delivery ID, descending. Offset pages may shift when new records
arrive. List records expose status, attempt counts, timestamps, response status and
the existing sanitized error field, but not webhook payloads or signing secrets.
The existing tenant-scoped notification delivery detail and manual retry routes
remain unchanged. This is outbox history, not an immutable per-attempt audit log.


## SLO webhook delivery analytics

`GET /api/v1/slo-notification-deliveries/analytics` requires `notifications:read`.
It returns current outbox status counts for SLO alert deliveries in the authenticated
organisation, excluding incident deliveries. Optional filters: `event_type`
(`slo.alert.firing` or `slo.alert.resolved`) and `endpoint_id`.

The response includes total, queued, delivering, delivered, dead, cancelled and terminal
counts. Terminal means currently delivered or dead; success rate is delivered divided
by terminal, expressed as a percentage rounded to two decimal places. It is null when
no terminal deliveries exist. Cancelled and in-flight records are excluded from the
denominator. Manual retries can change the current status, so this is not an immutable
historical success rate. Retried deliveries have more than one recorded attempt;
extra attempts sum attempts beyond the first, and manual retries sum the outbox retry
counter. Empty or unmatched filters return zero counts and a null rate. No time-window
filter or per-attempt audit history is provided.
