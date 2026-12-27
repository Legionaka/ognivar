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

Calculated percentages are rounded to five decimal places using decimal arithmetic before comparison with the objective's exact-decimal target. This is a probe-based indicator, not end-user request availability or a latency percentile. Histogram/percentile semantics, burn rates, scheduled evaluation, dashboards and public status pages remain separate future work.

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
