# Service Level Objectives and indicators

## SLO configuration

The service_level_objectives table stores tenant-owned SLO configuration against an existing monitored service. Objective names are unique within an organisation/service pair. Targets are exact decimals greater than 0 and less than 100; rolling windows are 7, 30 or 90 days.

Availability objectives have no latency threshold. Latency objectives require a positive integer latency_threshold_ms. An update that changes either the indicator type or latency threshold must provide both fields together; empty update objects are rejected.

## Probe-based SLI calculation

The first SLI engine calculates directly from historical service_checks rows. It does not create scheduled aggregates, cached rollups or new database tables.

For an objective's rolling window, only recorded probes are observations. The window includes checks at its start and calculation time. Missed or unscheduled probes are not synthesized as failures.

- **Availability:** up checks divided by all recorded checks, multiplied by 100. A successful check remains available for this indicator even if its latency value is absent.
- **Latency:** up checks with a finite, non-negative latency_ms at or below the configured threshold, divided by all recorded checks, multiplied by 100. Failed checks and checks with missing or unusable latency count as bad observations.
- **Insufficient data:** a window with no recorded checks returns status=insufficient_data, with no percentage and no target result. It must never be represented as 100% reliability.

Calculated percentages are rounded to five decimal places using decimal arithmetic before comparison with the objective's exact-decimal target. This is a probe-based indicator, not end-user request availability or a latency percentile. Histogram/percentile semantics, error budgets, burn rates, scheduled evaluation, reporting endpoints and dashboards remain separate future work.

The calculation module is an internal service layer in this milestone. Tenant-scoped SLO management and reporting endpoints are not introduced here.

## Permissions

The permission names reserved for SLO operations are slos:read and slos:write. Owner, Admin and Member sessions have both; Viewer sessions have read-only access. API keys require explicitly assigned scopes.
