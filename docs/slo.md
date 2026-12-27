# Service Level Objective foundation

## Purpose

A service-level objective (SLO) is a target that describes a desired level of reliability for a service over a defined rolling window. This release adds the persistent SLO definition and its validation rules so future analytics can use a consistent, tenant-safe source of configuration.

This is a data-model foundation only. It does not yet calculate service-level indicators (SLIs), compliance, error budgets or burn rates, and it does not add objective-management API routes.

## Supported indicator types

- **Availability:** represents the intended share of eligible service observations that should meet the availability criterion. The foundation stores its type and target but does not define or calculate the underlying SLI yet. Availability objectives must have no latency threshold.
- **Latency:** represents a future objective for observations within a configured latency limit. It requires a positive integer `latency_threshold_ms`; evaluation and percentile semantics are not implemented in this release.

## Target percentage and rolling windows

`target_percentage` must be greater than 0 and less than 100. The database uses `NUMERIC(7, 5)` and the strict request schemas retain up to five decimal places, avoiding binary floating-point representation for target values. `window_days` supports exactly 7, 30 or 90 days. These values describe configuration only; no rolling-window query or calculation is implemented.

## Latency threshold rules

`latency_threshold_ms` is nullable for availability objectives and must be a positive integer for latency objectives. Schema validation rejects mismatched indicator/threshold combinations, and a database check constraint independently enforces the same relationship. An update that changes either the indicator type or latency threshold must provide both fields together; empty update objects are rejected.

## Permissions

The permission names are `slos:read` and `slos:write`.

| Credential | SLO permissions |
|---|---|
| Owner user session | Read and write |
| Admin user session | Read and write |
| Member user session | Read and write |
| Viewer user session | Read only |
| API key | Only explicitly assigned scopes |

API-key creation continues to restrict a child key to scopes held by the issuing credential. The migration adds the SLO scopes only to existing broad/full-access keys, identified by the existing broad monitor/key-management grants; narrow API-key scopes are preserved.

## Data model

The `service_level_objectives` table stores:

- `id`: repository-standard string UUID.
- `organization_id` and `service_id`: tenant and service ownership.
- `name` and optional `description`.
- `indicator_type`, exact-decimal `target_percentage`, `window_days` and optional `latency_threshold_ms`.
- `is_enabled` and UTC `created_at` / `updated_at` timestamps.

An objective's name is unique within its organisation/service pair. A composite foreign key requires the referenced service to belong to the same organisation, while cascade deletion removes objectives with their organisation or service. Constraints validate supported indicator types, target bounds, windows and latency-threshold consistency. A tenant/service/enabled index supports objective lookup. Client create/update schemas do not accept organisation or service ownership fields; ownership is expected to come from authenticated context and the selected service when management routes are added.

Migration `0010_service_level_objectives` follows `0009_telemetry_ingestion`. Its scope backfill supports the project's PostgreSQL offline SQL generation path as well as online Alembic execution.

## Out of scope for this foundation

- SLI definitions or calculations from monitor checks or telemetry.
- Availability eligibility rules, latency percentile selection, aggregation or missing-data treatment.
- Error-budget consumption, burn rates, alerting or reporting.
- SLO management/listing API endpoints or a dashboard.
- Changes to telemetry ingestion or the monitoring worker.

These features require a later analytics milestone and review of this foundation first.
