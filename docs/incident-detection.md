# Incident detection thresholds and flapping protection

**Status:** Implemented in Alembic revision `0016_incident_detection_thresholds`.

## Per-service settings

Settings are accepted when creating a service with `POST /api/v1/services` and can be changed independently with `PATCH /api/v1/services/{service_id}`. All updates remain tenant-scoped and require `monitor:write`.

| Setting | Default | Allowed range | Purpose |
|---|---:|---:|---|
| `failure_threshold` | 2 | 1–10 | Consecutive failed checks required to open an incident |
| `recovery_threshold` | 2 | 1–10 | Consecutive successful checks required to resolve an active incident |
| `flapping_detection_enabled` | true | true/false | Enable recent status-transition detection |
| `flapping_window_seconds` | 600 | 60–3,600 | Look-back window used by flapping detection |
| `flapping_transition_threshold` | 4 | 2–20 | Status changes required to mark a service as flapping |

The service response also exposes `consecutive_failure_count`, `consecutive_success_count`, `is_flapping` and `flapping_since`.

## Incident state behaviour

A `down` result increments the consecutive failure count and clears the success count. An `up` result increments the success count and clears the failure count.

An incident is opened only when the failure streak reaches the configured threshold. The opening record's initial `failure_count` includes the qualifying consecutive failures. Before that threshold is met, the service's latest check status is still visible as `down`, but no incident or incident-opened notification is emitted.

When an incident is open or acknowledged, every failed check increments its failure count. A successful check does not resolve the incident until the recovery streak reaches `recovery_threshold`. Any intervening failure resets that streak. The existing one-active-incident-per-service constraint and service-row locking remain in force.

Pausing and resuming monitoring resets the consecutive streak counters, so checks separated by an intentional pause are not treated as one continuous run. Existing incident records are not automatically resolved by pausing monitoring.

## Flapping detection

After each completed check, the worker examines at most the 50 most recent service checks inside the configured look-back window and counts changes between consecutive `up`/`down` results. If the count reaches the configured transition threshold, `is_flapping` becomes true and `flapping_since` is set. It returns to false when the observed transition count falls below the threshold or detection is disabled.

A change into or out of the flapping state creates one organisation audit event (`service.flapping_started` or `service.flapping_stopped`). No event is written for every check while the state remains unchanged.

Flapping is diagnostic, not an outage-suppression mechanism. Sustained consecutive failures still open incidents while a service is marked as flapping. The failure and recovery thresholds provide the hysteresis that prevents brief up/down oscillations from repeatedly opening and resolving incidents.

## Operational notes

- Lower thresholds detect outages faster but are more sensitive to transient failures.
- Higher recovery thresholds keep incidents active until service health is consistently restored.
- Flapping thresholds should be chosen relative to the monitor interval and the expected behaviour of the endpoint.
- The flapping query uses the existing `ix_service_checks_service_created` index and a fixed maximum of 50 rows, keeping per-check work bounded.
- Threshold changes apply to subsequent checks. Existing streak counters are retained unless monitoring is paused/resumed.
