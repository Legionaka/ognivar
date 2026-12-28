# Incident postmortems — data model and API contract

**Status:** Implemented backend contract.  
**Schema:** Alembic revision `0008_incident_postmortems` (after `0007_github_deployments`).

This document records the implemented postmortem API and data model. It does not define browser-cookie authentication or production deployment. Telemetry, SLO analytics and public status-page APIs are separate implemented backend domains documented in their own files.

## 1. Scope and lifecycle

A postmortem is an organisation-owned written review of one resolved incident.

- An incident may have at most one postmortem.
- A postmortem may be created only after its incident is resolved.
- It starts as a draft and can be edited until published.
- Publishing is a one-way transition. Published narrative fields cannot be edited or unpublished in this release.
- Corrective-action items remain manageable after publication so teams can track follow-up work.
- Postmortems and action items cannot be hard-deleted through the API. Action items can be marked cancelled.
- A new incident created after a later outage receives its own postmortem; a previous postmortem is never re-used.

## 2. Data model

### 2.1 `incident_postmortems`

One row per incident.

| Column | Type / constraint | Meaning |
|---|---|---|
| `id` | UUID stored as `String(36)`, primary key | Postmortem ID |
| `organization_id` | FK `organizations.id`, not null | Tenant owner |
| `incident_id` | FK `incidents.id`, not null, unique | One postmortem per incident |
| `title` | `String(160)`, not null | Short postmortem title |
| `summary` | `Text`, nullable while draft | What happened |
| `impact` | `Text`, nullable while draft | Customer / operational impact |
| `root_cause` | `Text`, nullable while draft | Primary cause |
| `contributing_factors` | `Text`, nullable while draft | Contributing conditions |
| `detection` | `Text`, nullable while draft | How the incident was detected |
| `resolution` | `Text`, nullable while draft | How service was restored |
| `lessons_learned` | `Text`, nullable while draft | Lessons and prevention |
| `status` | `String(16)`, check: `draft` / `published` | Publication lifecycle |
| `created_by_user_id` | FK `users.id`, nullable, `SET NULL` | User author where available |
| `updated_by_user_id` | FK `users.id`, nullable, `SET NULL` | Last editor where available |
| `published_by_user_id` | FK `users.id`, nullable, `SET NULL` | Publisher where available |
| `published_at` | timezone-aware datetime, nullable | Publication time |
| `created_at` | timezone-aware datetime, not null | Creation time |
| `updated_at` | timezone-aware datetime, not null | Last update time |

Indexes:
- Unique constraint on `incident_id`.
- Index on `(organization_id, status, created_at)`.

Application invariants:
- Creation loads the incident scoped by the caller's `organization_id`; an incident in another tenant is returned as 404.
- Creation rejects incidents that are not resolved with 409.
- A concurrent second creation is translated from the unique-constraint conflict into 409.
- Reads and writes always scope the postmortem by `organization_id`, not just by its ID.
- A supplied `service_id` filter is validated within the caller's organisation; a foreign or missing service returns 404.

### 2.2 `postmortem_actions`

Corrective actions belong to a postmortem and the same organisation.

| Column | Type / constraint | Meaning |
|---|---|---|
| `id` | UUID stored as `String(36)`, primary key | Action ID |
| `organization_id` | FK `organizations.id`, not null | Tenant owner |
| `postmortem_id` | FK `incident_postmortems.id`, not null, cascade delete | Parent postmortem |
| `title` | `String(160)`, not null | Action summary |
| `description` | `Text`, nullable | Implementation detail |
| `assignee_user_id` | FK `users.id`, nullable, `SET NULL` | Assigned organisation member |
| `due_at` | timezone-aware datetime, nullable | Optional due date |
| `status` | `String(16)`, check: `open`, `in_progress`, `completed`, `cancelled` | Current progress |
| `completed_at` | timezone-aware datetime, nullable | Set by the API on completion |
| `completed_by_user_id` | FK `users.id`, nullable, `SET NULL` | Completer where available |
| `created_by_user_id` | FK `users.id`, nullable, `SET NULL` | Creator where available |
| `updated_by_user_id` | FK `users.id`, nullable, `SET NULL` | Last editor where available |
| `created_at` | timezone-aware datetime, not null | Creation time |
| `updated_at` | timezone-aware datetime, not null | Last update time |

Indexes:
- Index on `(organization_id, postmortem_id, status)`.
- Index on `(organization_id, due_at)`.

Application invariants:
- The parent postmortem must belong to the caller's organisation.
- A non-null assignee must have an active membership in that same organisation. A user from another organisation is not assignable.
- The API, not the client, controls `completed_at` and `completed_by_user_id`. Entering `completed` sets both; moving away from `completed` clears both.
- Actions may be added, assigned, updated, completed, reopened, or cancelled after the parent postmortem is published. No hard-delete endpoint is provided.
- Every action query scopes both the action and parent by organisation.

### 2.3 Audit

Reuse the existing organisation-scoped `audit_events` table. Record:

- `postmortem.created`
- `postmortem.updated`
- `postmortem.published`
- `postmortem.action_created`
- `postmortem.action_updated`

Audit details contain identifiers, status transitions, and changed field names. Do not copy full narrative text, passwords, tokens, or other secrets into audit details. Use the existing `record_audit_event` helper so user and API-key actors are attributed consistently.

Corrective-action status updates record both the previous and resulting status. All postmortem and action write schemas reject unknown fields, including attempts to supply server-managed lifecycle, tenant, or completion metadata.

## 3. API contract

Base path: `/api/v1`.

Use the existing authentication and permission model:
- Read operations require `monitor:read`.
- Create, edit, publish, and action-management operations require `monitor:write`.
- This preserves existing Owner/Admin/Member/Viewer behaviour and existing scoped API-key behaviour. Viewer credentials can read but cannot mutate.
- Never trust an organisation ID supplied in the request body; tenant identity always comes from the authenticated principal.

### 3.1 Postmortems

| Method | Path | Purpose | Success |
|---|---|---|---|
| POST | `/incidents/{incident_id}/postmortem` | Create a draft for a resolved incident | 201 |
| GET | `/incidents/{incident_id}/postmortem` | Get the incident's postmortem | 200 |
| GET | `/postmortems` | List organisation postmortems | 200 |
| GET | `/postmortems/{postmortem_id}` | Get postmortem, incident summary, and actions | 200 |
| PATCH | `/postmortems/{postmortem_id}` | Update a draft narrative | 200 |
| POST | `/postmortems/{postmortem_id}/publish` | Publish a complete draft | 200 |

List query parameters:
- `status`: optional `draft` or `published`.
- `service_id`: optional filter, validated through the organisation-scoped incident.
- `limit`: default 50, range 1–200.
- Default ordering: newest `created_at` first, then ID for stable ordering.

Creation body:
- `title` (required, 1–160 characters).
- Any narrative fields may be supplied at creation and remain optional while draft.

Draft update body:
- Any subset of `title`, `summary`, `impact`, `root_cause`, `contributing_factors`, `detection`, `resolution`, `lessons_learned`.
- Unknown fields are rejected.
- Narrative fields are bounded to 20,000 characters each.
- Only drafts can be updated. Updating a published narrative returns 409.
- The API controls status and publication metadata; clients cannot set these through create or patch.

Publish requirements:
- `title`, `summary`, `impact`, `root_cause`, `detection`, and `resolution` must be non-blank.
- `contributing_factors` and `lessons_learned` are optional.
- Corrective actions are encouraged but not required to publish.
- Repeated publication returns the already-published representation without creating duplicate audit events, or returns 409. Choose one consistent idempotency behaviour in implementation; preferred behaviour is idempotent 200 with no duplicate event.

### 3.2 Corrective actions

| Method | Path | Purpose | Success |
|---|---|---|---|
| POST | `/postmortems/{postmortem_id}/actions` | Create an action | 201 |
| PATCH | `/postmortems/{postmortem_id}/actions/{action_id}` | Update title, description, assignee, due date, or status | 200 |

- Action title: required, 1–160 characters.
- Description: optional, maximum 10,000 characters.
- Due date: optional timezone-aware datetime; normalize to UTC.
- Assignee: optional user ID or null to unassign; must be an active member of the same organisation.
- Status: `open`, `in_progress`, `completed`, or `cancelled`.
- Completion timestamps and actor IDs are server-managed.
- Action updates remain allowed after publication.

### 3.3 Response shapes

`PostmortemOut` includes:
- postmortem fields and lifecycle timestamps,
- `organization_id`, `incident_id`,
- `created_by_user_id`, `updated_by_user_id`, and `published_by_user_id`.

`PostmortemDetailOut` additionally includes:
- compact incident context (`service_id`, incident status and incident start/resolution times),
- ordered action items.

`PostmortemActionOut` includes:
- all action fields,
- server-managed completion metadata,
- actor IDs and timestamps.

Do not include secret-bearing or unrelated user fields. If the API later adds display names for authors/assignees, return only display name and email fields already intended for organisation-member views.

## 4. Error semantics

| Condition | HTTP |
|---|---:|
| Incident/postmortem/action not found in caller's organisation | 404 |
| Incident is not resolved at creation | 409 |
| Postmortem already exists for incident | 409 |
| Attempt to edit a published narrative | 409 |
| Invalid lifecycle or status value / invalid field length | 422 |
| Service filter is missing or belongs to another organisation | 404 |
| Assignee is not an active member of caller's organisation | 404 |
| Missing permission | 403 |
| Missing or invalid authentication | Existing authentication response |

Do not reveal whether a foreign-tenant incident, postmortem, action, or assignee exists.

## 5. Migration and implementation

- Create Alembic revision `0008_incident_postmortems` with `down_revision = "0007_github_deployments"`.
- Add the two tables, checks, foreign keys, unique constraint, and indexes described above.
- Preserve PostgreSQL and SQLite test compatibility using the existing model/migration conventions.
- Do not run migrations against Neon or production.
- Verify online upgrade/downgrade, PostgreSQL offline SQL generation, and isolated Docker Compose PostgreSQL 17.
- Update `docs/architecture.md` and `README.md` only after the implementation is complete.

## 6. Required tests

### API and tenant isolation
- Create a draft for a resolved incident.
- Reject creation for open and acknowledged incidents.
- Enforce one postmortem per incident, including concurrent duplicate creation handling.
- List and retrieve postmortems within the caller's organisation only.
- Return 404 for foreign-tenant incident, postmortem, action, and assignee IDs.
- Verify read-only credentials cannot mutate and write credentials can.

### Lifecycle and validation
- Save incomplete drafts and update only supplied fields.
- Publish only when required narrative fields are complete and non-blank.
- Published narrative cannot be changed or unpublished.
- Repeated publish follows the chosen idempotent behaviour without duplicate audit events.
- Action creation and updates work before and after publication.
- Completion metadata is set/cleared by the API as status changes.
- Assignee membership and timezone-aware due dates are validated.
- Cancelled actions remain in history.

### Audit and database
- Audit events are written once for each successful mutation and not written for rejected requests.
- Audit details identify changed fields and actors but do not duplicate narrative content.
- Database uniqueness, foreign keys, check constraints, and indexes are verified.
- PostgreSQL 17 migration upgrade, downgrade, and offline SQL generation pass.

## 7. Explicitly out of scope

- Browser cookie sessions, CSRF gateway and a first-party frontend; browser integration is external-client scope.
- Email notifications or assignment notifications.
- Rich-text editor, file attachments, and external evidence uploads.
- Multiple postmortems per incident or postmortem version history.
- Hard deletion or unpublishing.
- Telemetry ingestion, SLOs, public status pages, and deployment correlation.
- Production migrations or deployment.
