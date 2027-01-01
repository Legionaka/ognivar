# Frontend acceptance audit

Baseline: `main` at merge commit `18c9f76fe83f6e263d826c816293141e6f56c35f` (PR #79), following the 33-screen consolidation in PR #78.

The Figma source contains 33 screen routes. The code layer is a visual/prototype reference and includes sample data; it is not a production data source. The application must continue to use the authenticated OGNIVAR API and must not import sample records or demo fallbacks.

## Screen-to-application route inventory

| Figma screen | Figma route | Current application handling |
|---:|---|---|
| 1 | `/sign-in` | Live authentication form |
| 2 | `/sign-in/two-factor` | Alias to the in-memory MFA challenge view |
| 3 | `/setup` | Safe setup information page; directs first-owner provisioning to the operator without exposing bootstrap credentials |
| 4 | `/forgot-password` | Live password-reset request |
| 5 | `/reset-password` | Live password-reset confirmation |
| 6 | `/verify-email` | Live email verification |
| 7 | `/accept-invitation` | Live invitation acceptance |
| 8 | `/overview` | Authenticated live reliability overview |
| 9 | `/services` | Authenticated live services list |
| 10 | `/services/new`, `/services/:id/settings` | Live service creation and authenticated service settings inspection |
| 11 | `/services/:id` | Authenticated service detail and check history |
| 12 | `/services/:id/telemetry` | Authenticated telemetry inspection |
| 13 | `/services/:id/slos` | Authenticated service SLO list |
| 14 | `/slos/:id` | SLO detail; short Figma route resolves the owning service from live SLO data |
| 15 | `/slos/:id/alert-policies` | Authenticated alert-policy inspection |
| 16 | `/incidents` | Authenticated incidents list |
| 17 | `/incidents/:id` | Authenticated incident detail and response actions |
| 18 | `/postmortems` | Authenticated postmortem list |
| 19 | `/postmortems/new`, `/postmortems/:id` | Authenticated draft creation and postmortem detail/edit/actions |
| 20 | `/deployments` | Authenticated deployments list |
| 21 | `/deployments/:id` | Authenticated deployment detail |
| 22 | `/on-call` | Authenticated on-call centre |
| 23 | `/services/:id/escalation` | Authenticated escalation-policy inspection |
| 24 | `/notifications/webhooks` | Authenticated webhook endpoint management |
| 25 | `/notifications/deliveries` | Authenticated delivery inspection/retry |
| 26 | `/notifications/preferences` | Authenticated notification preferences |
| 27 | `/status-pages` | Authenticated status-page management |
| 28 | `/status/:slug` | Standalone anonymous public status page using the privacy-limited public API |
| 29 | `/settings/members` | Authenticated members/invitations |
| 30 | `/settings/api-keys` | Authenticated API-key management |
| 31 | `/settings/github` | Authenticated GitHub integration inspection |
| 32 | `/settings/security` | Authenticated MFA/security status |
| 33 | `/settings/audit-log` | Authenticated audit-log inspection |

## Known acceptance boundaries

- Screen 3 deliberately provides operator guidance only. It must not expose the owner-bootstrap secret or call the bootstrap endpoint directly from browser code.
- Some operations screens are live API inspection views, not full CRUD editors for every backend field. The UI must not imply that an unavailable edit action exists.
- Existing frontend CI runs Node unit/contract tests and a Vite production build. It does not currently execute the Figma code layer's Playwright browser suite. Do not count prototype-only browser tests as production application coverage.

## Role acceptance matrix

| Capability | Owner | Admin | Member | Viewer |
|---|---:|---:|---:|---:|
| Read monitoring, incidents and postmortems | Yes | Yes | Yes | Yes |
| Create services, run checks and write postmortems | Yes | Yes | Yes | No |
| Read telemetry and SLOs | Yes | Yes | Yes | Yes |
| Read on-call schedules and escalation policies | Yes | Yes | Yes | Yes |
| Manage organisation members, API keys, GitHub integrations, deployments, status pages and notification delivery | Yes | Yes* | No | No |
| Manage personal notification preferences and MFA | Yes | Yes | Yes | Yes |

`*` Admin invitation choices exclude Owner/Admin roles; only an Owner can invite an Admin. Frontend gating is a usability layer. Backend role and scope checks remain authoritative.

## Changes in this audit branch

- Added compatibility for the Figma two-factor route `/sign-in/two-factor`.
- Added support for the short SLO detail route `/slos/:id`, resolving its service from authenticated live SLO data.
- Added a standalone anonymous public status page using the documented privacy-limited read model, reporting-window selection and escaped API text.
- Added route-resolution tests for the authenticated screen inventory and SLO route forms.
- Fixed authenticated navigation so hash changes preserve the mounted workspace instead of recreating it and refetching workspace data.
- Added role-aware navigation, restricted-route handling and write-control visibility for Owner, Admin, Member and Viewer accounts.
- Avoided notification-delivery requests in the on-call view for Member/Viewer accounts that have on-call read access but no notification read scope.
- Restricted Admin invitation choices to Member and Viewer, matching backend policy.

## Verification still required

- Frontend unit/contract tests and production build on this branch (Frontend CI passed on the current PR head).
- Main CI and Release Supply Chain completion for the baseline commit.
- Browser-level acceptance against a running frontend and real backend for role permissions, empty/error/forbidden states, and the major mutations.
- Browser-level verification of the anonymous public status page and the intentional server-side setup boundary.
