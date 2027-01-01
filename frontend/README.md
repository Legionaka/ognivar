# OGNIVAR frontend

The first-party frontend is a Vite single-page application aligned with the 33-screen OGNIVAR Figma design reference. It uses the FastAPI `/api/v1` contract for live organisation data; it does not ship prototype/demo records or mock fallbacks.

## Local development

```powershell
cd frontend
npm install
npm run dev
```

Set `VITE_API_BASE_URL` only when the API is hosted on a separate origin. Leave it unset for same-origin `/api/v1` requests.

## Implemented application areas

- Sign-in, MFA challenge, password reset, email verification and invitation acceptance.
- Live reliability overview, service list/detail, manual check execution and job polling.
- Incidents, acknowledgement, timeline, correlated deployments and postmortems.
- SLOs, SLI, error budget, burn-rate and alert-policy inspection.
- On-call rotations, escalation policies and role-gated notification delivery operations.
- Deployments, webhooks, notification preferences and status-page administration.
- Members/invitations, API keys, GitHub integrations, security status and audit log.
- Anonymous public status pages backed by the privacy-limited public API.

## Authentication and permissions

Bearer tokens and MFA challenge tokens remain in memory only. They are not written to local storage, session storage, cookies, URLs or logs. A browser refresh therefore requires signing in again; a secure persistent browser-session/BFF mechanism is not implemented.

The browser application deliberately does not implement owner bootstrap: that endpoint requires the server-side `X-OGNIVAR-Bootstrap-Key`, which must never be exposed in a browser bundle.

Frontend route and action visibility follows the documented Owner/Admin, Member and Viewer capability sets. This is a usability layer only: FastAPI role, scope and tenant checks remain authoritative.

## Verification

```powershell
npm test
npm run build
```

The automated frontend suite verifies API contracts, route handling, permission presentation, output escaping and public status behaviour. It is not a substitute for live-browser acceptance against a deployed API using representative accounts and real data.
