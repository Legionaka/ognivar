# Browser reliability dashboard

**Status:** Implemented in Milestone 6.5.

## Access and authentication

Open `/dashboard` on the same origin as the OGNIVAR API. Sign in with the existing organisation slug, email address and password. The UI uses the existing login, current-identity and logout endpoints; it does not create a separate account system.

The returned user-session bearer token is held in tab-scoped `sessionStorage` to restore a page refresh in the same tab. It is not written to `localStorage`, cookies, URLs or application logs. Signing out clears the tab session and revokes the server-side session. The existing 12-hour expiry and role-derived scopes remain authoritative. Use the dashboard on a trusted device and sign out when finished.

## Features

- Responsive dark operations console with organisation identity and role.
- Reliability overview for services, active incidents, SLO compliance and firing alerts.
- Service health breakdown and bounded active-incident preview.
- Service inventory with current state, monitor status, last check and last recorded latency.
- SLO inventory with on-demand SLI and error-budget detail for enabled objectives.
- Manual refresh and expired-session handling.

The dashboard is read-only. It uses existing tenant-scoped endpoints; no organisation identifier is accepted from the browser for data access. The API remains authoritative for tenant isolation and permissions.

## Delivery and security

The UI is dependency-free HTML, CSS and JavaScript served by FastAPI from `/dashboard` and `/dashboard/assets/*`. Static assets are included in the application package and runtime image. No separate frontend service, build chain, migration, database table or external CDN is required.

The dashboard document uses a restrictive same-origin Content Security Policy, frame protection, MIME-sniffing protection, and `Cache-Control: no-store`. Dynamic API values are escaped before insertion. API keys and bootstrap secrets are never requested or stored by the dashboard. Existing API authentication behaviour is unchanged.
