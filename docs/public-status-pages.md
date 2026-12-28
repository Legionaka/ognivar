# Public status-page API

**Status:** Backend API implemented in migration `0014_public_status_pages`.

OGNIVAR Monitor stores opt-in status-page configuration and exposes a privacy-limited anonymous JSON read model. It does not ship or serve an HTML/CSS/JavaScript status-page frontend. A separately hosted website or client can consume the public read endpoint.

## Management API

Only authenticated organisation owners and admins can manage publication. API keys and Member/Viewer sessions cannot create, update or delete pages.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/status-pages` | Create a page with a globally unique lowercase slug, branding and explicit service IDs |
| GET | `/api/v1/status-pages` | List pages in the authenticated organisation |
| PATCH | `/api/v1/status-pages/{id}` | Update branding, slug, enabled state or service selection |
| DELETE | `/api/v1/status-pages/{id}` | Delete a page |

Service selection is opt-in and validated against the current organisation on every create/update. Public reads resolve selected IDs only within the page's owning organisation. Pages are not created automatically. Slugs are globally unique and do not expose organisation IDs.

## Anonymous read model

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/public/status-pages/{slug}` | Read published status data without authentication |

The endpoint accepts an optional `window` query parameter: `24h` (default), `7d` or `30d`. The anonymous response contains only page branding, selected service names, coarse current status, last-check timestamps, aggregated uptime and lifecycle status/timestamps for incidents on selected services. Uptime uses recorded check counts over the requested window; no observations produce a null percentage. At most 50 incidents are returned, including resolved incidents from the previous 30 days.

It excludes service URLs/descriptions, check error messages and raw records, latency samples, telemetry, incident event messages/details, postmortems, SLO targets, organisation identifiers, credentials, webhook endpoints and delivery records. Paused monitoring appears as unknown. Disabled pages return 404 from the JSON read endpoint.

Logo URLs must be HTTPS and contain no embedded credentials. The API returns structured JSON only; rendering, page security headers, caching policy and browser-side content escaping belong to the separately hosted client. The backend has no `/status/{slug}` HTML route or static frontend assets.
