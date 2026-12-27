# Public status pages

**Status:** Implemented in Milestone 6.6.

Only authenticated organisation owners and admins can create, list, update or delete public pages. API keys and member/viewer sessions cannot manage publication.

- `POST /api/v1/status-pages`: create a page with globally unique lowercase slug, name, optional description/logo, enabled flag and explicit service IDs.
- `GET /api/v1/status-pages`: list pages in the authenticated organisation.
- `PATCH /api/v1/status-pages/{id}`: update branding, slug, enabled state or service selection.
- `DELETE /api/v1/status-pages/{id}`: delete a page.
- `GET /api/v1/public/status-pages/{slug}?window=24h|7d|30d`: anonymous public read model.
- `GET /status/{slug}`: public browser page.

Service selection is opt-in and validated against the current organisation on every create/update. Public reads resolve selected IDs only within the page's owning organisation. Pages are not created automatically. Slugs are globally unique and do not expose organisation IDs.

The anonymous response contains only page branding, selected service names, coarse current status, last-check timestamps, aggregate uptime and lifecycle status/timestamps for incidents on selected services. Uptime uses recorded check counts over 24 hours, 7 days or 30 days; no observations produce a null percentage. At most 50 incidents are returned, including resolved incidents from the previous 30 days.

It excludes service URLs/descriptions, check error messages and raw records, latency samples, telemetry, incident event messages/details, postmortems, SLO targets, organisation identifiers, credentials, webhook endpoints and delivery records. Paused monitoring appears as unknown. Disabled pages return 404 from both public routes.

Logo URLs must be HTTPS and contain no embedded credentials. The public document uses a restrictive same-origin CSP, frame protection, MIME-sniffing protection, no-referrer policy and no-store caching. Migration `0014_public_status_pages` adds page configuration only; this PR does not change any production database or deployment.
