# OGNIVAR frontend foundation

This directory is the first repository-owned frontend foundation for the Figma
OGNIVAR Monitor interface. The existing Figma export remains the visual source
of truth; its screen modules should be brought into this package in the next
implementation step rather than replaced with a new UI.

## API contract

The client targets the FastAPI application under /api/v1 and defaults to the
same origin. VITE_API_BASE_URL may be set to an API origin when a separate
origin is intentionally configured. It must not include /api/v1.

Authentication routes implemented here are grounded in app/identity.py,
app/mfa_api.py, and app/schemas.py:

- POST /auth/login — returns either a bearer session or an MFA challenge.
- POST /auth/mfa/verify — exchanges an MFA challenge for a bearer session.
- GET /auth/me and POST /auth/logout — inspect and revoke the current session.
- POST /auth/password-reset/request and /auth/password-reset/confirm.
- POST /auth/email-verification/request and /auth/email-verification/confirm.
- POST /invitations/accept.
- MFA status, enrollment, confirmation, recovery-code regeneration and disable
  routes under /auth/mfa/....

The API client sends Authorization: Bearer ... for authenticated requests. It
does not send cookie credentials and does not store bearer tokens in browser
storage. Session state is memory-only, so a full reload requires sign-in again.
This is deliberate until a backend-supported HttpOnly session/BFF design is
available; putting bearer tokens in localStorage would expose them to any
successful same-origin script injection.

## Bootstrap owner security

POST /auth/bootstrap-owner requires the X-OGNIVAR-Bootstrap-Key header and is
guarded by server-side bootstrap configuration. The bootstrap key must never be
embedded in browser code or exposed as a VITE_ environment variable. The public
setup screen must not call this endpoint directly. A protected operator
provisioning flow or a separately designed server-side bootstrap mechanism is
required before enabling first-owner setup in the browser.

## Development checks

Run the dependency-free API/session tests from this directory with npm test.

This foundation intentionally contains no mock-data fallback. A missing or
unreachable API is an explicit error, not a reason to show sample production
records.
