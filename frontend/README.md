# OGNIVAR frontend

The frontend is a Vite application. The current phase connects the Figma-aligned authentication experience to the FastAPI identity endpoints.

## Local development

```powershell
cd frontend
npm install
npm run dev
```

Set `VITE_API_BASE_URL` only when the API is hosted on a separate origin. Leave it unset for same-origin `/api/v1` requests.

## Authentication scope

- Organisation-slug and email/password sign-in.
- MFA challenge verification.
- Password-reset request and confirmation.
- Email-verification token confirmation.
- Invitation acceptance.
- Explicit sign-out.

Bearer tokens and MFA challenge tokens remain in memory only. They are not written to local storage, session storage, cookies, URLs, or logs. A browser refresh therefore requires signing in again until the backend provides a secure persistent browser-session/BFF mechanism.

The public browser UI deliberately does not implement owner bootstrap: that endpoint requires the server-side `X-OGNIVAR-Bootstrap-Key`, which must never be exposed in a browser bundle.

The authenticated monitoring workspace is not yet wired in this phase. After authentication succeeds, the page clearly indicates that the workspace integration is the next frontend milestone. No mock data or fake authentication fallback is used.

## Verification

```powershell
npm test
npm run build
```
