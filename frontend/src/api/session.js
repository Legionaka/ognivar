/**
 * In-memory user-session state. Tokens are intentionally not written to
 * localStorage, sessionStorage, cookies, URLs, or logs. A full page reload
 * therefore requires a fresh sign-in until a secure HttpOnly session/BFF flow
 * is introduced by the backend.
 */
let currentSession = null;
const subscribers = new Set();

function publish() {
  for (const subscriber of subscribers) subscriber(currentSession);
}

export function getSession() {
  if (currentSession && Date.parse(currentSession.expires_at) <= Date.now()) {
    currentSession = null;
    publish();
  }
  return currentSession;
}

export function getAccessToken() {
  return getSession()?.token ?? null;
}

export function setSession(session) {
  if (!session || typeof session.token !== 'string' || !session.token || !session.expires_at) {
    throw new TypeError('A valid OGNIVAR bearer session is required.');
  }
  if (!Number.isFinite(Date.parse(session.expires_at))) {
    throw new TypeError('The session expiry must be a valid timestamp.');
  }
  currentSession = Object.freeze({ ...session });
  publish();
  return currentSession;
}

export function clearSession() {
  currentSession = null;
  publish();
}

export function subscribeSession(subscriber) {
  if (typeof subscriber !== 'function') throw new TypeError('Subscriber must be a function.');
  subscribers.add(subscriber);
  return () => subscribers.delete(subscriber);
}
