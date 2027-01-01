import test from 'node:test';
import assert from 'node:assert/strict';
import { apiRequest, ApiError, API_PREFIX } from '../src/api/client.js';
import { clearSession, getAccessToken, getSession, setSession, subscribeSession } from '../src/api/session.js';
import { auth } from '../src/api/auth.js';

const originalFetch = globalThis.fetch;

test.afterEach(() => {
  globalThis.fetch = originalFetch;
  clearSession();
});

test('requests use the versioned API path and bearer header without cookies', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };

  const result = await apiRequest('/auth/me', { token: 'opaque-session-token' });
  assert.deepEqual(result, { ok: true });
  assert.equal(captured.url, API_PREFIX + '/auth/me');
  assert.equal(captured.options.headers.get('Authorization'), 'Bearer opaque-session-token');
  assert.equal('credentials' in captured.options, false);
});

test('JSON bodies are sent and 204 responses return null', async () => {
  let captured;
  globalThis.fetch = async (_url, options) => {
    captured = options;
    return new Response(null, { status: 204 });
  };
  assert.equal(await apiRequest('/auth/logout', { method: 'POST', body: {} }), null);
  assert.equal(captured.headers.get('Content-Type'), 'application/json');
  assert.equal(captured.body, '{}');
});

test('FastAPI detail errors become ApiError instances', async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ detail: 'Invalid credentials' }), { status: 401 });
  await assert.rejects(apiRequest('/auth/login', { method: 'POST', body: {} }), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 401);
    assert.equal(error.message, 'Invalid credentials');
    return true;
  });
});

test('FastAPI validation errors preserve field messages', async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({
    detail: [{ loc: ['body', 'email'], msg: 'Invalid email address', type: 'value_error' }],
  }), { status: 422 });
  await assert.rejects(apiRequest('/auth/login', { method: 'POST', body: {} }), (error) => {
    assert.equal(error.fields.email, 'Invalid email address');
    return true;
  });
});

test('session state stays in memory and notifies subscribers', () => {
  const seen = [];
  const unsubscribe = subscribeSession((session) => seen.push(session?.token ?? null));
  setSession({ token: 'session-1', expires_at: new Date(Date.now() + 60_000).toISOString() });
  assert.equal(getAccessToken(), 'session-1');
  assert.equal(getSession().token, 'session-1');
  clearSession();
  unsubscribe();
  assert.deepEqual(seen, ['session-1', null]);
});

test('expired sessions are cleared before the token is returned', () => {
  setSession({ token: 'expired', expires_at: new Date(Date.now() - 1000).toISOString() });
  assert.equal(getAccessToken(), null);
  assert.equal(getSession(), null);
});

test('sign-in stores a bearer session and MFA verification stores the completed session', async () => {
  const session = {
    token: 'auth-token', token_type: 'Bearer',
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    user: { id: 'u1' }, organization: { id: 'o1' }, role: 'owner',
  };
  globalThis.fetch = async () => new Response(JSON.stringify(session), { status: 200 });
  await auth.signIn({ organization_slug: 'acme', email: 'owner@example.com', password: 'not-a-real-password' });
  assert.equal(getAccessToken(), 'auth-token');

  clearSession();
  globalThis.fetch = async () => new Response(JSON.stringify(session), { status: 200 });
  await auth.verifyMfa({ challenge_token: 'challenge-token', code: '123456' });
  assert.equal(getAccessToken(), 'auth-token');
});

test('MFA sign-in challenge is not mistaken for an authenticated session', async () => {
  const challenge = {
    mfa_required: true, challenge_token: 'challenge-token',
    expires_at: new Date(Date.now() + 60_000).toISOString(), methods: ['totp', 'recovery_code'],
  };
  globalThis.fetch = async () => new Response(JSON.stringify(challenge), { status: 200 });
  const result = await auth.signIn({ organization_slug: 'acme', email: 'owner@example.com', password: 'not-a-real-password' });
  assert.equal(result.mfa_required, true);
  assert.equal(getAccessToken(), null);
});

test('network failures are normalized to ApiError', async () => {
  globalThis.fetch = async () => { throw new TypeError('network unavailable'); };
  await assert.rejects(apiRequest('/auth/me'), (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.status, 0);
    assert.match(error.message, /Could not reach OGNIVAR/);
    return true;
  });
});
