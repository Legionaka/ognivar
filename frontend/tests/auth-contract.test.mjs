import test from 'node:test';
import assert from 'node:assert/strict';
import { auth } from '../src/api/auth.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('sign-in posts the backend organisation slug contract', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({
      mfa_required: true, challenge_token: 'challenge-token',
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    }), { status: 200 });
  };
  await auth.signIn({ organization_slug: 'acme', email: 'admin@example.com', password: 'password' });
  assert.equal(captured.url, '/api/v1/auth/login');
  assert.deepEqual(JSON.parse(captured.options.body), {
    organization_slug: 'acme', email: 'admin@example.com', password: 'password',
  });
});

test('MFA verification exchanges challenge token and code', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({
      token: 'session-token', expires_at: new Date(Date.now() + 60_000).toISOString(),
    }), { status: 200 });
  };
  await auth.verifyMfa({ challenge_token: 'challenge-token', code: '123456' });
  assert.equal(captured.url, '/api/v1/auth/mfa/verify');
  assert.deepEqual(JSON.parse(captured.options.body), { challenge_token: 'challenge-token', code: '123456' });
});

test('password reset uses the exact request and confirmation routes', async () => {
  const urls = [];
  globalThis.fetch = async (url) => {
    urls.push(url);
    return new Response(JSON.stringify({ detail: 'Accepted' }), { status: 202 });
  };
  await auth.requestPasswordReset('admin@example.com');
  await auth.confirmPasswordReset({ token: 'a'.repeat(24), password: 'a-strong-password' });
  assert.deepEqual(urls, ['/api/v1/auth/password-reset/request', '/api/v1/auth/password-reset/confirm']);
});

test('invitation acceptance uses the public invitation contract', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({
      token: 'session-token', expires_at: new Date(Date.now() + 60_000).toISOString(),
    }), { status: 201 });
  };
  await auth.acceptInvitation({ token: 'a'.repeat(24), password: 'a-strong-password', display_name: 'Alex' });
  assert.equal(captured.url, '/api/v1/invitations/accept');
  assert.deepEqual(JSON.parse(captured.options.body), {
    token: 'a'.repeat(24), password: 'a-strong-password', display_name: 'Alex',
  });
});
