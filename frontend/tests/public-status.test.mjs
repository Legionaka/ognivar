import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchPublicStatusPage, renderPublicStatusPage } from '../src/public-status.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('public status page uses the anonymous privacy-limited endpoint without bearer credentials', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({
      name: 'Acme Status', description: 'Service health', logo_url: null,
      generated_at: '2027-01-01T00:00:00Z', window: '7d',
      services: [{ name: 'API', status: 'up', last_checked_at: '2027-01-01T00:00:00Z', uptime_percentage: 99.9, total_checks: 100, good_checks: 99 }],
      incidents: [], updates: [],
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchPublicStatusPage('acme-status', '7d');
  assert.equal(captured.url, '/api/v1/public/status-pages/acme-status?window=7d');
  assert.equal(captured.options.headers.get('Authorization'), null);
  assert.equal(result.name, 'Acme Status');
});

test('public status renderer escapes API-provided text and displays service, incident and update sections', () => {
  const html = renderPublicStatusPage({
    name: '<img src=x onerror=alert(1)>',
    description: 'Public information',
    logo_url: null,
    generated_at: '2027-01-01T00:00:00Z',
    window: '24h',
    services: [{ name: 'API', status: 'down', last_checked_at: null, uptime_percentage: null, total_checks: 0, good_checks: 0 }],
    incidents: [{ service_name: 'API', status: 'open', started_at: '2027-01-01T00:00:00Z', resolved_at: null }],
    updates: [{ service_name: 'API', status: 'investigating', message: '<script>alert(1)</script>', published_at: '2027-01-01T00:00:00Z' }],
  });
  assert.match(html, /Service disruption/);
  assert.match(html, /Services/);
  assert.match(html, /Incidents/);
  assert.match(html, /Updates/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.doesNotMatch(html, /<script>alert/);
  assert.match(html, /&lt;script&gt;/);
});

test('an empty service list is not presented as healthy', () => {
  const html = renderPublicStatusPage({
    name: 'Empty status page', generated_at: '2027-01-01T00:00:00Z',
    window: '24h', services: [], incidents: [], updates: [],
  });
  assert.match(html, /No service data available/);
  assert.doesNotMatch(html, /All systems operational/);
});

test('public status slug and reporting window are validated before network access', async () => {
  let calls = 0;
  globalThis.fetch = async () => { calls += 1; return new Response('{}'); };
  await assert.rejects(fetchPublicStatusPage('../private'), /invalid/i);
  await assert.rejects(fetchPublicStatusPage('valid-slug', '90d'), /Unsupported/);
  assert.equal(calls, 0);
});
