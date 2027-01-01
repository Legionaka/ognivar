import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchWorkspaceData } from '../src/workspace.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('workspace loads only live authenticated API resources', async () => {
  const requests = [];
  const payloads = {
    '/api/v1/auth/me': { user: { email: 'owner@example.com' }, organization: { name: 'Acme' }, role: 'Owner' },
    '/api/v1/reliability/overview': {
      generated_at: '2027-01-01T00:00:00Z',
      services: { total: 2, enabled: 2, disabled: 0, up: 1, down: 1, unknown: 0 },
      incidents: { open: 1, acknowledged: 0, active_total: 1, resolved_last_7_days: 0 },
      slos: { total: 0, enabled: 0, disabled: 0, meeting_target: 0, breaching_target: 0, insufficient_data: 0 },
      slo_alerts: { firing: 0, warning: 0, critical: 0 }, active_incidents: [],
    },
    '/api/v1/services?limit=100': [{ id: 'service-id', name: 'API', current_status: 'up' }],
    '/api/v1/incidents?limit=100': [{ id: 'incident-id', service_id: 'service-id', status: 'open' }],
  };
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return new Response(JSON.stringify(payloads[url]), { status: 200, headers: { 'content-type': 'application/json' } });
  };

  const data = await fetchWorkspaceData('bearer-token');
  assert.equal(requests.length, 4);
  assert.deepEqual(requests.map((request) => request.url).sort(), Object.keys(payloads).sort());
  for (const request of requests) assert.equal(request.options.headers.get('Authorization'), 'Bearer bearer-token');
  assert.equal(data.identity.organization.name, 'Acme');
  assert.equal(data.overview.services.total, 2);
  assert.equal(data.services[0].current_status, 'up');
  assert.equal(data.incidents[0].service_id, 'service-id');
});

test('workspace rejects API failures rather than substituting demo data', async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ detail: 'Forbidden' }), {
    status: 403, headers: { 'content-type': 'application/json' },
  });
  await assert.rejects(() => fetchWorkspaceData('bearer-token'), /Forbidden|permission/);
});
