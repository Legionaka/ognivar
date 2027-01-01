import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchIncidentDetail, acknowledgeIncident, fetchIncidentUpdates, fetchIncidentPostmortem, renderIncidentDetail } from '../src/incidents.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('incident detail and related response resources use authenticated tenant API routes', async () => {
  const calls = [];
  const payloads = {
    '/api/v1/incidents/inc-1': { id: 'inc-1', service_id: 'svc-1', status: 'open', failure_count: 3, started_at: '2027-01-01T00:00:00Z', events: [] },
    '/api/v1/incidents/inc-1/updates': [],
    '/api/v1/incidents/inc-1/postmortem': { id: 'pm-1', incident_id: 'inc-1', status: 'draft', title: 'Postmortem', actions: [] },
  };
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    return new Response(JSON.stringify(payloads[url]), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const detail = await fetchIncidentDetail('token', 'inc-1');
  const updates = await fetchIncidentUpdates('token', 'inc-1');
  const postmortem = await fetchIncidentPostmortem('token', 'inc-1');
  assert.equal(detail.id, 'inc-1');
  assert.deepEqual(updates, []);
  assert.equal(postmortem.id, 'pm-1');
  for (const call of calls) assert.equal(call.options.headers.get('Authorization'), 'Bearer token');
  assert.deepEqual(calls.map((call) => call.url).sort(), Object.keys(payloads).sort());
});

test('acknowledgement posts to the supported incident action endpoint', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({ id: 'inc-2', status: 'acknowledged' }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await acknowledgeIncident('token', 'inc-2');
  assert.equal(result.status, 'acknowledged');
  assert.equal(captured.url, '/api/v1/incidents/inc-2/acknowledge');
  assert.equal(captured.options.method, 'POST');
});

test('read-only incident viewers do not receive acknowledgement or postmortem creation controls', () => {
  const html = renderIncidentDetail({
    id: 'inc-4', service_id: 'svc', status: 'resolved', failure_count: 2,
    started_at: '2027-01-01T00:00:00Z', resolved_at: '2027-01-01T01:00:00Z',
    events: [], deployments: [],
  }, 'API', [], null, '', false);
  assert.doesNotMatch(html, /data-action="acknowledge-incident"/);
  assert.doesNotMatch(html, /data-action="create-postmortem"/);
});

test('monitor writers receive incident acknowledgement controls', () => {
  const html = renderIncidentDetail({
    id: 'inc-5', service_id: 'svc', status: 'open', failure_count: 2,
    started_at: '2027-01-01T00:00:00Z', events: [], deployments: [],
  }, 'API', [], null, '', true);
  assert.match(html, /data-action="acknowledge-incident"/);
});

test('incident response rendering escapes untrusted event content and exposes timeline and postmortem actions', () => {
  const html = renderIncidentDetail({
    id: 'inc-3', service_id: 'svc', status: 'resolved', failure_count: 2,
    started_at: '2027-01-01T00:00:00Z', resolved_at: '2027-01-01T01:00:00Z',
    events: [{ id: 'evt', event_type: 'resolved', message: '<script>alert(1)</script>', created_at: '2027-01-01T01:00:00Z' }],
    deployments: [],
  }, 'Payments API', [], null);
  assert.match(html, /Event timeline/);
  assert.match(html, /Postmortem/);
  assert.match(html, /Create draft/);
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);
});
