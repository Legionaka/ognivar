import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchOnCallCentre, retryNotificationDelivery, renderOnCallCentre } from '../src/oncall.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('on-call centre reads schedules, service escalation policies and delivery health with bearer auth', async () => {
  const calls = [];
  const payloads = {
    '/api/v1/on-call/schedules?limit=200': [{ id: 'rota-1', name: 'Primary', enabled: true, rotation_interval_seconds: 86400, members: [{ user_id: 'u1', display_name: 'Alex', position: 0 }, { user_id: 'u2', display_name: 'Sam', position: 1 }], current_on_call: { user_id: 'u1', display_name: 'Alex', position: 0, rotation_ends_at: '2027-01-02T00:00:00Z' } }],
    '/api/v1/notification-deliveries/summary': { queued: 2, delivering: 1, delivered: 8, dead: 1, cancelled: 0, total: 12 },
    '/api/v1/notification-deliveries?limit=100': [{ id: 'delivery-1', event_type: 'incident.triggered', status: 'dead', attempt_count: 4, response_status_code: 503, updated_at: '2027-01-01T00:00:00Z' }],
    '/api/v1/services/svc-1/escalation-policy': { id: 'policy-1', service_id: 'svc-1', name: 'Payments escalation', enabled: true, steps: [{ id: 'step-1', schedule_id: 'rota-1', step_number: 1, delay_seconds: 0 }] },
  };
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    const value = payloads[url];
    if (value === undefined) return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404, headers: { 'content-type': 'application/json' } });
    return new Response(JSON.stringify(value), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchOnCallCentre('token', [{ id: 'svc-1', name: 'Payments' }, { id: 'svc-2', name: 'Search' }]);
  assert.equal(result.schedules[0].current_on_call.display_name, 'Alex');
  assert.equal(result.deliverySummary.dead, 1);
  assert.equal(result.deliveries[0].status, 'dead');
  assert.equal(result.policies.length, 1);
  assert.equal(result.policies[0].service_name, 'Payments');
  assert.equal(calls.length, 5);
  for (const call of calls) assert.equal(call.options.headers.get('Authorization'), 'Bearer token');
});

test('member and viewer on-call reads skip notification endpoints they are not authorised to access', async () => {
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push(url);
    if (url.includes('/notification-deliveries')) return new Response(JSON.stringify({ detail: 'Forbidden' }), { status: 403, headers: { 'content-type': 'application/json' } });
    if (url.includes('/on-call/schedules')) return new Response('[]', { status: 200 });
    if (url.includes('/escalation-policy')) return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404, headers: { 'content-type': 'application/json' } });
    return new Response('[]', { status: 200 });
  };
  const result = await fetchOnCallCentre('token', [{ id: 'svc-1', name: 'API' }], { includeDeliveryHealth: false });
  assert.deepEqual(result.schedules, []);
  assert.equal(result.deliverySummary, null);
  assert.equal(result.deliveries.length, 0);
  assert.equal(calls.some((url) => url.includes('/notification-deliveries')), false);
  const html = renderOnCallCentre(result);
  assert.match(html, /On-call rotations/);
  assert.match(html, /Escalation policies/);
  assert.doesNotMatch(html, /Notification delivery/);
  assert.doesNotMatch(html, /Dead deliveries/);
});

test('dead notification delivery retry uses the existing management endpoint', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({ id: 'delivery-2', status: 'queued' }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await retryNotificationDelivery('token', 'delivery-2');
  assert.equal(result.status, 'queued');
  assert.equal(captured.url, '/api/v1/notification-deliveries/delivery-2/retry');
  assert.equal(captured.options.method, 'POST');
  assert.equal(captured.options.headers.get('Authorization'), 'Bearer token');
});

test('on-call dashboard renders live responders, escalation steps and retry for dead deliveries', () => {
  const html = renderOnCallCentre({
    schedules: [{ id: 'rota', name: 'Primary', enabled: true, rotation_interval_seconds: 86400, members: [{ display_name: 'Alex', position: 0 }, { display_name: 'Sam', position: 1 }], current_on_call: { display_name: 'Alex', position: 0, rotation_ends_at: '2027-01-02T00:00:00Z' } }],
    policies: [{ id: 'policy', name: 'Payments escalation', service_name: 'Payments', enabled: true, steps: [{ step_number: 1, delay_seconds: 0, schedule_id: 'rota' }] }],
    deliverySummary: { queued: 2, delivering: 1, dead: 1 },
    deliveries: [{ id: 'delivery-1', event_type: 'incident.triggered', status: 'dead', attempt_count: 4, response_status_code: 503, updated_at: '2027-01-01T00:00:00Z' }],
  }, '', '', true);
  assert.match(html, /Alex/);
  assert.match(html, /Sam/);
  assert.match(html, /Payments escalation/);
  assert.match(html, /Level 1/);
  assert.match(html, /Retry/);
  assert.match(html, /503/);
});

test('notification retry control is hidden when the user cannot manage notifications', () => {
  const html = renderOnCallCentre({
    schedules: [], policies: [], deliverySummary: {}, deliveries: [
      { id: 'delivery-1', event_type: 'incident.triggered', status: 'dead', attempt_count: 4, updated_at: '2027-01-01T00:00:00Z' },
    ],
  });
  assert.doesNotMatch(html, /data-action="retry-delivery"/);
});
