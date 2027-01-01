import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchServiceDetail, requestServiceCheck, fetchCheckJob } from '../src/workspace.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('service detail loads the tenant-scoped service and its real check history', async () => {
  const calls = [];
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    const payload = url.endsWith('/checks?limit=100')
      ? [{ id: 'check-1', service_id: 'svc/1', status: 'up', status_code: 200, latency_ms: 42, error_message: null, created_at: '2027-01-01T00:00:00Z' }]
      : { id: 'svc/1', name: 'Public API', url: 'https://example.com', current_status: 'up', monitor_enabled: true };
    return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchServiceDetail('secret-token', 'svc/1');
  assert.equal(result.service.name, 'Public API');
  assert.equal(result.checks[0].status_code, 200);
  assert.deepEqual(calls.map((call) => call.url).sort(), [
    '/api/v1/services/svc%2F1',
    '/api/v1/services/svc%2F1/checks?limit=100',
  ].sort());
  for (const call of calls) assert.equal(call.options.headers.get('Authorization'), 'Bearer secret-token');
});

test('manual check requests use POST and return the queued job', async () => {
  let captured;
  globalThis.fetch = async (url, options) => {
    captured = { url, options };
    return new Response(JSON.stringify({ id: 'job-1', service_id: 'svc-1', status: 'queued', attempt_count: 0 }), {
      status: 202, headers: { 'content-type': 'application/json' },
    });
  };
  const job = await requestServiceCheck('token', 'svc-1');
  assert.equal(captured.url, '/api/v1/services/svc-1/checks');
  assert.equal(captured.options.method, 'POST');
  assert.equal(captured.options.headers.get('Authorization'), 'Bearer token');
  assert.equal(job.status, 'queued');
});

test('job polling reads the real job resource', async () => {
  let capturedUrl;
  globalThis.fetch = async (url) => {
    capturedUrl = url;
    return new Response(JSON.stringify({ id: 'job-2', status: 'completed' }), {
      status: 200, headers: { 'content-type': 'application/json' },
    });
  };
  const job = await fetchCheckJob('token', 'job-2');
  assert.equal(capturedUrl, '/api/v1/jobs/job-2');
  assert.equal(job.status, 'completed');
});
