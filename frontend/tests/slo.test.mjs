import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchSloOverview, fetchSloDetail, renderSloList, renderSloDetail } from '../src/slos.js';

const originalFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = originalFetch; });

test('SLO overview loads objectives per service with bearer authentication', async () => {
  const requests = [];
  globalThis.fetch = async (url, options) => {
    requests.push({ url, options });
    return new Response(JSON.stringify([{ id: 'slo-1', service_id: 'service-1', name: 'Availability', indicator_type: 'availability', target_percentage: '99.9', window_days: 30, is_enabled: true }]), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchSloOverview('token', [{ id: 'service-1', name: 'API' }]);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, '/api/v1/services/service-1/slos?limit=200');
  assert.equal(requests[0].options.headers.get('Authorization'), 'Bearer token');
  assert.equal(result[0].service_name, 'API');
  assert.match(renderSloList(result), /Availability/);
});

test('SLO detail loads SLI, error budget, burn rate and alert policy state', async () => {
  const requested = [];
  const payloads = {
    '/api/v1/services/service-1/slos/slo-1': { id: 'slo-1', service_id: 'service-1', name: 'Availability', indicator_type: 'availability', target_percentage: '99.9', window_days: 30, is_enabled: true },
    '/api/v1/services/service-1/slos/slo-1/alert-policies?limit=200': [{ id: 'policy-1', name: 'Fast burn', severity: 'critical', is_enabled: true }],
    '/api/v1/services/service-1/slos/slo-1/sli': { sli_percentage: '99.95', meets_target: true, total_checks: 100, good_checks: 99, status: 'calculated' },
    '/api/v1/services/service-1/slos/slo-1/error-budget': { budget_remaining_percentage: '80.0', consumed_bad_checks: 1 },
    '/api/v1/services/service-1/slos/slo-1/burn-rate': { windows: [{ window_seconds: 3600, total_checks: 100, error_rate_percentage: '1.0', burn_rate: '0.1', status: 'calculated' }] },
    '/api/v1/services/service-1/slos/slo-1/alert-policies/policy-1/state': { status: 'normal', short_burn_rate: '0.1', long_burn_rate: '0.2', last_evaluated_at: '2027-01-01T00:00:00Z' },
  };
  globalThis.fetch = async (url, options) => {
    requested.push(url);
    assert.equal(options.headers.get('Authorization'), 'Bearer token');
    return new Response(JSON.stringify(payloads[url]), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchSloDetail('token', 'service-1', 'slo-1');
  assert.equal(result.sli.meets_target, true);
  assert.equal(result.budget.budget_remaining_percentage, '80.0');
  assert.equal(result.states[0].state.status, 'normal');
  assert.match(renderSloDetail(result), /Availability/);
  assert.equal(requested.length, 6);
});

test('disabled SLO does not request evaluation-only endpoints', async () => {
  const requested = [];
  globalThis.fetch = async (url) => {
    requested.push(url);
    const payload = url.endsWith('/alert-policies?limit=200') ? [] : { id: 'slo-2', name: 'Latency', is_enabled: false, target_percentage: '99', window_days: 7 };
    return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const result = await fetchSloDetail('token', 'service-1', 'slo-2');
  assert.equal(result.sli, null);
  assert.equal(requested.length, 2);
  assert.match(renderSloDetail(result), /disabled/i);
});
