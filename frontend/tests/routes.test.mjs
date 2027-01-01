import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveWorkspacePage, parseSloRoute } from '../src/workspace.js';

test('all authenticated Figma screen routes resolve to a deliberate application page', () => {
  const routes = new Map([
    ['overview', 'overview'],
    ['services', 'services'],
    ['services/new', 'services/new'],
    ['services/svc-1/settings', 'services/svc-1/settings'],
    ['services/svc-1', 'service-detail'],
    ['services/svc-1/telemetry', 'services/svc-1/telemetry'],
    ['services/svc-1/slos', 'services/svc-1/slos'],
    ['slos/slo-1', 'slo-detail'],
    ['slos/slo-1/alert-policies', 'slos/slo-1/alert-policies'],
    ['incidents', 'incidents'],
    ['incidents/inc-1', 'incident-detail'],
    ['postmortems', 'postmortems'],
    ['postmortems/new', 'postmortems/new'],
    ['postmortems/pm-1', 'postmortems/pm-1'],
    ['deployments', 'deployments'],
    ['deployments/dep-1', 'deployments/dep-1'],
    ['on-call', 'on-call'],
    ['services/svc-1/escalation', 'services/svc-1/escalation'],
    ['notifications/webhooks', 'notifications/webhooks'],
    ['notifications/deliveries', 'notifications/deliveries'],
    ['notifications/preferences', 'notifications/preferences'],
    ['status-pages', 'status-pages'],
    ['status/acme-status', 'status/acme-status'],
    ['settings/members', 'settings/members'],
    ['settings/api-keys', 'settings/api-keys'],
    ['settings/github', 'settings/github'],
    ['settings/security', 'settings/security'],
    ['settings/audit-log', 'settings/audit-log'],
  ]);
  for (const [path, expected] of routes) {
    assert.equal(resolveWorkspacePage(path), expected, path);
  }
});

test('SLO detail route supports both Figma short form and service-qualified links', () => {
  assert.deepEqual(parseSloRoute('slos/slo-1'), { serviceId: null, sloId: 'slo-1' });
  assert.deepEqual(parseSloRoute('slos/service-1/slo-1'), { serviceId: 'service-1', sloId: 'slo-1' });
  assert.equal(resolveWorkspacePage('slos/slo-1'), 'slo-detail');
  assert.equal(parseSloRoute('slos'), null);
  assert.equal(parseSloRoute('slos/slo-1/extra/segment'), null);
});

test('unknown routes fall back to overview instead of being misclassified', () => {
  assert.equal(resolveWorkspacePage('settings/not-a-page'), 'overview');
  assert.equal(resolveWorkspacePage('services/svc-1/not-a-page'), 'overview');
  assert.equal(resolveWorkspacePage('incidents/inc-1/unknown'), 'overview');
});
