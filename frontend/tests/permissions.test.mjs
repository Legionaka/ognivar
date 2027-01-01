import test from 'node:test';
import assert from 'node:assert/strict';
import { canAccessWorkspaceRoute, hasRoleScope } from '../src/permissions.js';

test('owner and admin can access organisation management routes', () => {
  for (const role of ['owner', 'admin']) {
    for (const path of ['settings/members', 'settings/api-keys', 'settings/github',
      'settings/audit-log', 'status-pages', 'notifications/webhooks',
      'notifications/deliveries', 'deployments']) {
      assert.equal(canAccessWorkspaceRoute(path, role), true, role + ':' + path);
    }
  }
});

test('member can use permitted monitoring, telemetry, SLO and on-call read workflows', () => {
  for (const path of ['overview', 'services', 'services/new', 'services/svc-1',
    'services/svc-1/settings', 'services/svc-1/telemetry', 'services/svc-1/slos',
    'services/svc-1/escalation', 'incidents', 'incidents/inc-1', 'postmortems',
    'postmortems/new', 'slos', 'slos/slo-1', 'slos/slo-1/alert-policies',
    'on-call', 'notifications/preferences', 'settings/security']) {
    assert.equal(canAccessWorkspaceRoute(path, 'member'), true, path);
  }
});

test('viewer receives read-only routes and cannot access write or organisation administration', () => {
  for (const path of ['overview', 'services', 'services/svc-1', 'services/svc-1/telemetry',
    'services/svc-1/slos', 'services/svc-1/escalation', 'incidents', 'incidents/inc-1',
    'postmortems', 'slos', 'slos/slo-1', 'on-call', 'notifications/preferences',
    'settings/security']) {
    assert.equal(canAccessWorkspaceRoute(path, 'viewer'), true, path);
  }
  for (const path of ['services/new', 'postmortems/new', 'deployments',
    'notifications/webhooks', 'notifications/deliveries', 'status-pages',
    'settings/members', 'settings/api-keys', 'settings/github', 'settings/audit-log']) {
    assert.equal(canAccessWorkspaceRoute(path, 'viewer'), false, path);
  }
});

test('unknown roles and unknown routes are denied', () => {
  assert.equal(canAccessWorkspaceRoute('services', 'unknown'), false);
  assert.equal(canAccessWorkspaceRoute('settings/unknown', 'member'), false);
  assert.equal(canAccessWorkspaceRoute('services/svc-1/unknown', 'admin'), false);\n  assert.equal(canAccessWorkspaceRoute('incidents/incident-1/extra', 'admin'), false);\n  assert.equal(canAccessWorkspaceRoute('postmortems/pm-1/extra', 'admin'), false);\n  assert.equal(canAccessWorkspaceRoute('deployments/deploy-1/extra', 'admin'), false);
});

test('role scope map reflects the documented membership capability sets', () => {
  assert.equal(hasRoleScope('member', 'monitor:write'), true);
  assert.equal(hasRoleScope('member', 'notifications:manage'), false);
  assert.equal(hasRoleScope('viewer', 'monitor:write'), false);
  assert.equal(hasRoleScope('viewer', 'slos:read'), true);
  assert.equal(hasRoleScope('admin', 'notifications:manage'), true);
});
