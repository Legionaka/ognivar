import test from 'node:test';
import assert from 'node:assert/strict';
import { isOperationsRoute, loadOperationsPage, renderOperationsPage } from '../src/operations.js';

test('remaining Figma operations routes are recognised', () => {
  const paths = [
    'services/new', 'services/service-1/telemetry', 'services/service-1/escalation',
    'services/service-1/settings', 'services/service-1/slos', 'slos/slo-1/alert-policies',
    'postmortems', 'postmortems/new', 'postmortems/postmortem-1', 'deployments', 'deployments/deployment-1',
    'notifications/webhooks', 'notifications/deliveries', 'notifications/preferences',
    'status-pages', 'status/acme-status', 'settings/members', 'settings/api-keys',
    'settings/github', 'settings/security', 'settings/audit-log',
  ];
  for (const path of paths) assert.equal(isOperationsRoute(path), true, path);
});

test('unknown paths are not claimed by the operations router', () => {
  assert.equal(isOperationsRoute('settings/not-a-page'), false);
  assert.equal(isOperationsRoute('services/service-1/not-a-page'), false);
});

test('add-service page is available without fabricated API data', async () => {
  const page = await loadOperationsPage('test-token', 'services/new');
  assert.equal(page.title, 'Add service');
  assert.equal(page.data.length, 0);
  assert.match(renderOperationsPage(page), /data-operation-form="service"/);
  assert.match(renderOperationsPage(page), /Create service/);
});

test('admins cannot select an Owner/Admin invitation role', async () => {
  const page = { path: 'settings/members', title: 'Members', description: 'Access', data: [], create: 'invitation' };
  const html = renderOperationsPage(page, '', 'admin');
  assert.match(html, /<option value="member">Member<\/option>/);
  assert.match(html, /<option value="viewer">Viewer<\/option>/);
  assert.doesNotMatch(html, /<option value="admin">Admin<\/option>/);
});

test('owners can invite admins but cannot create another owner through the UI', async () => {
  const page = { path: 'settings/members', title: 'Members', description: 'Access', data: [], create: 'invitation' };
  const html = renderOperationsPage(page, '', 'owner');
  assert.match(html, /<option value="admin">Admin<\/option>/);
  assert.doesNotMatch(html, /<option value="owner">Owner<\/option>/);
});

test('viewer can read the postmortem list without a create-draft action', () => {
  const html = renderOperationsPage({
    path: 'postmortems', title: 'Postmortems', description: 'Reviews',
    data: [['Postmortems', [{ id: 'pm-1', title: 'Incident review', status: 'draft' }]]],
  }, '', 'viewer');
  assert.doesNotMatch(html, /href="#\/postmortems\/new"/);
});

test('viewer can inspect a postmortem but does not receive write controls', () => {
  const page = {
    path: 'postmortems/pm-1', title: 'Postmortem detail', description: 'Review',
    data: [['Postmortem', { id: 'pm-1', status: 'draft', title: 'Incident review', actions: [] }]],
  };
  const html = renderOperationsPage(page, '', 'viewer');
  assert.match(html, /Incident review/);
  assert.doesNotMatch(html, /data-operation-form="postmortem-edit"/);
  assert.doesNotMatch(html, /data-operation-form="postmortem-action"/);
  assert.doesNotMatch(html, /data-operation-form="postmortem-publish"/);
});

test('member can edit a draft postmortem within monitor write permissions', () => {
  const page = {
    path: 'postmortems/pm-1', title: 'Postmortem detail', description: 'Review',
    data: [['Postmortem', { id: 'pm-1', status: 'draft', title: 'Incident review', actions: [] }]],
  };
  const html = renderOperationsPage(page, '', 'member');
  assert.match(html, /data-operation-form="postmortem-edit"/);
  assert.match(html, /data-operation-form="postmortem-action"/);
  assert.match(html, /data-operation-form="postmortem-publish"/);
});

test('operations renderer escapes API values before inserting them into the page', () => {
  const page = {
    path: 'postmortems',
    title: 'Postmortems',
    description: 'Live data',
    data: [['Postmortems', [{ title: '<script>alert(1)</script>', status: 'draft' }]]],
  };
  const html = renderOperationsPage(page);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /&lt;script&gt;/);
});
