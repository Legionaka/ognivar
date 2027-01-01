import test from 'node:test';
import assert from 'node:assert/strict';
import { resolveApplicationView } from '../src/routing.js';

test('authenticated hash navigation preserves the mounted workspace instead of remounting it', () => {
  assert.equal(resolveApplicationView({
    hasSession: true, workspaceMounted: true, path: 'services',
  }), 'workspace-mounted');
  assert.equal(resolveApplicationView({
    hasSession: true, workspaceMounted: true, path: 'incidents/incident-1',
  }), 'workspace-mounted');
});

test('an authenticated session mounts the workspace once', () => {
  assert.equal(resolveApplicationView({
    hasSession: true, workspaceMounted: false, path: 'overview',
  }), 'workspace');
});

test('public status pages remain anonymous even when a session exists', () => {
  assert.equal(resolveApplicationView({
    hasSession: true, workspaceMounted: true, path: 'status/acme',
  }), 'public-status');
  assert.equal(resolveApplicationView({
    hasSession: false, workspaceMounted: false, path: 'status/acme',
  }), 'public-status');
});

test('unauthenticated private routes render the authentication application', () => {
  assert.equal(resolveApplicationView({
    hasSession: false, workspaceMounted: false, path: 'sign-in',
  }), 'authentication');
});
