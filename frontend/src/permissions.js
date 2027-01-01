const ROLE_SCOPES = {
  owner: '*',
  admin: '*',
  member: new Set(['monitor:read', 'monitor:write', 'telemetry:read', 'telemetry:write', 'slos:read', 'slos:write', 'oncall:read']),
  viewer: new Set(['monitor:read', 'telemetry:read', 'slos:read', 'oncall:read']),
};

export function hasRoleScope(role, scope) {
  const scopes = ROLE_SCOPES[role];
  return scopes === '*' || Boolean(scopes?.has(scope));
}

export function canAccessWorkspaceRoute(path, role) {
  const normalized = String(path || '').replace(/^#\/?/, '').split('?')[0].replace(/^\/+|\/+$/g, '');
  if (!ROLE_SCOPES[role]) return false;

  if (['settings/members', 'settings/api-keys', 'settings/github', 'settings/audit-log',
    'status-pages', 'notifications/webhooks', 'notifications/deliveries'].includes(normalized)) {
    return role === 'owner' || role === 'admin';
  }
  if (normalized === 'deployments' || /^deployments\/[^/]+$/.test(normalized)) {
    return role === 'owner' || role === 'admin';
  }
  if (normalized === 'notifications/preferences' || normalized === 'settings/security') return true;
  if (normalized === 'services/new') return hasRoleScope(role, 'monitor:write');
  if (normalized === 'postmortems/new') return hasRoleScope(role, 'monitor:write');
  if (normalized === 'overview') return hasRoleScope(role, 'monitor:read') && hasRoleScope(role, 'slos:read');
  if (normalized === 'services' || normalized === 'incidents' || /^incidents\/[^/]+$/.test(normalized) || /^postmortems\/[^/]+$/.test(normalized)) {
    return hasRoleScope(role, 'monitor:read');
  }
  if (normalized === 'postmortems') return hasRoleScope(role, 'monitor:read');
  let match = normalized.match(/^services\/[^/]+\/(telemetry|escalation|slos)$/);
  if (match) {
    return hasRoleScope(role, match[1] === 'telemetry' ? 'telemetry:read' : match[1] === 'escalation' ? 'oncall:read' : 'slos:read');
  }
  if (/^services\/[^/]+(?:\/settings)?$/.test(normalized)) return hasRoleScope(role, 'monitor:read');
  if (normalized === 'slos' || /^slos\/[^/]+(?:\/alert-policies)?$/.test(normalized)) return hasRoleScope(role, 'slos:read');
  if (normalized === 'on-call') return hasRoleScope(role, 'oncall:read');
  return false;
}
