export function resolveApplicationView({ hasSession, workspaceMounted, path }) {
  if (path === 'status' || path.startsWith('status/')) return 'public-status';
  if (hasSession) return workspaceMounted ? 'workspace-mounted' : 'workspace';
  return 'authentication';
}
