import { apiRequest, ApiError } from './api/client.js';
import { fetchSloOverview, fetchSloDetail, renderSloList, renderSloDetail } from './slos.js';
import { fetchIncidentDetail, acknowledgeIncident, fetchIncidentUpdates, fetchIncidentPostmortem, renderIncidentDetail } from './incidents.js';
import { fetchOnCallCentre, retryNotificationDelivery, renderOnCallCentre } from './oncall.js';
import { isOperationsRoute, loadOperationsPage, renderOperationsPage, submitOperationsForm } from './operations.js';
import { canAccessWorkspaceRoute, hasRoleScope } from './permissions.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));
const dateTime = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';
const titleCase = (value = '') => value.charAt(0).toUpperCase() + value.slice(1);
export async function fetchServiceDetail(token, serviceId) {
  const encoded = encodeURIComponent(serviceId);
  const [service, checks] = await Promise.all([apiRequest('/services/' + encoded, { token }), apiRequest('/services/' + encoded + '/checks?limit=100', { token })]);
  return { service, checks: Array.isArray(checks) ? checks : [] };
}
export async function requestServiceCheck(token, serviceId) { return apiRequest('/services/' + encodeURIComponent(serviceId) + '/checks', { token, method: 'POST' }); }
export async function fetchCheckJob(token, jobId) { return apiRequest('/jobs/' + encodeURIComponent(jobId), { token }); }
export function resolveWorkspacePage(raw) {
  if (isOperationsRoute(raw)) return raw;
  if (/^services\/[^/]+$/.test(raw)) return 'service-detail';
  if (/^incidents\/[^/]+$/.test(raw)) return 'incident-detail';
  const segments = raw.split('/');
  if (segments[0] === 'slos' && (segments.length === 2 || segments.length === 3) && segments.slice(1).every(Boolean)) return 'slo-detail';
  return ['overview', 'services', 'incidents', 'slos', 'on-call'].includes(raw) ? raw : 'overview';
}

export function parseSloRoute(raw) {
  const parts = raw.split('/');
  if (parts[0] !== 'slos') return null;
  if (parts.length === 2 && parts[1]) return { serviceId: null, sloId: decodeURIComponent(parts[1]) };
  if (parts.length === 3 && parts[1] && parts[2]) return { serviceId: decodeURIComponent(parts[1]), sloId: decodeURIComponent(parts[2]) };
  return null;
}

export async function fetchWorkspaceData(token) {
  const [identity, overview, services, incidents] = await Promise.all([
    apiRequest('/auth/me', { token }),
    apiRequest('/reliability/overview', { token }),
    apiRequest('/services?limit=100', { token }),
    apiRequest('/incidents?limit=100', { token }),
  ]);
  return {
    identity,
    overview,
    services: Array.isArray(services) ? services : [],
    incidents: Array.isArray(incidents) ? incidents : [],
  };
}

const navItems = [
  ['overview', 'Overview', '◫'],
  ['services', 'Services', '⌁'],
  ['incidents', 'Incidents', '◉'],
  ['slos', 'SLOs', '◎'],
  ['on-call', 'On-call', '◷'],
  ['postmortems', 'Postmortems', '▤'],
  ['deployments', 'Deployments', '⇧'],
  ['notifications/webhooks', 'Webhooks', '⌁'],
  ['notifications/deliveries', 'Deliveries', '↗'],
  ['notifications/preferences', 'Preferences', '◉'],
  ['status-pages', 'Status pages', '▣'],
  ['settings/members', 'Members', '♙'],
  ['settings/api-keys', 'API keys', '⌘'],
  ['settings/github', 'GitHub', '⌂'],
  ['settings/security', 'Security', '◇'],
  ['settings/audit-log', 'Audit log', '≋'],
];

export function renderWorkspace(root, session, onSignOut) {
  let page = location.hash.replace(/^#\/?/, '').split('?')[0] || 'overview';
  if (!['overview', 'services', 'incidents'].includes(page)) page = 'overview';
  let identity = { user: session.user, organization: session.organization, role: session.role };
  let overview = null;
  let services = [];
  let incidents = [];
  let selectedService = null, serviceChecks = [], detailLoading = false, detailError = '', jobNotice = '';
  let slos = [], sloDetail = null, sloLoading = false, sloError = '';
  let incidentDetail = null, incidentUpdates = [], incidentPostmortem = null, incidentLoading = false, incidentError = '', incidentNotice = '';
  let onCallData = null, onCallLoading = false, onCallError = '', onCallNotice = '', busyDeliveryId = '';
  let operationsData = null, operationsLoading = false, operationsError = '';
  let loading = true;
  let error = '';
  let busy = false;
  let disposed = false;

  const token = session.token;
  const load = async () => {
    loading = true; error = ''; draw();
    try {
      const data = await fetchWorkspaceData(token);
      if (disposed) return;
      identity = data.identity;
      overview = data.overview;
      services = data.services;
      incidents = data.incidents;
    } catch (err) {
      if (disposed) return;
      error = err instanceof ApiError ? err.message : 'Could not load your organisation workspace.';
      if (err?.status === 401) error = 'Your session has expired. Sign in again.';
    } finally {
      if (!disposed) { loading = false; draw(); }
    }
  };

  const activePath = () => location.hash.replace(/^#\/?/, '').split('?')[0] || 'overview';
  const activePage = () => {
    const raw = activePath();
    return canAccessWorkspaceRoute(raw, identity.role) ? resolveWorkspacePage(raw) : 'forbidden';
  };
  const selectedIncidentId = () => { const hash = location.hash; const raw = (hash.startsWith('#/') ? hash.slice(2) : hash.replace(/^#/, '')).split('?')[0]; return raw.startsWith('incidents/') ? decodeURIComponent(raw.slice(10)) : null; };
  const selectedServiceId = () => { const raw = location.hash.replace(/^#\/?/, '').split('?')[0]; return raw.startsWith('services/') ? decodeURIComponent(raw.slice(9)) : null; };
  const selectedSloRoute = () => parseSloRoute(location.hash.replace(/^#\/?/, '').split('?')[0]);
  const loadSlos = async () => { try { slos = await fetchSloOverview(token, services); sloError = ''; } catch (err) { sloError = err instanceof ApiError ? err.message : 'Could not load service level objectives.'; } if (!disposed) draw(); };
  const loadSloDetail = async () => {
    const route = selectedSloRoute();
    if (!route) return;
    sloLoading = true; sloError = ''; draw();
    try {
      let serviceId = route.serviceId;
      if (!serviceId) {
        const objectives = await fetchSloOverview(token, services);
        const match = objectives.find((item) => String(item.id) === route.sloId);
        if (!match) throw new ApiError('The requested SLO could not be found.', { status: 404 });
        serviceId = match.service_id;
      }
      const detail = await fetchSloDetail(token, serviceId, route.sloId);
      const current = selectedSloRoute();
      if (!disposed && current?.sloId === route.sloId && (!current.serviceId || current.serviceId === serviceId)) sloDetail = detail;
    } catch (err) {
      if (!disposed) sloError = err instanceof ApiError ? err.message : 'Could not load SLO details.';
    } finally {
      if (!disposed && selectedSloRoute()?.sloId === route.sloId) { sloLoading = false; draw(); }
    }
  };

  const loadOperations = async () => {
    if (!isOperationsRoute(activePage())) return;
    operationsLoading = true; operationsError = ''; draw();
    try { operationsData = await loadOperationsPage(token, activePage()); }
    catch (err) { operationsError = err instanceof ApiError ? err.message : 'Could not load this operations page.'; }
    finally { if (!disposed && isOperationsRoute(activePage())) { operationsLoading = false; draw(); } }
  };

  const loadOnCall = async () => {
    onCallLoading = true; onCallError = ''; draw();
    try {
      const result = await fetchOnCallCentre(token, services, { includeDeliveryHealth: ['owner', 'admin'].includes(identity.role) });
      if (disposed || activePage() !== 'on-call') return;
      onCallData = result;
    } catch (err) { if (!disposed) onCallError = err instanceof ApiError ? err.message : 'Could not load on-call operations.'; }
    finally { if (!disposed && activePage() === 'on-call') { onCallLoading = false; draw(); } }
  };
  const retryDelivery = async (deliveryId) => {
    if (!deliveryId || busy || busyDeliveryId) return;
    busyDeliveryId = deliveryId; onCallNotice = ''; draw();
    try {
      await retryNotificationDelivery(token, deliveryId);
      onCallNotice = 'Notification delivery queued for retry.';
      await loadOnCall();
    } catch (err) { onCallNotice = err instanceof ApiError ? err.message : 'Could not retry this notification delivery.'; }
    finally { busyDeliveryId = ''; if (!disposed) draw(); }
  };

  const loadIncidentDetail = async () => {
    const incidentId = selectedIncidentId(); if (!incidentId) return;
    incidentLoading = true; incidentError = ''; incidentNotice = ''; draw();
    try {
      const [detail, updatesResult, postmortemResult] = await Promise.all([
        fetchIncidentDetail(token, incidentId),
        fetchIncidentUpdates(token, incidentId).catch((err) => { if (err?.status === 404) return []; throw err; }),
        fetchIncidentPostmortem(token, incidentId).catch((err) => { if (err?.status === 404) return null; throw err; }),
      ]);
      if (disposed || selectedIncidentId() !== incidentId) return;
      incidentDetail = detail; incidentUpdates = updatesResult; incidentPostmortem = postmortemResult;
    } catch (err) { if (!disposed) incidentError = err instanceof ApiError ? err.message : 'Could not load incident details.'; }
    finally { if (!disposed && selectedIncidentId() === incidentId) { incidentLoading = false; draw(); } }
  };
  const acknowledgeSelectedIncident = async () => {
    const incidentId = selectedIncidentId(); if (!incidentId || busy) return;
    busy = true; incidentNotice = 'Acknowledging incident…'; draw();
    try { await acknowledgeIncident(token, incidentId); await load(); await loadIncidentDetail(); incidentNotice = 'Incident acknowledged.'; }
    catch (err) { incidentNotice = err instanceof ApiError ? err.message : 'Could not acknowledge this incident.'; }
    finally { busy = false; if (!disposed) draw(); }
  };
  const createIncidentPostmortem = async () => {
    const incidentId = selectedIncidentId(); if (!incidentId || busy) return;
    busy = true; incidentNotice = 'Creating postmortem draft…'; draw();
    try {
      await apiRequest('/incidents/' + encodeURIComponent(incidentId) + '/postmortem', { token, method: 'POST', body: { title: 'Postmortem: ' + (services.find((item) => item.id === incidentDetail?.service_id)?.name || 'service incident') } });
      await loadIncidentDetail(); incidentNotice = 'Postmortem draft created.';
    } catch (err) { incidentNotice = err instanceof ApiError ? err.message : 'Could not create the postmortem draft.'; }
    finally { busy = false; if (!disposed) draw(); }
  };

  const loadServiceDetail = async () => {
    const serviceId = selectedServiceId(); if (!serviceId) return; detailLoading = true; detailError = ''; draw();
    try { const detail = await fetchServiceDetail(token, serviceId); if (disposed || selectedServiceId() !== serviceId) return; selectedService = detail.service; serviceChecks = detail.checks; }
    catch (err) { if (!disposed) detailError = err instanceof ApiError ? err.message : 'Could not load service details.'; }
    finally { if (!disposed && selectedServiceId() === serviceId) { detailLoading = false; draw(); } }
  };
  const runCheck = async () => {
    if (!selectedService || busy) return; busy = true; jobNotice = 'Queueing a manual check…'; draw();
    try { let job = await requestServiceCheck(token, selectedService.id);
      for (let attempt = 0; attempt < 20 && ['queued', 'running'].includes(job.status); attempt += 1) { jobNotice = 'Check job ' + job.status + '.'; draw(); await new Promise((resolve) => setTimeout(resolve, 1500)); if (disposed) return; job = await fetchCheckJob(token, job.id); }
      const detail = await fetchServiceDetail(token, selectedService.id); if (disposed) return; selectedService = detail.service; serviceChecks = detail.checks;
      jobNotice = job.status === 'completed' ? 'Manual check completed.' : job.status === 'failed' ? (job.last_error || 'Manual check failed.') : 'Check is still processing. Refresh to see its latest result.';
    } catch (err) { jobNotice = err instanceof ApiError ? err.message : 'Could not run a manual check.'; }
    finally { busy = false; if (!disposed) draw(); }
  };
  const nav = () => navItems.filter(([key]) => canAccessWorkspaceRoute(key, identity.role)).map(([key, label, icon]) => `
    <a class="workspace-nav-link ${(page === key || (page === 'incident-detail' && key === 'incidents')) ? 'active' : ''}" href="#/${key}" ${page === key ? 'aria-current="page"' : ''}>
      <span class="workspace-nav-icon" aria-hidden="true">${icon}</span><span>${label}</span>
      ${key === 'incidents' && overview?.incidents?.active_total ? `<span class="nav-count">${overview.incidents.active_total}</span>` : ''}
    </a>`).join('');

  const metric = (label, value, helper, tone = '') => `
    <article class="workspace-metric"><span class="metric-label">${esc(label)}</span>
      <strong class="metric-value ${tone}">${value ?? '—'}</strong><span class="metric-helper">${esc(helper)}</span>
    </article>`;

  const serviceRows = () => services.length ? services.map((service) => {
    const status = service.current_status || 'unknown';
    return `<tr><td><a class="service-row-link" href="#/services/${encodeURIComponent(service.id)}"><strong>${esc(service.name)}</strong><small class="table-subtitle">${esc(service.url)}</small></a></td>
      <td><span class="status-pill ${esc(status)}"><i></i>${esc(titleCase(status))}</span></td>
      <td>${service.last_latency_ms == null ? '—' : `${Math.round(service.last_latency_ms)} ms`}</td>
      <td>${esc(dateTime(service.last_checked_at))}</td>
      <td><span class="subtle">${service.monitor_enabled ? 'Monitoring on' : 'Paused'}</span></td></tr>`;
  }).join('') : '<tr><td colspan="5" class="empty-cell">No monitored services yet. Add your first service through the API to see it here.</td></tr>';

  const incidentRows = () => {
    const active = incidents;
    const names = new Map(services.map((item) => [item.id, item.name]));
    return active.length ? active.slice(0, 100).map((incident) => `<tr>
      <td><a class="service-row-link" href="#/incidents/${encodeURIComponent(incident.id)}"><strong>${esc(names.get(incident.service_id) || 'Service')}</strong><small class="table-subtitle">Incident ${esc(incident.id.slice(0, 8))} · View response</small></a></td>
      <td><span class="status-pill ${esc(incident.status)}"><i></i>${esc(titleCase(incident.status))}</span></td>
      <td>${incident.failure_count}</td><td>${esc(dateTime(incident.started_at))}</td></tr>`).join('')
      : '<tr><td colspan="4" class="empty-cell">No active incidents. Your monitored services are clear.</td></tr>';
  };

  const overviewPage = () => `
    <div class="workspace-page-heading"><div><span class="workspace-eyebrow">OPERATIONS</span><h1>Overview</h1><p>Your service health, at a glance.</p></div>
      <button class="workspace-button secondary" data-action="refresh" ${busy ? 'disabled' : ''}>↻ <span>Refresh</span></button></div>
    <section class="workspace-metrics">
      ${metric('Total services', overview?.services?.total, `${overview?.services?.enabled ?? 0} monitoring enabled`)}
      ${metric('Operational', overview?.services?.up, `${overview?.services?.down ?? 0} currently down`, 'good')}
      ${metric('Active incidents', overview?.incidents?.active_total, `${overview?.incidents?.open ?? 0} open · ${overview?.incidents?.acknowledged ?? 0} acknowledged`, overview?.incidents?.active_total ? 'bad' : 'good')}
      ${metric('SLOs meeting target', overview?.slos?.meeting_target, `${overview?.slos?.breaching_target ?? 0} below target`, overview?.slos?.breaching_target ? 'warning' : 'good')}
    </section>
    <section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Services</h2><p>Latest monitored service state</p></div><a href="#/services">View all <span aria-hidden="true">→</span></a></div>
      <div class="workspace-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Latency</th><th>Last checked</th><th>Monitoring</th></tr></thead><tbody>${serviceRows()}</tbody></table></div></section>
    <section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Active incidents</h2><p>Incidents requiring attention</p></div><a href="#/incidents">View incidents <span aria-hidden="true">→</span></a></div>
      <div class="workspace-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Failures</th><th>Started</th></tr></thead><tbody>${incidentRows()}</tbody></table></div></section>`;

  const servicesPage = () => `
    <div class="workspace-page-heading"><div><span class="workspace-eyebrow">MONITORING</span><h1>Services</h1><p>Monitor the endpoints your organisation depends on.</p></div>
      ${hasRoleScope(identity.role, 'monitor:write') ? '<a class="workspace-button primary" href="#/services/new">＋ Add service</a>' : ''}
      <button class="workspace-button secondary" data-action="refresh" ${busy ? 'disabled' : ''}>↻ <span>Refresh</span></button></div>
    <section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>All services</h2><p>${services.length} service records returned by OGNIVAR</p></div></div>
      <div class="workspace-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Latency</th><th>Last checked</th><th>Monitoring</th></tr></thead><tbody>${serviceRows()}</tbody></table></div></section>`;

  const serviceDetailPage = () => {
    const service = selectedService;
    if (detailLoading) return '<div class="workspace-loading" role="status"><span class="workspace-spinner"></span>Loading service details…</div>';
    if (detailError) return `<div class="workspace-alert" role="alert">${esc(detailError)} <a href="#/services">Back to services</a></div>`;
    if (!service) return '<div class="workspace-loading">Select a service to view its details.</div>';
    const status = service.current_status || 'unknown';
    const rows = serviceChecks.length ? serviceChecks.map((check) => `<tr><td><span class="status-pill ${esc(check.status)}"><i></i>${esc(titleCase(check.status))}</span></td><td>${check.status_code ?? '—'}</td><td>${check.latency_ms == null ? '—' : `${Math.round(check.latency_ms)} ms`}</td><td>${esc(check.error_message || '—')}</td><td>${esc(dateTime(check.created_at))}</td></tr>`).join('') : '<tr><td colspan="5" class="empty-cell">No check history has been recorded for this service.</td></tr>';
    return `<div class="workspace-page-heading"><div><span class="workspace-eyebrow">SERVICE DETAILS</span><h1>${esc(service.name)}</h1><p>${esc(service.url)}</p></div><div class="service-actions"><a class="workspace-button secondary" href="#/services">← Services</a><a class="workspace-button secondary" href="#/services/${encodeURIComponent(service.id)}/telemetry">Telemetry</a><a class="workspace-button secondary" href="#/services/${encodeURIComponent(service.id)}/slos">SLOs</a><a class="workspace-button secondary" href="#/services/${encodeURIComponent(service.id)}/escalation">Escalation</a><a class="workspace-button secondary" href="#/services/${encodeURIComponent(service.id)}/settings">Settings</a>${hasRoleScope(identity.role, 'monitor:write') ? '<button class="workspace-button primary" data-action="run-check" ' + (busy ? 'disabled' : '') + '>↻ Run check</button>' : ''}</div></div>${jobNotice ? `<div class="workspace-alert service-job-notice" role="status">${esc(jobNotice)}</div>` : ''}<section class="workspace-metrics service-detail-metrics">${metric('Current status', `<span class="status-pill ${esc(status)}"><i></i>${esc(titleCase(status))}</span>`, service.monitor_enabled ? 'Monitoring enabled' : 'Monitoring paused')}${metric('Last latency', service.last_latency_ms == null ? '—' : `${Math.round(service.last_latency_ms)} ms`, 'Most recent completed check')}${metric('Consecutive failures', service.consecutive_failure_count, `Failure threshold: ${service.failure_threshold}`, service.consecutive_failure_count ? 'warning' : 'good')}${metric('Check interval', `${service.monitor_interval_seconds}s`, `Timeout: ${service.timeout_seconds}s`)}</section><section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Check history</h2><p>Latest ${serviceChecks.length} recorded checks</p></div><button class="workspace-button secondary" data-action="refresh-detail" ${busy ? 'disabled' : ''}>↻ Refresh</button></div><div class="workspace-table-wrap"><table><thead><tr><th>Result</th><th>HTTP</th><th>Latency</th><th>Details</th><th>Checked at</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
  };
  const incidentsPage = () => `
    <div class="workspace-page-heading"><div><span class="workspace-eyebrow">RESPONSE</span><h1>Incidents</h1><p>Track service interruptions across your organisation.</p></div>
      <button class="workspace-button secondary" data-action="refresh" ${busy ? 'disabled' : ''}>↻ <span>Refresh</span></button></div>
    <section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Incident history</h2><p>${incidents.length} incident records returned by OGNIVAR</p></div></div>
      <div class="workspace-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Failures</th><th>Started</th></tr></thead><tbody>${incidentRows()}</tbody></table></div></section>`;

  function draw() {
    if (disposed) return;
    page = activePage();
    const user = identity.user || {};
    const org = identity.organization || {};
    const body = page === 'forbidden' ? '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Access restricted</h2><p>Your organisation role does not have permission to view this page. Contact an Owner or Admin if you need access.</p></div><a class="workspace-button secondary" href="#/overview">Return to overview</a></div></section>' : isOperationsRoute(page) ? (operationsLoading ? '<div class="workspace-loading" role="status">Loading live operations data…</div>' : renderOperationsPage(operationsData, operationsError, identity.role)) : page === 'on-call' ? (onCallLoading ? '<div class="workspace-loading" role="status">Loading on-call operations…</div>' : renderOnCallCentre(onCallData, onCallError, busyDeliveryId, ['owner', 'admin'].includes(identity.role))) : page === 'incident-detail' ? (incidentLoading ? '<div class="workspace-loading" role="status">Loading incident response…</div>' : renderIncidentDetail(incidentDetail, services.find((item) => item.id === incidentDetail?.service_id)?.name, incidentUpdates, incidentPostmortem, incidentError, hasRoleScope(identity.role, 'monitor:write'))) : page === 'service-detail' ? serviceDetailPage() : page === 'slo-detail' ? (sloLoading ? '<div class=\"workspace-loading\" role=\"status\">Loading SLO performance…</div>' : renderSloDetail(sloDetail, sloError)) : page === 'slos' ? renderSloList(slos, sloError) : page === 'services' ? servicesPage() : page === 'incidents' ? incidentsPage() : overviewPage();
    root.innerHTML = `<main class="workspace-shell">
      <aside class="workspace-sidebar">
        <a class="workspace-brand" href="#/overview"><span class="workspace-brand-mark">O</span><span>OGNIVAR<small>MONITOR</small></span></a>
        <div class="workspace-org"><span class="workspace-org-label">WORKSPACE</span><strong>${esc(org.name || org.slug || 'Your organisation')}</strong><small>${esc(identity.role || 'Member')}</small></div>
        <nav class="workspace-nav" aria-label="Main navigation">${nav()}</nav>
        <div class="workspace-sidebar-bottom"><span class="workspace-live"><i></i> API CONNECTED</span><button class="workspace-signout" data-action="signout">Sign out</button></div>
      </aside>
      <section class="workspace-main"><header class="workspace-topbar"><div class="workspace-breadcrumb">Workspace <span>/</span> ${esc(page === 'incident-detail' ? 'Incidents' : titleCase(page))}</div><div class="workspace-user"><span class="workspace-avatar">${esc((user.display_name || user.email || 'U').slice(0,1).toUpperCase())}</span><span>${esc(user.display_name || user.email || 'Account')}<small>${esc(identity.role || 'Member')}</small></span></div></header>
        <div class="workspace-content">${error ? `<div class="workspace-alert" role="alert">${esc(error)} <button data-action="refresh">Retry</button></div>` : ''}
          ${incidentNotice && page === 'incident-detail' ? `<div class="workspace-alert" role="status">${esc(incidentNotice)}</div>` : ''}
          ${onCallNotice && page === 'on-call' ? `<div class="workspace-alert" role="status">${esc(onCallNotice)}</div>` : ''}
          ${loading ? '<div class="workspace-loading" role="status"><span class="workspace-spinner"></span>Loading live organisation data…</div>' : body}
          <footer class="workspace-footer">OGNIVAR MONITOR <span>·</span> Live organisation data</footer>
        </div>
      </section>
    </main>`;
  }

  async function handleClick(event) {
    const action = event.target.closest('[data-action]')?.dataset.action;
    if (!action) return;
    if (action === 'refresh') { if (busy) return; busy = true; await load(); if (isOperationsRoute(page)) await loadOperations(); busy = false; draw(); }
    if (action === 'run-check') { await runCheck(); return; }
    if (action === 'refresh-detail') { await loadServiceDetail(); return; }
    if (action === 'acknowledge-incident') { await acknowledgeSelectedIncident(); return; }
    if (action === 'create-postmortem') { await createIncidentPostmortem(); return; }
    if (action === 'refresh-slos') { await loadSlos(); return; }
    if (action === 'refresh-oncall') { await loadOnCall(); return; }
    if (action === 'retry-delivery') { await retryDelivery(event.target.closest('[data-delivery-id]')?.dataset.deliveryId); return; }
    if (action === 'signout') { if (busy) return; busy = true; draw(); try { await onSignOut(); } finally { busy = false; } }
  }
  const onHash = () => { page = activePage(); draw(); if (isOperationsRoute(page)) loadOperations(); if (page === 'incident-detail') loadIncidentDetail(); if (page === 'service-detail') loadServiceDetail(); if (page === 'slos') loadSlos(); if (page === 'slo-detail') loadSloDetail(); if (page === 'on-call') loadOnCall(); };
  const onSubmit = async (event) => { if (await submitOperationsForm(event, token)) await loadOperations(); };
  const onOperationsUpdated = () => loadOperations();
  root.addEventListener('click', handleClick);
  root.addEventListener('submit', onSubmit);
  window.addEventListener('hashchange', onHash);
  window.addEventListener('ognivar:operations-updated', onOperationsUpdated);
  load().then(() => { if (isOperationsRoute(activePage())) loadOperations(); if (activePage() === 'incident-detail') loadIncidentDetail(); if (activePage() === 'slos') loadSlos(); if (activePage() === 'slo-detail') loadSloDetail(); if (activePage() === 'on-call') loadOnCall(); });
  if (activePage() === 'service-detail') loadServiceDetail();
  return () => { disposed = true; root.removeEventListener('click', handleClick); root.removeEventListener('submit', onSubmit); window.removeEventListener('hashchange', onHash); window.removeEventListener('ognivar:operations-updated', onOperationsUpdated); };
}
