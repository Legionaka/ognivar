import { apiRequest, ApiError } from './api/client.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const title = (value = '') => String(value).replaceAll('_', ' ').replace(/\b\w/g, (char) => char.toUpperCase());
const time = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';
const duration = (seconds) => {
  if (seconds < 60) return seconds + ' sec';
  if (seconds < 3600) return Math.round(seconds / 60) + ' min';
  if (seconds < 86400) return Math.round(seconds / 3600) + ' hr';
  return Math.round(seconds / 86400) + ' days';
};

async function optionalRequest(path, token) {
  try { return await apiRequest(path, { token }); }
  catch (error) { if (error?.status === 404) return null; throw error; }
}

export async function fetchOnCallCentre(token, services = [], { includeDeliveryHealth = true } = {}) {
  const [schedulesResult, summaryResult, deliveriesResult, policiesResult] = await Promise.allSettled([
    apiRequest('/on-call/schedules?limit=200', { token }),
    includeDeliveryHealth ? apiRequest('/notification-deliveries/summary', { token }) : Promise.resolve(null),
    includeDeliveryHealth ? apiRequest('/notification-deliveries?limit=100', { token }) : Promise.resolve([]),
    Promise.all(services.map(async (service) => {
      try { const policy = await optionalRequest('/services/' + encodeURIComponent(service.id) + '/escalation-policy', token); return policy ? { ...policy, service_name: service.name } : null; }
      catch (error) { return { service_id: service.id, service_name: service.name, load_error: error instanceof ApiError ? error.message : 'Could not load escalation policy.' }; }
    })),
  ]);
  return {
    schedules: schedulesResult.status === 'fulfilled' ? (schedulesResult.value || []) : [],
    schedulesError: schedulesResult.status === 'rejected' ? schedulesResult.reason : null,
    deliverySummary: summaryResult.status === 'fulfilled' ? summaryResult.value : null,
    deliverySummaryError: summaryResult.status === 'rejected' ? summaryResult.reason : null,
    deliveries: deliveriesResult.status === 'fulfilled' ? (deliveriesResult.value || []) : [],
    deliveriesError: deliveriesResult.status === 'rejected' ? deliveriesResult.reason : null,
    policies: policiesResult.status === 'fulfilled' ? policiesResult.value.filter(Boolean) : [],
  };
}

export async function retryNotificationDelivery(token, deliveryId) {
  return apiRequest('/notification-deliveries/' + encodeURIComponent(deliveryId) + '/retry', { token, method: 'POST' });
}

export function renderOnCallCentre(data, error = '', busyDeliveryId = '', canManage = false) {
  if (error) return '<div class="workspace-alert" role="alert">' + esc(error) + '</div>';
  if (!data) return '<div class="workspace-loading" role="status">Loading on-call operations…</div>';
  const schedules = data.schedules.map((schedule) => {
    const current = schedule.current_on_call;
    const next = current && schedule.members.length > 1 ? schedule.members[(current.position + 1) % schedule.members.length] : null;
    return '<article class="oncall-schedule-card"><div class="oncall-card-top"><div><span class="workspace-eyebrow">ROTATION</span><h3>' + esc(schedule.name) + '</h3></div><span class="status-pill ' + (schedule.enabled ? 'up' : 'unknown') + '"><i></i>' + (schedule.enabled ? 'Enabled' : 'Disabled') + '</span></div><div class="oncall-current"><span class="metric-label">CURRENT RESPONDER</span><strong>' + esc(current?.display_name || 'No current assignee') + '</strong><small>' + (current ? 'On call until ' + esc(time(current.rotation_ends_at)) : 'Schedule has no active current assignee') + '</small></div><div class="oncall-next"><div><span class="metric-label">NEXT IN ROTATION</span><strong>' + esc(next?.display_name || (current ? 'Only member in rotation' : '—')) + '</strong></div><div><span class="metric-label">ROTATION</span><strong>' + esc(duration(schedule.rotation_interval_seconds)) + '</strong></div></div><div class="oncall-member-list">' + schedule.members.map((member) => '<span>' + (member.position + 1) + '. ' + esc(member.display_name) + '</span>').join('') + '</div></article>';
  }).join('') || '<div class="oncall-empty">No on-call schedules are configured for this organisation.</div>';
  const policyErrors = data.policies.filter((policy) => policy.load_error).map((policy) => '<p class="oncall-section-error">' + esc(policy.service_name + ': ' + policy.load_error) + '</p>').join('');
  const policies = data.policies.filter((policy) => !policy.load_error).map((policy) => '<article class="oncall-policy-card"><div class="oncall-card-top"><div><span class="workspace-eyebrow">' + esc(policy.service_name || 'SERVICE') + '</span><h3>' + esc(policy.name) + '</h3></div><span class="status-pill ' + (policy.enabled ? 'up' : 'unknown') + '"><i></i>' + (policy.enabled ? 'Enabled' : 'Disabled') + '</span></div><div class="oncall-escalation-steps">' + (policy.steps || []).map((step) => '<div class="oncall-step"><span class="oncall-step-number">' + step.step_number + '</span><div><strong>Level ' + step.step_number + '</strong><small>After ' + esc(duration(step.delay_seconds)) + '</small></div><span class="oncall-step-schedule">' + esc(data.schedules.find((item) => item.id === step.schedule_id)?.name || 'Schedule unavailable') + '</span></div>').join('') + '</div></article>').join('') || '<div class="oncall-empty">No escalation policies are configured for monitored services.</div>';
  const summary = data.deliverySummary || {};
  const deliverySection = canManage ? '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Notification delivery</h2><p>Latest organisation-wide notification attempts.</p></div></div>' + sectionError(data.deliverySummaryError) + sectionError(data.deliveriesError) + '<div class="workspace-table-wrap"><table><thead><tr><th>Event</th><th>Status</th><th>Attempts</th><th>HTTP</th><th>Updated</th><th>Action</th></tr></thead><tbody>' + deliveries + '</tbody></table></div></section>' : '';
  const deliveries = data.deliveries.map((delivery) => '<tr><td><strong>' + esc(title(delivery.event_type)) + '</strong><small class="table-subtitle">' + esc(delivery.id.slice(0, 8)) + '</small></td><td><span class="status-pill ' + (delivery.status === 'delivered' ? 'up' : delivery.status === 'dead' ? 'down' : 'unknown') + '"><i></i>' + esc(title(delivery.status)) + '</span></td><td>' + delivery.attempt_count + '</td><td>' + (delivery.response_status_code ?? '—') + '</td><td>' + esc(time(delivery.updated_at)) + '</td><td>' + (delivery.status === 'dead' && canManage ? '<button class="workspace-button secondary" data-action="retry-delivery" data-delivery-id="' + esc(delivery.id) + '" ' + (busyDeliveryId === delivery.id ? 'disabled' : '') + '>' + (busyDeliveryId === delivery.id ? 'Retrying…' : 'Retry') + '</button>' : '—') + '</td></tr>').join('') || '<tr><td colspan="6" class="empty-cell">No notification deliveries have been recorded.</td></tr>';
  const sectionError = (value) => value ? '<p class="oncall-section-error">' + esc(value.message || 'This resource is not available to your account.') + '</p>' : '';
  return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">OPERATIONS</span><h1>On-call & Escalations</h1><p>Responder rotations, escalation paths and notification delivery health.</p></div><button class="workspace-button secondary" data-action="refresh-oncall">↻ <span>Refresh</span></button></div>' +
    '<section class="workspace-metrics">' +
    '<article class="workspace-metric"><span class="metric-label">Schedules</span><strong class="metric-value">' + (data.schedulesError ? '—' : data.schedules.length) + '</strong><span class="metric-helper">Configured rotations</span></article>' +
    (canManage ? '<article class="workspace-metric"><span class="metric-label">Queued</span><strong class="metric-value">' + (summary.queued ?? '—') + '</strong><span class="metric-helper">Awaiting delivery</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Delivering</span><strong class="metric-value">' + (summary.delivering ?? '—') + '</strong><span class="metric-helper">In progress</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Dead deliveries</span><strong class="metric-value ' + (summary.dead ? 'bad' : '') + '">' + (summary.dead ?? '—') + '</strong><span class="metric-helper">Require attention</span></article>' : '') + '</section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>On-call rotations</h2><p>Current and upcoming responders based on the live UTC rotation.</p></div></div>' + sectionError(data.schedulesError) + '<div class="oncall-schedule-grid">' + schedules + '</div></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Escalation policies</h2><p>Per-service escalation levels and their assigned schedules.</p></div></div>' + policyErrors + '<div class="oncall-policy-grid">' + policies + '</div></section>' + deliverySection;
}
