import { apiRequest, ApiError } from './api/client.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const title = (value = '') => String(value).replaceAll('_', ' ').replace(/\b\w/g, (char) => char.toUpperCase());
const time = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';
const pct = (value, digits = 3) => value == null ? '—' : Number(value).toFixed(digits) + '%';

export async function fetchSloOverview(token, services) {
  const groups = await Promise.all(services.map(async (service) => {
    const result = await apiRequest('/services/' + encodeURIComponent(service.id) + '/slos?limit=200', { token });
    return (Array.isArray(result) ? result : []).map((item) => ({ ...item, service_name: service.name }));
  }));
  return groups.flat();
}

export async function fetchSloDetail(token, serviceId, sloId) {
  const base = '/services/' + encodeURIComponent(serviceId) + '/slos/' + encodeURIComponent(sloId);
  const objective = await apiRequest(base, { token });
  const policies = await apiRequest(base + '/alert-policies?limit=200', { token });
  if (!objective.is_enabled) return { objective, policies, sli: null, budget: null, burnRate: null, states: [], metricErrors: [] };
  const results = await Promise.allSettled([
    apiRequest(base + '/sli', { token }),
    apiRequest(base + '/error-budget', { token }),
    apiRequest(base + '/burn-rate', { token }),
  ]);
  const states = await Promise.all((policies || []).map(async (policy) => {
    try { return { policy, state: await apiRequest(base + '/alert-policies/' + encodeURIComponent(policy.id) + '/state', { token }) }; }
    catch (error) { if (error instanceof ApiError && error.status === 404) return { policy, state: null }; throw error; }
  }));
  return {
    objective, policies: policies || [],
    sli: results[0].status === 'fulfilled' ? results[0].value : null,
    budget: results[1].status === 'fulfilled' ? results[1].value : null,
    burnRate: results[2].status === 'fulfilled' ? results[2].value : null,
    states,
    metricErrors: results.filter((item) => item.status === 'rejected').map((item) => item.reason?.message || 'Metric unavailable'),
  };
}

export function renderSloList(items, error = '') {
  const body = items.length ? items.map((item) =>
    '<tr><td><a class="service-row-link" href="#/slos/' + encodeURIComponent(item.service_id) + '/' + encodeURIComponent(item.id) + '"><strong>' + esc(item.name) + '</strong><small class="table-subtitle">' + esc(item.description || 'View objective performance') + '</small></a></td>' +
    '<td>' + esc(item.service_name || 'Service') + '</td><td>' + esc(title(item.indicator_type)) + '</td><td>' + pct(item.target_percentage) + '</td><td>' + item.window_days + ' days</td>' +
    '<td><span class="status-pill ' + (item.is_enabled ? 'up' : 'unknown') + '"><i></i>' + (item.is_enabled ? 'Enabled' : 'Disabled') + '</span></td></tr>'
  ).join('') : '<tr><td colspan="6" class="empty-cell">No SLOs have been configured for your services yet.</td></tr>';
  const enabled = items.filter((item) => item.is_enabled).length;
  const disabled = items.length - enabled;
  return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">RELIABILITY</span><h1>Service level objectives</h1><p>Track availability and latency targets across your services.</p></div><button class="workspace-button secondary" data-action="refresh-slos">↻ <span>Refresh</span></button></div>' +
    (error ? '<div class="workspace-alert" role="alert">' + esc(error) + '</div>' : '') +
    '<section class="workspace-metrics">' +
    '<article class="workspace-metric"><span class="metric-label">Total SLOs</span><strong class="metric-value">' + items.length + '</strong><span class="metric-helper">Configured objectives</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Enabled</span><strong class="metric-value good">' + enabled + '</strong><span class="metric-helper">Currently evaluated</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Disabled</span><strong class="metric-value">' + disabled + '</strong><span class="metric-helper">Not currently evaluated</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Services covered</span><strong class="metric-value">' + new Set(items.map((item) => item.service_id)).size + '</strong><span class="metric-helper">With configured objectives</span></article></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Objectives</h2><p>' + items.length + ' objectives returned by OGNIVAR</p></div></div><div class="workspace-table-wrap"><table><thead><tr><th>Objective</th><th>Service</th><th>Indicator</th><th>Target</th><th>Window</th><th>Status</th></tr></thead><tbody>' + body + '</tbody></table></div></section>';
}

export function renderSloDetail(detail, error = '') {
  if (!detail) return '<div class="workspace-alert" role="alert">' + esc(error || 'Could not load SLO details.') + ' <a href="#/slos">Back to SLOs</a></div>';
  const objective = detail.objective;
  const sli = detail.sli, budget = detail.budget;
  const state = !objective.is_enabled ? 'Disabled' : sli?.status === 'insufficient_data' ? 'Insufficient data' : sli?.meets_target ? 'Meeting target' : sli ? 'Below target' : 'Unavailable';
  const burnRows = detail.burnRate?.windows?.length ? detail.burnRate.windows.map((window) =>
    '<tr><td>' + Math.round(window.window_seconds / 60) + ' min</td><td>' + window.total_checks + '</td><td>' + pct(window.error_rate_percentage) + '</td><td>' + (window.burn_rate == null ? '—' : Number(window.burn_rate).toFixed(2) + '×') + '</td><td>' + esc(title(window.status)) + '</td></tr>'
  ).join('') : '<tr><td colspan="5" class="empty-cell">Burn-rate windows are not available yet.</td></tr>';
  const policyRows = detail.states?.length ? detail.states.map(({ policy, state: alert }) =>
    '<tr><td><strong>' + esc(policy.name) + '</strong><small class="table-subtitle">' + esc(policy.severity) + ' · ' + (policy.is_enabled ? 'Enabled' : 'Disabled') + '</small></td>' +
    '<td><span class="status-pill ' + (alert?.status === 'firing' ? 'down' : 'up') + '"><i></i>' + esc(alert ? title(alert.status) : 'Not evaluated') + '</span></td>' +
    '<td>' + (alert?.short_burn_rate == null ? '—' : Number(alert.short_burn_rate).toFixed(2) + '×') + '</td><td>' + (alert?.long_burn_rate == null ? '—' : Number(alert.long_burn_rate).toFixed(2) + '×') + '</td><td>' + esc(time(alert?.last_evaluated_at)) + '</td></tr>'
  ).join('') : '<tr><td colspan="5" class="empty-cell">No alert policies configured for this objective.</td></tr>';
  return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">SLO DETAILS</span><h1>' + esc(objective.name) + '</h1><p>' + esc(objective.description || 'Service level objective') + ' · ' + esc(objective.indicator_type) + ' · ' + objective.window_days + '-day window</p></div><div class="service-actions"><a class="workspace-button secondary" href="#/slos">← All SLOs</a><a class="workspace-button secondary" href="#/slos/' + encodeURIComponent(objective.id) + '/alert-policies">Manage alert policies</a></div></div>' +
    '<section class="workspace-metrics service-detail-metrics">' +
    '<article class="workspace-metric"><span class="metric-label">Current SLI</span><strong class="metric-value">' + pct(sli?.sli_percentage) + '</strong><span class="metric-helper">Target ' + pct(objective.target_percentage) + '</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Objective status</span><strong class="metric-value ' + (sli?.meets_target === false ? 'warning' : 'good') + '">' + state + '</strong><span class="metric-helper">' + (objective.is_enabled ? 'Evaluation enabled' : 'Evaluation disabled') + '</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Budget remaining</span><strong class="metric-value">' + (budget?.budget_remaining_percentage == null ? '—' : pct(budget.budget_remaining_percentage, 2)) + '</strong><span class="metric-helper">' + (budget ? budget.consumed_bad_checks + ' bad checks consumed' : 'No budget calculation available') + '</span></article>' +
    '<article class="workspace-metric"><span class="metric-label">Checks evaluated</span><strong class="metric-value">' + (sli?.total_checks ?? '—') + '</strong><span class="metric-helper">' + (sli ? sli.good_checks + ' good checks' : 'No evaluation data') + '</span></article></section>' +
    (!objective.is_enabled ? '<div class="workspace-alert">This objective is disabled. Performance metrics are not evaluated until it is enabled.</div>' : '') +
    (detail.metricErrors?.length ? '<div class="workspace-alert" role="status">' + esc(detail.metricErrors.join(' · ')) + '</div>' : '') +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Burn rate</h2><p>Recent error-budget consumption windows</p></div></div><div class="workspace-table-wrap"><table><thead><tr><th>Window</th><th>Checks</th><th>Error rate</th><th>Burn rate</th><th>Evaluation</th></tr></thead><tbody>' + burnRows + '</tbody></table></div></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Alert policies</h2><p>Burn-rate alert state for this objective</p></div></div><div class="workspace-table-wrap"><table><thead><tr><th>Policy</th><th>State</th><th>Short burn</th><th>Long burn</th><th>Last evaluated</th></tr></thead><tbody>' + policyRows + '</tbody></table></div></section>';
}
