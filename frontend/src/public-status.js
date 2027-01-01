import { apiRequest, ApiError } from './api/client.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));
const date = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';

export async function fetchPublicStatusPage(slug, window = '24h') {
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
    throw new ApiError('This status page address is invalid.', { status: 404 });
  }
  if (!['24h', '7d', '30d'].includes(window)) throw new TypeError('Unsupported status reporting window.');
  return apiRequest('/public/status-pages/' + encodeURIComponent(slug) + '?window=' + window);
}

function overallStatus(services) {
  if (!services.length) return { label: 'No service data available', tone: 'unknown' };
  if (services.some((service) => service.status === 'down')) return { label: 'Service disruption', tone: 'down' };
  if (services.some((service) => service.status === 'unknown')) return { label: 'Some services have unknown status', tone: 'unknown' };
  return { label: 'All systems operational', tone: 'up' };
}

export function renderPublicStatusPage(page, window = '24h') {
  const status = overallStatus(page.services || []);
  const logo = typeof page.logo_url === 'string' && /^https:\/\//i.test(page.logo_url)
    ? '<img class="public-status-logo" src="' + esc(page.logo_url) + '" alt="' + esc(page.name) + ' logo">'
    : '<span class="public-status-mark" aria-hidden="true">O</span>';
  const services = (page.services || []).map((service) => {
    const uptime = service.uptime_percentage == null ? 'No data' : Number(service.uptime_percentage).toFixed(3) + '%';
    return '<tr><td><strong>' + esc(service.name) + '</strong></td><td><span class="public-status-pill ' + esc(service.status) + '">' + esc(service.status) + '</span></td><td>' + esc(date(service.last_checked_at)) + '</td><td>' + esc(uptime) + '</td><td>' + Number(service.good_checks || 0) + ' / ' + Number(service.total_checks || 0) + '</td></tr>';
  }).join('') || '<tr><td colspan="5" class="public-status-empty">No services are listed on this status page.</td></tr>';
  const incidents = (page.incidents || []).map((incident) =>
    '<tr><td>' + esc(incident.service_name) + '</td><td>' + esc(incident.status) + '</td><td>' + esc(date(incident.started_at)) + '</td><td>' + esc(date(incident.resolved_at)) + '</td></tr>'
  ).join('') || '<tr><td colspan="4" class="public-status-empty">No incidents to report.</td></tr>';
  const updates = (page.updates || []).map((update) =>
    '<article class="public-status-update"><div><strong>' + esc(update.service_name) + '</strong><span class="public-status-pill">' + esc(update.status) + '</span></div><p>' + esc(update.message) + '</p><time>' + esc(date(update.published_at)) + '</time></article>'
  ).join('') || '<p class="public-status-empty">No published updates.</p>';
  return '<main class="public-status-shell"><header class="public-status-header"><a class="public-status-brand" href="#/sign-in" aria-label="OGNIVAR Monitor"><span class="public-status-brand-mark">O</span> OGNIVAR <small>MONITOR</small></a><span class="public-status-generated">Updated ' + esc(date(page.generated_at)) + '</span></header>' +
    '<section class="public-status-intro">' + logo + '<div><span class="public-status-eyebrow">PUBLIC SERVICE STATUS</span><h1>' + esc(page.name) + '</h1>' + (page.description ? '<p>' + esc(page.description) + '</p>' : '') + '</div></section>' +
    '<section class="public-status-summary ' + status.tone + '" role="status"><span class="public-status-indicator"></span><div><strong>' + esc(status.label) + '</strong><small>Current status across ' + (page.services || []).length + ' monitored services</small></div></section>' +
    '<section class="public-status-panel"><div class="public-status-panel-heading"><div><h2>Services</h2><p>Service health and uptime for the selected reporting window.</p></div><label>Reporting window <select id="public-status-window"><option value="24h" ' + (window === '24h' ? 'selected' : '') + '>Last 24 hours</option><option value="7d" ' + (window === '7d' ? 'selected' : '') + '>Last 7 days</option><option value="30d" ' + (window === '30d' ? 'selected' : '') + '>Last 30 days</option></select></label></div><div class="public-status-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Last checked</th><th>Uptime</th><th>Good checks</th></tr></thead><tbody>' + services + '</tbody></table></div></section>' +
    '<section class="public-status-panel"><div class="public-status-panel-heading"><div><h2>Incidents</h2><p>Current incidents and recent resolutions.</p></div></div><div class="public-status-table-wrap"><table><thead><tr><th>Service</th><th>Status</th><th>Started</th><th>Resolved</th></tr></thead><tbody>' + incidents + '</tbody></table></div></section>' +
    '<section class="public-status-panel"><div class="public-status-panel-heading"><div><h2>Updates</h2><p>Published incident communications.</p></div></div><div class="public-status-updates">' + updates + '</div></section>' +
    '<footer class="public-status-footer">Powered by OGNIVAR Monitor <span>·</span> Reporting window: ' + esc(page.window || window) + '</footer></main>';
}
