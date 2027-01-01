import { apiRequest, ApiError } from './api/client.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const title = (value = '') => String(value).replaceAll('_', ' ').replace(/\b\w/g, (char) => char.toUpperCase());
const time = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : '—';

export async function fetchIncidentDetail(token, incidentId) {
  return apiRequest('/incidents/' + encodeURIComponent(incidentId), { token });
}
export async function acknowledgeIncident(token, incidentId) {
  return apiRequest('/incidents/' + encodeURIComponent(incidentId) + '/acknowledge', { token, method: 'POST' });
}
export async function fetchIncidentUpdates(token, incidentId) {
  const result = await apiRequest('/incidents/' + encodeURIComponent(incidentId) + '/updates', { token });
  return Array.isArray(result) ? result : [];
}
export async function fetchIncidentPostmortem(token, incidentId) {
  return apiRequest('/incidents/' + encodeURIComponent(incidentId) + '/postmortem', { token });
}
export async function fetchPostmortem(token, postmortemId) {
  return apiRequest('/postmortems/' + encodeURIComponent(postmortemId), { token });
}

export function renderIncidentDetail(incident, serviceName, updates = [], postmortem = null, error = '', canWrite = true) {
  if (error) return '<div class="workspace-alert" role="alert">' + esc(error) + ' <a href="#/incidents">Back to incidents</a></div>';
  if (!incident) return '<div class="workspace-loading">Select an incident to view its details.</div>';
  const events = [...(incident.events || [])].sort((a,b) => new Date(a.created_at) - new Date(b.created_at));
  const timeline = events.length ? events.map((event) => '<article class="incident-event"><span class="incident-event-dot"></span><div><div class="incident-event-heading"><strong>' + esc(title(event.event_type)) + '</strong><time>' + esc(time(event.created_at)) + '</time></div><p>' + esc(event.message) + '</p></div></article>').join('') : '<p class="incident-empty">No timeline events are available.</p>';
  const deployments = (incident.deployments || []).map(({ deployment, correlation_type, correlated_at }) => '<tr><td><strong>' + esc(deployment.repository) + '</strong><small class="table-subtitle">' + esc(deployment.sha || deployment.ref || 'Deployment') + '</small></td><td>' + esc(title(deployment.state)) + '</td><td>' + esc(title(correlation_type)) + '</td><td>' + esc(time(correlated_at)) + '</td><td>' + (deployment.target_url ? '<a href="' + esc(deployment.target_url) + '" target="_blank" rel="noopener noreferrer">Open</a>' : '—') + '</td></tr>').join('') || '<tr><td colspan="5" class="empty-cell">No temporally correlated deployments.</td></tr>';
  const updateRows = updates.length ? updates.map((item) => '<article class="incident-update"><div class="incident-event-heading"><strong>' + esc(item.title || 'Incident update') + '</strong><time>' + esc(time(item.created_at || item.published_at)) + '</time></div><p>' + esc(item.message || item.body || item.content || '') + '</p></article>').join('') : '<p class="incident-empty">No published incident updates.</p>';
  const actions = postmortem?.actions?.length ? postmortem.actions.map((action) => '<tr><td><strong>' + esc(action.title) + '</strong><small class="table-subtitle">' + esc(action.description || 'Corrective action') + '</small></td><td>' + esc(title(action.status)) + '</td><td>' + esc(action.assignee_user_id || 'Unassigned') + '</td><td>' + esc(time(action.due_at)) + '</td></tr>').join('') : '<tr><td colspan="4" class="empty-cell">No corrective actions recorded.</td></tr>';
  const postmortemBlock = postmortem ? '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Postmortem</h2><p>' + esc(title(postmortem.status)) + ' · ' + esc(postmortem.title) + '</p></div></div><div class="incident-postmortem-body">' + ['summary','impact','root_cause','contributing_factors','detection','resolution','lessons_learned'].filter((key) => postmortem[key]).map((key) => '<div><span class="workspace-eyebrow">' + esc(title(key)) + '</span><p>' + esc(postmortem[key]) + '</p></div>').join('') + '</div><div class="workspace-panel-heading"><div><h2>Corrective actions</h2><p>Tracked follow-up work from this incident</p></div></div><div class="workspace-table-wrap"><table><thead><tr><th>Action</th><th>Status</th><th>Assignee</th><th>Due</th></tr></thead><tbody>' + actions + '</tbody></table></div></section>' : (incident.status === 'resolved' ? '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Postmortem</h2><p>No postmortem has been created for this incident.</p></div>' + (canWrite ? '<button class="workspace-button secondary" data-action="create-postmortem">Create draft</button>' : '') + '</div></section>' : '');
  const canAck = canWrite && incident.status === 'open';
  return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">INCIDENT RESPONSE</span><h1>' + esc(serviceName || 'Service incident') + '</h1><p>Incident ' + esc(incident.id) + ' · Started ' + esc(time(incident.started_at)) + '</p></div><div class="service-actions"><a class="workspace-button secondary" href="#/incidents">← Incidents</a>' + (canAck ? '<button class="workspace-button primary" data-action="acknowledge-incident">Acknowledge</button>' : '') + '</div></div>' +
    '<section class="workspace-metrics"><article class="workspace-metric"><span class="metric-label">Status</span><strong class="metric-value"><span class="status-pill ' + esc(incident.status) + '"><i></i>' + esc(title(incident.status)) + '</span></strong><span class="metric-helper">Current response state</span></article><article class="workspace-metric"><span class="metric-label">Failure count</span><strong class="metric-value">' + incident.failure_count + '</strong><span class="metric-helper">Consecutive failed checks</span></article><article class="workspace-metric"><span class="metric-label">Acknowledged</span><strong class="metric-value">' + esc(time(incident.acknowledged_at)) + '</strong><span class="metric-helper">Responder acknowledgement</span></article><article class="workspace-metric"><span class="metric-label">Resolved</span><strong class="metric-value">' + esc(time(incident.resolved_at)) + '</strong><span class="metric-helper">Automatic recovery threshold</span></article></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Event timeline</h2><p>Auditable incident lifecycle events</p></div></div><div class="incident-timeline">' + timeline + '</div></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Correlated deployments</h2><p>Temporal correlation is context, not proof of cause</p></div></div><div class="workspace-table-wrap"><table><thead><tr><th>Repository</th><th>State</th><th>Correlation</th><th>Observed</th><th>Link</th></tr></thead><tbody>' + deployments + '</tbody></table></div></section>' +
    '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Incident communications</h2><p>Published status-page updates</p></div></div><div class="incident-updates">' + updateRows + '</div></section>' + postmortemBlock;
}
