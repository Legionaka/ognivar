import { apiRequest, ApiError } from './api/client.js';
import { hasRoleScope } from './permissions.js';

const esc = (value = '') => String(value).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
const date = (value) => value ? new Intl.DateTimeFormat(undefined, { dateStyle:'medium', timeStyle:'short' }).format(new Date(value)) : '—';
const title = (s) => s.replace(/[-_/]/g,' ').replace(/\b\w/g,(c)=>c.toUpperCase());
const val = (v) => v == null || v === '' ? '—' : typeof v === 'boolean' ? (v ? 'Yes' : 'No') : typeof v === 'object' ? JSON.stringify(v) : String(v);
const route = (path) => {
  if (path === 'postmortems') return { title:'Postmortems', description:'Incident reviews and corrective actions.', requests:[['Postmortems','/postmortems?limit=100']] };
  if (path === 'postmortems/new') return { title:'Create postmortem draft', description:'Create a draft for a resolved incident.', create:'postmortem-new', data:[] };
  let detail = path.match(/^postmortems\/([^/]+)$/);\n  if (detail) return { title:'Postmortem detail', description:'Review findings and follow-up actions.', requests:[['Postmortem','/postmortems/'+encodeURIComponent(detail[1])]] };
  if (path === 'deployments') return { title:'Deployments', description:'Deployment activity linked to monitored services.', requests:[['Deployments','/deployments']] };
  let deployment = path.match(/^deployments\/([^/]+)$/);\n  if (deployment) return { title:'Deployment detail', description:'Deployment metadata and service correlation.', requests:[['Deployment','/deployments/'+encodeURIComponent(deployment[1])]] };
  if (path === 'notifications/webhooks') return { title:'Webhook endpoints', description:'Manage outbound event destinations.', requests:[['Webhook endpoints','/webhook-endpoints']], create:'webhook' };
  if (path === 'notifications/deliveries') return { title:'Notification deliveries', description:'Inspect delivery attempts and retry eligible failures.', requests:[['Delivery summary','/notification-deliveries/summary'],['Recent deliveries','/notification-deliveries?limit=100']] };
  if (path === 'notifications/preferences') return { title:'Notification preferences', description:'Your personal notification routing preferences.', requests:[['Preferences','/notification-preferences/me']], create:'preferences' };
  if (path === 'status-pages') return { title:'Status pages', description:'Manage public status pages for selected services.', requests:[['Status pages','/status-pages']], create:'status-page' };
  let publicStatus = path.match(/^status\/([^/]+)$/);\n  if (publicStatus) return { title:'Public status page', description:'Public service health and incident information.', requests:[['Public status','/public/status-pages/'+encodeURIComponent(publicStatus[1])+'?window=24h']] };
  if (path === 'settings/members') return { title:'Members and invitations', description:'Organisation access and pending invitations.', requests:[['Members','/members'],['Invitations','/invitations']], create:'invitation' };
  if (path === 'settings/api-keys') return { title:'API keys', description:'Scoped credentials for services and automation.', requests:[['API keys','/api-keys']], create:'api-key' };
  if (path === 'settings/github') return { title:'GitHub integrations', description:'Repository connections and deployment events.', requests:[['Integrations','/github-integrations']], create:'github' };
  if (path === 'settings/security') return { title:'Account security', description:'Two-factor authentication and recovery options.', requests:[['MFA status','/auth/mfa/status']] };
  if (path === 'settings/audit-log') return { title:'Audit log', description:'Recorded organisation and credential activity.', requests:[['Audit events','/audit-events?limit=100']] };
  let m = path.match(/^services\/([^/]+)\/telemetry$/);
  if (m) return { title:'Service telemetry', description:'Metrics ingested for this monitored service.', requests:[['Telemetry metrics','/services/'+encodeURIComponent(m[1])+'/telemetry/metrics']] };
  m = path.match(/^services\/([^/]+)\/escalation$/);
  if (m) return { title:'Escalation policy', description:'Escalation configuration for this service.', requests:[['Escalation policy','/services/'+encodeURIComponent(m[1])+'/escalation-policy']] };
  m = path.match(/^services\/([^/]+)\/settings$/);
  if (m) return { title:'Service settings', description:'Current monitoring configuration.', requests:[['Service','/services/'+encodeURIComponent(m[1])]] };
  m = path.match(/^services\/([^/]+)\/slos$/);
  if (m) return { title:'Service objectives', description:'SLOs configured for this service.', requests:[['SLOs','/services/'+encodeURIComponent(m[1])+'/slos?limit=100']] };
  m = path.match(/^slos\/([^/]+)\/alert-policies$/);
  if (m) return { title:'SLO alert policies', description:'Alert policies and evaluation state for this objective.', sloId:m[1] };
  return null;
};

export function isOperationsRoute(path) { return Boolean(route(path) || path === 'services/new'); }

export async function loadOperationsPage(token, path) {
  if (path === 'services/new') return { path, data:[], title:'Add service', description:'Register a real endpoint for monitoring.' };
  if (path === 'postmortems/new') return { path, data:[], title:'Create postmortem draft', description:'Create a draft for a resolved incident.', create:'postmortem-new' };
  const config = route(path);
  if (!config) return null;
  if (config.sloId) {
    const services = await apiRequest('/services?limit=200', { token });
    const objectives = await Promise.all((Array.isArray(services) ? services : []).map(async (service) => ({ service, slos: await apiRequest('/services/'+encodeURIComponent(service.id)+'/slos?limit=200', { token }).catch(() => []) })));
    const match = objectives.find((entry) => entry.slos.some((slo) => slo.id === config.sloId));
    if (!match) throw new ApiError('The requested SLO could not be found.', { status:404 });
    const policies = await apiRequest('/services/'+encodeURIComponent(match.service.id)+'/slos/'+encodeURIComponent(config.sloId)+'/alert-policies', { token });
    return { path, title:config.title, description:config.description, data:[['Alert policies',policies]] };
  }
  const results = await Promise.all(config.requests.map(async ([label, endpoint]) => [label, await apiRequest(endpoint, { token })]));
  return { path, title:config.title, description:config.description, create:config.create || null, data:results };
}

function scalarTable(items, path = '') {
  if (!Array.isArray(items)) return null;
  if (!items.length) return '<div class="operations-empty">No records returned by the API.</div>';
  const rows = items.map((item) => item && typeof item === 'object' ? item : { value:item });
  const preferred = ['name','title','slug','status','enabled','current_status','service_name','repository','key_prefix','scopes','created_at','updated_at','last_used_at','started_at','completed_at','published_at','url','id'];
  const keys = [...new Set([...preferred.filter((k)=>rows.some((r)=>k in r)), ...rows.flatMap((r)=>Object.keys(r))])].slice(0,7);
  return '<div class="workspace-table-wrap"><table><thead><tr>'+keys.map((k)=>'<th>'+esc(title(k))+'</th>').join('')+'</tr></thead><tbody>'+rows.map((r)=>'<tr>'+keys.map((k)=>{ const raw=esc(k.endsWith('_at') ? date(r[k]) : val(r[k])); if(k==='slug' && path==='status-pages') return '<td><a href="#/status/'+encodeURIComponent(r[k])+'">'+raw+' ↗</a></td>'; if(k==='id' && path==='postmortems') return '<td><a href="#/postmortems/'+encodeURIComponent(r[k])+'">'+raw+'</a></td>'; if(k==='id' && path==='deployments') return '<td><a href="#/deployments/'+encodeURIComponent(r[k])+'">'+raw+'</a></td>'; return '<td>'+raw+'</td>'; }).join('')+'</tr>').join('')+'</tbody></table></div>';
}

function objectView(value, resultPath = '') {
  if (Array.isArray(value)) return scalarTable(value, resultPath);
  if (!value || typeof value !== 'object') return '<p class="operations-value">'+esc(val(value))+'</p>';
  const entries = Object.entries(value);
  return '<div class="operations-facts">'+entries.map(([k,v])=>'<div class="operations-fact"><span>'+esc(title(k))+'</span><strong>'+esc(k.endsWith('_at') ? date(v) : val(v))+'</strong></div>').join('')+'</div>';
}

function createForm(kind, initial = {}) {
  if (kind === 'service') return '<form class="operations-form" data-operation-form="service"><label>Service name<input name="name" required minlength="2" maxlength="120"></label><label>HTTPS endpoint URL<input name="url" type="url" required placeholder="https://example.com/health"></label><label>Description<input name="description" maxlength="500"></label><div class="operations-form-grid"><label>Check interval (seconds)<input name="monitor_interval_seconds" type="number" min="30" max="3600" value="60"></label><label>Timeout (seconds)<input name="timeout_seconds" type="number" min="1" max="30" step="0.5" value="8"></label><label>Failure threshold<input name="failure_threshold" type="number" min="1" max="10" value="2"></label><label>Recovery threshold<input name="recovery_threshold" type="number" min="1" max="10" value="2"></label></div><button class="workspace-button primary" type="submit">Create service</button></form>';
  if (kind === 'status-page') return '<form class="operations-form" data-operation-form="status-page"><label>Page name<input name="name" required minlength="2" maxlength="120"></label><label>Public slug<input name="slug" required minlength="2" maxlength="63" pattern="[a-z0-9][a-z0-9-]*[a-z0-9]" placeholder="system-status"></label><label>Description<input name="description" maxlength="500"></label><label>Service IDs (comma separated)<input name="service_ids" placeholder="Paste service IDs"></label><button class="workspace-button primary" type="submit">Create status page</button></form>';
  if (kind === 'api-key') return '<form class="operations-form" data-operation-form="api-key"><label>Key name<input name="name" required minlength="2" maxlength="120"></label><p class="operations-note">The API issues the key using only scopes your current credential is permitted to grant. The full key is shown once.</p><button class="workspace-button primary" type="submit">Create API key</button></form>';
  if (kind === 'webhook') return '<form class="operations-form" data-operation-form="webhook"><label>Endpoint name<input name="name" required minlength="2" maxlength="120"></label><label>HTTPS destination URL<input name="url" type="url" required placeholder="https://example.com/ognivar-events"></label><label>Event types (comma separated)<input name="event_types" value="incident.opened,incident.acknowledged,incident.resolved"></label><button class="workspace-button primary" type="submit">Create webhook</button></form>';
  if (kind === 'github') return '<form class="operations-form" data-operation-form="github"><label>Service ID<input name="service_id" required></label><label>Repository (owner/name)<input name="repository" required pattern="[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"></label><button class="workspace-button primary" type="submit">Connect repository</button></form>';
  if (kind === 'invitation') return '<form class="operations-form" data-operation-form="invitation"><label>Email address<input name="email" type="email" required></label><label>Role<select name="role"><option value="member">Member</option><option value="admin">Admin</option><option value="viewer">Viewer</option></select></label><button class="workspace-button primary" type="submit">Create invitation</button></form>';
  if (kind === 'postmortem-new') return '<form class="operations-form" data-operation-form="postmortem-new"><label>Resolved incident ID<input name="incident_id" required></label><label>Postmortem title<input name="title" required maxlength="160"></label><button class="workspace-button primary" type="submit">Create draft</button></form>';
  if (kind === 'postmortem-edit') return '<form class="operations-form" data-operation-form="postmortem-edit" data-resource-id="'+esc(initial.id)+'"><label>Title<input name="title" required maxlength="160" value="'+esc(initial.title || '')+'"></label>'+['summary','impact','root_cause','contributing_factors','detection','resolution','lessons_learned'].map((field)=>'<label>'+esc(title(field))+'<textarea name="'+field+'" rows="3">'+esc(initial[field] || '')+'</textarea></label>').join('')+'<button class="workspace-button primary" type="submit">Save postmortem</button></form>';
  if (kind === 'postmortem-action') return '<form class="operations-form" data-operation-form="postmortem-action" data-resource-id="'+esc(initial.id)+'"><label>Corrective action<input name="title" required maxlength="160"></label><label>Description<textarea name="description" rows="3"></textarea></label><label>Assignee user ID<input name="assignee_user_id"></label><label>Due date<input name="due_at" type="datetime-local"></label><button class="workspace-button primary" type="submit">Add action</button></form>';
  if (kind === 'postmortem-publish') return '<form class="operations-form" data-operation-form="postmortem-publish" data-resource-id="'+esc(initial.id)+'"><p class="operations-note">Publishing makes this postmortem available through the API.</p><button class="workspace-button primary" type="submit">Publish postmortem</button></form>';
  if (kind === 'preferences') return '<form class="operations-form" data-operation-form="preferences"><label class="operations-check"><input name="incident_notifications_enabled" type="checkbox"> Email incident notifications</label><label class="operations-check"><input name="slo_alert_notifications_enabled" type="checkbox"> Email SLO alert notifications</label><p class="operations-note">Email delivery must be configured by the operator before enabling either option.</p><button class="workspace-button primary" type="submit">Save preferences</button></form>';
  return '';
}

export function renderOperationsPage(result, error = '', role = 'owner') {
  if (error) return '<div class="workspace-alert" role="alert">'+esc(error)+'</div>';
  if (!result) return '<div class="workspace-loading">This page is not available.</div>';
  if (result.path === 'services/new') return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">MONITORING</span><h1>Add service</h1><p>'+esc(result.description)+'</p></div><a class="workspace-button secondary" href="#/services">← Services</a></div><section class="workspace-panel"><div class="workspace-panel-heading"><h2>Service configuration</h2></div>'+createForm('service')+'</section>';
  const config = route(result.path);
  let body = result.data.map(([label, value])=>'<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>'+esc(label)+'</h2><p>Live data from OGNIVAR API</p></div></div>'+objectView(value, result.path)+'</section>').join('');
  if (result.path.startsWith('postmortems/') && result.path !== 'postmortems/new' && result.data?.[0]?.[1]) {
    const pm = result.data[0][1];
    const canWrite = hasRoleScope(role, 'monitor:write');
    body += '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Corrective actions</h2><p>' + esc((pm.actions || []).length) + ' recorded actions</p></div></div>' + objectView(pm.actions || []) + (canWrite && pm.status === 'draft' ? createForm('postmortem-action', pm) : '') + '</section>';
    if (canWrite && pm.status === 'draft') {
      body += '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Edit postmortem</h2><p>Update the review document.</p></div></div>' + createForm('postmortem-edit', pm) + '</section><section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>Publication</h2><p>Publish the completed review.</p></div></div>' + createForm('postmortem-publish', pm) + '</section>';
    }
  }
  if (result.create) {
    let formMarkup = createForm(result.create);
    if (result.create === 'invitation' && role === 'admin') {
      formMarkup = formMarkup.replace('<option value="admin">Admin</option>', '');
    }
    body += '<section class="workspace-panel"><div class="workspace-panel-heading"><div><h2>' + (result.create === 'preferences' ? 'Update preferences' : result.create === 'postmortem-new' ? 'New postmortem' : 'Create') + '</h2><p>Changes are submitted to the authenticated API.</p></div></div>' + formMarkup + '</section>';
  }
  if (result.path === 'notifications/preferences' && result.data?.[0]?.[1]) { const pref=result.data[0][1]; body=body.replace('name="incident_notifications_enabled" type="checkbox"','name="incident_notifications_enabled" type="checkbox" '+(pref.incident_notifications_enabled?'checked':'' )).replace('name="slo_alert_notifications_enabled" type="checkbox"','name="slo_alert_notifications_enabled" type="checkbox" '+(pref.slo_alert_notifications_enabled?'checked':'')); }
  const headingAction = result.path === 'postmortems' && hasRoleScope(role, 'monitor:write') ? '<a class="workspace-button primary" href="#/postmortems/new">＋ Create draft</a>' : '<button class="workspace-button secondary" data-action="refresh">↻ Refresh</button>';
  return '<div class="workspace-page-heading"><div><span class="workspace-eyebrow">ORGANISATION</span><h1>'+esc(result.title)+'</h1><p>'+esc(result.description)+'</p></div>'+headingAction+'</div>'+body;
}

export async function submitOperationsForm(event, token) {
  const form = event.target.closest('form[data-operation-form]');
  if (!form) return false;
  event.preventDefault();
  const data = Object.fromEntries(new FormData(form).entries());
  const kind = form.dataset.operationForm;
  let path = '', body = {}, method = 'POST';
  if (kind === 'service') {
    path = '/services';
    body = { name:data.name.trim(), url:data.url.trim(), description:data.description.trim() || null, monitor_interval_seconds:Number(data.monitor_interval_seconds), timeout_seconds:Number(data.timeout_seconds), failure_threshold:Number(data.failure_threshold), recovery_threshold:Number(data.recovery_threshold), flapping_detection_enabled:true, flapping_window_seconds:600, flapping_transition_threshold:4 };
  } else if (kind === 'status-page') {
    path = '/status-pages';
    body = { name:data.name.trim(), slug:data.slug.trim(), description:data.description.trim() || null, service_ids:data.service_ids.split(',').map(x=>x.trim()).filter(Boolean), enabled:true };
  } else if (kind === 'api-key') {
    path = '/api-keys'; body = { name:data.name.trim() };
  } else if (kind === 'webhook') {
    path = '/webhook-endpoints'; body = { name:data.name.trim(), url:data.url.trim(), event_types:data.event_types.split(',').map(x=>x.trim()).filter(Boolean) };
  } else if (kind === 'github') {
    path = '/github-integrations'; body = { service_id:data.service_id.trim(), repository:data.repository.trim() };
  } else if (kind === 'preferences') {
    path = '/notification-preferences/me'; method = 'PUT'; body = { incident_notifications_enabled:form.elements.incident_notifications_enabled.checked, slo_alert_notifications_enabled:form.elements.slo_alert_notifications_enabled.checked };
  } else if (kind === 'invitation') {
    path = '/invitations'; body = { email:data.email.trim(), role:data.role };
  } else if (kind === 'postmortem-new') {
    path = '/incidents/'+encodeURIComponent(data.incident_id.trim())+'/postmortem'; body = { title:data.title.trim() };
  } else if (kind === 'postmortem-edit') {
    path = '/postmortems/'+encodeURIComponent(form.dataset.resourceId); method = 'PATCH'; body = Object.fromEntries(['title','summary','impact','root_cause','contributing_factors','detection','resolution','lessons_learned'].map((field)=>[field, data[field]?.trim() || null]));
  } else if (kind === 'postmortem-action') {
    path = '/postmortems/'+encodeURIComponent(form.dataset.resourceId)+'/actions'; body = { title:data.title.trim(), description:data.description.trim() || null, assignee_user_id:data.assignee_user_id.trim() || null, due_at:data.due_at ? new Date(data.due_at).toISOString() : null };
  } else if (kind === 'postmortem-publish') {
    path = '/postmortems/'+encodeURIComponent(form.dataset.resourceId)+'/publish';
  } else return false;
  try {
    const result = await apiRequest(path, { token, method, body });
    if (kind === 'invitation' && result?.token) window.alert('Copy this invitation token and send it securely:\n\n'+result.token);
    if (kind === 'api-key') {
      const key = result?.key || '';
      window.alert(key ? 'Copy this API key now. It will not be shown again:\n\n'+key : 'API key created. The full key is only returned once.');
    } else if (kind === 'webhook') {
      const secret = result?.secret || result?.signing_secret || result?.webhook_secret || '';
      if (secret) window.alert('Copy this webhook secret now. It will not be shown again:\n\n'+secret);
    }
    form.reset();
    window.dispatchEvent(new CustomEvent('ognivar:operations-updated'));
  } catch (error) {
    const notice = form.querySelector('[data-form-error]') || document.createElement('p');
    notice.dataset.formError = 'true'; notice.className = 'workspace-alert'; notice.textContent = error instanceof ApiError ? error.message : 'The request could not be completed.';
    if (!notice.parentNode) form.append(notice);
  }
  return true;
}
