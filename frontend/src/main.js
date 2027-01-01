import './auth.css';
import './workspace.css';
import './public-status.css';
import { fetchPublicStatusPage, renderPublicStatusPage } from './public-status.js';
import { renderWorkspace } from './workspace.js';
import { auth } from './api/auth.js';
import { getSession, subscribeSession } from './api/session.js';
import { resolveApplicationView } from './routing.js';

const root = document.querySelector('#app');
let challenge = null;
let busy = false;
let notice = null;
let disposeWorkspace = null;
let publicStatusRequest = 0;

const esc = (value = '') => String(value).replace(/[&<>"']/g, (char) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
}[char]));

function route() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, query = ''] = raw.split('?');
  return { path: path || 'sign-in', params: new URLSearchParams(query) };
}

function go(path, params = {}) {
  const query = new URLSearchParams(params).toString();
  location.hash = `#/${path}${query ? `?${query}` : ''}`;
}

function brand() {
  return `<a class="brand" href="#/sign-in" aria-label="OGNIVAR Monitor sign in">
    <span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32"><path d="M23.8 13.1a8.5 8.5 0 1 1-5-5.1"/><path d="M8.5 16.5h4l2-4 3 7 2-3h4"/><path d="m24 4 .9 2.5 2.5.9-2.5.9-.9 2.5-.9-2.5-2.5-.9 2.5-.9z"/></svg></span>
    <span>OGNIVAR<small>MONITOR</small></span></a>`;
}

function shell(title, description, body) {
  root.innerHTML = `<main class="auth-shell">
    <section class="visual-panel" aria-label="OGNIVAR Monitor">
      <div class="visual-grid"></div><div class="visual-orbit orbit-one"></div><div class="visual-orbit orbit-two"></div>
      <div class="visual-top">${brand()}<span class="system-label"><i></i> RELIABILITY OPERATIONS</span></div>
      <div class="visual-copy"><span class="eyebrow">CLARITY WHEN IT MATTERS</span><h2>Know when your services are healthy.<br><span>Understand when they are not.</span></h2><p>One place to monitor uptime, investigate incidents and keep your systems dependable.</p></div>
      <div class="visual-footer"><span>OGNIVAR MONITOR</span><span>BUILT FOR RELIABILITY</span></div>
    </section>
    <section class="form-panel"><div class="mobile-brand">${brand()}</div><div class="form-wrap">
      <div class="form-heading"><span class="eyebrow">SECURE WORKSPACE ACCESS</span><h1>${esc(title)}</h1><p>${esc(description)}</p></div>
      ${notice ? `<div class="notice ${notice.type}" role="status">${esc(notice.text)}</div>` : ''}
      ${body}
      <p class="legal">Protected access to your organisation workspace.</p>
    </div></section>
  </main>`;
  root.querySelectorAll('form').forEach((form) => form.addEventListener('submit', handleSubmit));
  root.querySelectorAll('[data-nav]').forEach((link) => link.addEventListener('click', (event) => {
    event.preventDefault(); go(link.dataset.nav);
  }));
}

function field(label, name, type = 'text', options = {}) {
  const { autocomplete = '', placeholder = '', required = true, value = '' } = options;
  return `<label class="field"><span>${esc(label)}</span><input name="${esc(name)}" type="${esc(type)}" ${required ? 'required' : ''} autocomplete="${esc(autocomplete)}" placeholder="${esc(placeholder)}" value="${esc(value)}" ${type === 'password' ? 'minlength="1"' : ''}></label>`;
}

function submitButton(label) {
  return `<button class="primary-button" type="submit" ${busy ? 'disabled' : ''}>${busy ? '<span class="spinner"></span>' : ''}${esc(label)}</button>`;
}

function signInView() {
  const session = getSession();
  if (session) return signedInView(session);
  shell('Welcome back', 'Sign in to check on your services.', `
    <form data-form="sign-in" novalidate>
      ${field('Organisation slug', 'organization_slug', 'text', { autocomplete: 'organization', placeholder: 'your-organisation' })}
      ${field('Email address', 'email', 'email', { autocomplete: 'email', placeholder: 'you@company.com' })}
      ${field('Password', 'password', 'password', { autocomplete: 'current-password', placeholder: 'Enter your password' })}
      <div class="field-meta"><a href="#/forgot-password">Forgot password?</a></div>
      ${submitButton('Sign in')}
    </form>
    <p class="form-foot">Need access? Ask your organisation owner or administrator for an invitation.</p>
  `);
}

function mfaView() {
  shell('Verify it’s you', 'Enter your authenticator code or a recovery code to finish signing in.', `
    <form data-form="mfa">
      ${field('Authentication code', 'code', 'text', { autocomplete: 'one-time-code', placeholder: '6-digit code' })}
      ${submitButton('Verify and continue')}
    </form>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
}

function forgotView() {
  shell('Reset your password', 'Enter the email address associated with your account. If an eligible account exists, we’ll send a reset link.', `
    <form data-form="forgot">
      ${field('Email address', 'email', 'email', { autocomplete: 'email', placeholder: 'you@company.com' })}
      ${submitButton('Send reset link')}
    </form>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
}

function resetView(params) {
  const token = params.get('token') || '';
  shell('Choose a new password', 'Use a strong password you have not used elsewhere.', `
    <form data-form="reset" data-token="${esc(token)}">
      ${field('New password', 'password', 'password', { autocomplete: 'new-password', placeholder: 'At least 12 characters' })}
      ${field('Confirm new password', 'repeat', 'password', { autocomplete: 'new-password', placeholder: 'Enter it again' })}
      ${submitButton('Update password')}
    </form>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
}

function verifyView(params) {
  shell('Verify your email', 'Confirming your email address helps protect your organisation account.', `
    <div class="status-panel"><span class="status-icon">✓</span><p>Use the verification link from the email sent by your organisation.</p>
    <button class="secondary-button" id="verify-email" type="button">Verify email address</button></div>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
  root.querySelector('#verify-email').addEventListener('click', async () => {
    try { await auth.confirmEmailVerification(params.get('token') || ''); notice = { type: 'success', text: 'Your email address has been verified. You can now sign in.' }; }
    catch (error) { notice = { type: 'error', text: error.message }; }
    render();
  });
}

function setupView() {
  shell('Workspace setup', 'First-owner provisioning is handled securely by an OGNIVAR operator.', `
    <div class="status-panel"><span class="status-icon">i</span><p>This browser application never receives the owner-bootstrap credential. Ask your system operator to provision the first organisation owner. Once your account is ready, sign in with your organisation slug and account credentials.</p></div>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
}

function invitationView(params) {
  shell('Accept invitation', 'Complete your account setup to join your organisation.', `
    <form data-form="invitation" data-token="${esc(params.get('token') || '')}">
      ${field('Display name', 'display_name', 'text', { autocomplete: 'name', placeholder: 'Your name' })}
      ${field('Password', 'password', 'password', { autocomplete: 'new-password', placeholder: 'At least 12 characters' })}
      ${field('Authenticator code (if required)', 'mfa_code', 'text', { autocomplete: 'one-time-code', placeholder: '6-digit code', required: false })}
      ${submitButton('Accept invitation')}
    </form>
    <p class="form-foot"><a href="#/sign-in" data-nav="sign-in">Back to sign in</a></p>
  `);
}

function signedInView(session) {
  disposeWorkspace?.();
  disposeWorkspace = renderWorkspace(root, session, async () => {
    try {
      await auth.signOut();
      notice = { type: 'success', text: 'You have been signed out.' };
      go('sign-in');
    } catch (error) {
      notice = { type: 'error', text: error.message || 'Sign out failed.' };
      go('sign-in');
    }
  });
}

async function handleSubmit(event) {
  event.preventDefault();
  if (busy) return;
  const form = event.currentTarget;
  const data = Object.fromEntries(new FormData(form).entries());
  const kind = form.dataset.form;
  busy = true; notice = null; render();
  try {
    if (kind === 'sign-in') {
      const result = await auth.signIn(data);
      if (result.mfa_required) { challenge = { token: result.challenge_token, expires_at: result.expires_at }; go('mfa'); }
      else { challenge = null; notice = { type: 'success', text: 'You have signed in successfully.' }; render(); }
    } else if (kind === 'mfa') {
      if (!challenge || Date.parse(challenge.expires_at) <= Date.now()) throw new Error('Your sign-in challenge expired. Please sign in again.');
      await auth.verifyMfa({ challenge_token: challenge.token, code: data.code });
      challenge = null; notice = { type: 'success', text: 'You have signed in successfully.' }; go('sign-in');
    } else if (kind === 'forgot') {
      await auth.requestPasswordReset(data.email);
      notice = { type: 'success', text: 'If an eligible account exists, a password reset message has been queued.' }; render();
    } else if (kind === 'reset') {
      if (data.password !== data.repeat) throw new Error('The passwords do not match.');
      if (data.password.length < 12) throw new Error('Use at least 12 characters for your new password.');
      await auth.confirmPasswordReset({ token: form.dataset.token, password: data.password });
      notice = { type: 'success', text: 'Your password has been reset. Sign in with your new password.' }; go('sign-in');
    } else if (kind === 'invitation') {
      if (data.password.length < 12) throw new Error('Use at least 12 characters for your password.');
      const session = await auth.acceptInvitation({ token: form.dataset.token, password: data.password, display_name: data.display_name, ...(data.mfa_code ? { mfa_code: data.mfa_code } : {}) });
      notice = { type: 'success', text: `Invitation accepted. Welcome to ${session.organization?.name || 'your organisation'}.` }; go('sign-in');
    }
  } catch (error) {
    notice = { type: 'error', text: error.message || 'Something went wrong. Please try again.' };
    render();
  } finally {
    busy = false;
    render();
  }
}

function renderPublicStatus(slug, params) {
  if (disposeWorkspace) { disposeWorkspace(); disposeWorkspace = null; }
  const requestId = ++publicStatusRequest;
  let window = ['24h', '7d', '30d'].includes(params.get('window')) ? params.get('window') : '24h';
  const load = async () => {
    root.innerHTML = '<main class="public-status-shell"><div class="public-status-loading" role="status">Loading public service status…</div></main>';
    try {
      const page = await fetchPublicStatusPage(slug, window);
      if (requestId !== publicStatusRequest || route().path !== 'status/' + slug) return;
      root.innerHTML = renderPublicStatusPage(page, window);
      root.querySelector('#public-status-window')?.addEventListener('change', (event) => {
        const next = event.currentTarget.value;
        go('status/' + slug, { window: next });
      });
    } catch (error) {
      if (requestId !== publicStatusRequest || route().path !== 'status/' + slug) return;
      root.innerHTML = '<main class="public-status-shell"><a class="public-status-brand" href="#/sign-in">OGNIVAR MONITOR</a><section class="public-status-panel"><div class="public-status-panel-heading"><div><h1>Status page unavailable</h1><p>' + esc(error.message || 'This public status page could not be found.') + '</p></div></div></section></main>';
    }
  };
  load();
}

function render() {
  const session = getSession();
  if (!session && disposeWorkspace) { disposeWorkspace(); disposeWorkspace = null; }
  const { path, params } = route();
  const view = resolveApplicationView({ hasSession: Boolean(session), workspaceMounted: Boolean(disposeWorkspace), path });
  if (view === 'public-status') return renderPublicStatus(path.startsWith('status/') ? path.slice('status/'.length) : '', params);
  if (view === 'workspace-mounted') return;
  if (view === 'workspace') { signedInView(session); return; }
  if (path === 'mfa' || path === 'sign-in/two-factor') return challenge ? mfaView() : (notice = { type: 'error', text: 'Sign in first to complete verification.' }, signInView());
  if (path === 'forgot-password') return forgotView();
  if (path === 'reset-password') return resetView(params);
  if (path === 'verify-email') return verifyView(params);
  if (path === 'accept-invitation') return invitationView(params);
  if (path === 'setup') return setupView();
  signInView();
}

window.addEventListener('hashchange', render);
subscribeSession(() => { if (route().path === 'sign-in') render(); });
if (!location.hash) go('sign-in');
else render();
