import { apiRequest } from './client.js';
import { clearSession, getAccessToken, setSession } from './session.js';

const authenticated = (path, options = {}) => apiRequest(path, {
  ...options,
  token: options.token ?? getAccessToken(),
});

const isMfaChallenge = (value) => value?.mfa_required === true && typeof value.challenge_token === 'string';

export const auth = {
  /** Returns an AuthSessionOut or an MFAChallengeOut, matching POST /auth/login. */
  async signIn({ organization_slug, email, password }) {
    const result = await apiRequest('/auth/login', {
      method: 'POST',
      body: { organization_slug, email, password },
    });
    if (!isMfaChallenge(result)) setSession(result);
    return result;
  },

  /** Exchanges the short-lived login challenge for a bearer session. */
  async verifyMfa({ challenge_token, code }) {
    const result = await apiRequest('/auth/mfa/verify', {
      method: 'POST',
      body: { challenge_token, code },
    });
    setSession(result);
    return result;
  },

  currentIdentity: () => authenticated('/auth/me'),

  async signOut() {
    try {
      if (getAccessToken()) await authenticated('/auth/logout', { method: 'POST' });
    } finally {
      clearSession();
    }
  },

  requestPasswordReset: (email) => apiRequest('/auth/password-reset/request', {
    method: 'POST', body: { email },
  }),

  confirmPasswordReset: ({ token, password }) => apiRequest('/auth/password-reset/confirm', {
    method: 'POST', body: { token, password },
  }),

  requestEmailVerification: () => authenticated('/auth/email-verification/request', {
    method: 'POST', body: {},
  }),

  confirmEmailVerification: (token) => apiRequest('/auth/email-verification/confirm', {
    method: 'POST', body: { token },
  }),

  acceptInvitation: async ({ token, password, display_name, mfa_code }) => {
    const result = await apiRequest('/invitations/accept', {
      method: 'POST', body: { token, password, display_name, mfa_code },
    });
    setSession(result);
    return result;
  },

  mfaStatus: () => authenticated('/auth/mfa/status'),

  startMfaEnrollment: (password) => authenticated('/auth/mfa/enrollment', {
    method: 'POST', body: { password },
  }),

  confirmMfaEnrollment: ({ password, code }) => authenticated('/auth/mfa/enrollment/confirm', {
    method: 'POST', body: { password, code },
  }),

  regenerateRecoveryCodes: ({ password, code }) => authenticated('/auth/mfa/recovery-codes/regenerate', {
    method: 'POST', body: { password, code },
  }),

  disableMfa: ({ password, code }) => authenticated('/auth/mfa/disable', {
    method: 'POST', body: { password, code },
  }),
};
