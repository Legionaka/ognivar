/**
 * Small, strict client for the OGNIVAR FastAPI API.
 *
 * The browser uses same-origin /api/v1 by default. Set VITE_API_BASE_URL only
 * when the API is deliberately hosted on a separate origin. Authentication is
 * bearer-token based; this module never sends cookies or persists credentials.
 */
export const API_PREFIX = '/api/v1';
export const API_ORIGIN = (import.meta.env?.VITE_API_BASE_URL ?? '').replace(/\/$/, '');
export const DEFAULT_TIMEOUT_MS = 10_000;

export class ApiError extends Error {
  constructor(message, { status = 0, fields = {}, requestId = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.fields = fields;
    this.requestId = requestId;
  }
}

const STATUS_MESSAGES = {
  401: 'Your session has expired or the supplied credentials are invalid.',
  403: 'You do not have permission to perform this action.',
  404: 'The requested item could not be found.',
  409: 'This action conflicts with the current state. Refresh and try again.',
  422: 'Some fields need attention. Check the form and try again.',
  429: 'Too many requests. Wait a moment before trying again.',
};

function errorFromResponse(status, payload, requestId) {
  const detail = payload && typeof payload === 'object' ? payload.detail : undefined;
  const fields = {};
  if (Array.isArray(detail)) {
    for (const issue of detail) {
      const location = Array.isArray(issue?.loc) ? issue.loc.at(-1) : null;
      if (typeof location === 'string' && typeof issue?.msg === 'string') {
        fields[location] = issue.msg;
      }
    }
  }
  const message = typeof detail === 'string'
    ? detail
    : STATUS_MESSAGES[status] ?? 'The server could not complete the request.';
  return new ApiError(message, { status, fields, requestId });
}

/**
 * @param {string} path API path relative to /api/v1, beginning with "/".
 * @param {{method?:string, body?:unknown, token?:string|null, headers?:HeadersInit, signal?:AbortSignal, timeoutMs?:number}} [options]
 */
export async function apiRequest(path, options = {}) {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) {
    throw new TypeError('API paths must be relative paths beginning with one slash.');
  }

  const {
    method = 'GET', body, token = null, headers: suppliedHeaders,
    signal: callerSignal, timeoutMs = DEFAULT_TIMEOUT_MS,
  } = options;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const abortFromCaller = () => controller.abort();
  callerSignal?.addEventListener('abort', abortFromCaller, { once: true });

  const headers = new Headers({ Accept: 'application/json' });
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  if (token) headers.set('Authorization', 'Bearer ' + token);
  new Headers(suppliedHeaders).forEach((value, key) => headers.set(key, value));

  try {
    const response = await fetch(API_ORIGIN + API_PREFIX + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: controller.signal,
      cache: 'no-store',
    });
    const requestId = response.headers.get('x-request-id');
    if (response.status === 204) {
      if (!response.ok) throw new ApiError('The request failed.', { status: response.status, requestId });
      return null;
    }

    const raw = await response.text();
    let payload = null;
    if (raw) {
      try { payload = JSON.parse(raw); }
      catch {
        if (response.ok) throw new ApiError('The server returned an invalid response.', { status: response.status, requestId });
      }
    }
    if (!response.ok) throw errorFromResponse(response.status, payload, requestId);
    return payload;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (callerSignal?.aborted) throw new ApiError('Request cancelled.', { status: -1 });
    if (controller.signal.aborted) throw new ApiError('The server took too long to respond.', { status: 408 });
    throw new ApiError('Could not reach OGNIVAR. Check your connection and try again.');
  } finally {
    clearTimeout(timeout);
    callerSignal?.removeEventListener('abort', abortFromCaller);
  }
}
