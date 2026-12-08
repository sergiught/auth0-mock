// Fetch helpers for the admin API and the Management API.
// Calls for a namespace send X-Auth0-Mock-Namespace; the default namespace sends none.

export const UI_CLIENT = 'auth0-mock-ui';
export const NS_HEADER = 'X-Auth0-Mock-Namespace';
const SKEW_MS = 30000;

export function namespaceHeaders(ns) {
  return ns && ns !== '*' ? { [NS_HEADER]: ns } : {};
}

// tokenFresh reports whether a token that expires at expMs is still usable at nowMs.
export function tokenFresh(expMs, nowMs) {
  return typeof expMs === 'number' && expMs - SKEW_MS > nowMs;
}

export function adminFetch(path, opts = {}, ns = '') {
  return fetch(path, { ...opts, headers: { ...namespaceHeaders(ns), ...(opts.headers || {}) } });
}

const cache = new Map();

// mgmtToken mints (and caches until 30 s before expiry) a client_credentials token per namespace.
export async function mgmtToken(ns = '') {
  const key = ns && ns !== '*' ? ns : '';
  const hit = cache.get(key);
  if (hit && tokenFresh(hit.exp, Date.now())) return hit.token;
  const body = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: UI_CLIENT,
    client_secret: UI_CLIENT,
    audience: location.origin + '/api/v2/',
  });
  const resp = await adminFetch('/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  }, key);
  if (!resp.ok) throw new Error('token request failed: ' + resp.status);
  const data = await resp.json();
  cache.set(key, { token: data.access_token, exp: Date.now() + (data.expires_in || 0) * 1000 });
  return data.access_token;
}

const scalarCache = new Map();

// scalarToken mints (and caches until 30 s before expiry) the bearer token the API
// reference sends. A named namespace mints through its /ns/<id> prefix, because bearer
// validation under that prefix expects the prefixed issuer; the default namespace uses
// the plain /oauth/token. The cache is separate from mgmtToken's.
export async function scalarToken(ns = '') {
  const key = ns && ns !== '*' ? ns : '';
  const hit = scalarCache.get(key);
  if (hit && tokenFresh(hit.exp, Date.now())) return hit.token;
  const prefix = key ? '/ns/' + encodeURIComponent(key) : '';
  const resp = await fetch(prefix + '/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: UI_CLIENT,
      client_secret: UI_CLIENT,
      audience: location.origin + '/api/v2/', // the Management API audience, whatever the prefix
    }),
  });
  if (!resp.ok) throw new Error('token request failed: ' + resp.status);
  const data = await resp.json();
  scalarCache.set(key, { token: data.access_token, exp: Date.now() + (data.expires_in || 0) * 1000 });
  return data.access_token;
}

export async function mgmtFetch(path, opts = {}, ns = '') {
  const send = async () => {
    const token = await mgmtToken(ns);
    return adminFetch(path, { ...opts, headers: { Authorization: 'Bearer ' + token, ...(opts.headers || {}) } }, ns);
  };
  const resp = await send();
  if (resp.status !== 401) return resp;
  // The mock may have restarted or its clock moved: drop the cached token and retry once.
  cache.delete(ns && ns !== '*' ? ns : '');
  return send();
}
