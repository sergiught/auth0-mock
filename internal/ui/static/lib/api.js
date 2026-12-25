// Fetch helpers for the admin API and the Management API.
// Calls for a namespace send X-Auth0-Mock-Namespace; the default namespace sends none.

import { decodeJwt } from './jwt.js';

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

// fresh reports whether a token that expires at expSec (a JWT exp, in mock time) is
// still usable: the mock's clock reads the browser's now plus offsetMs.
export function fresh(expSec, nowMs, offsetMs = 0, skewMs = SKEW_MS) {
  return typeof expSec === 'number' && expSec * 1000 - skewMs > nowMs + offsetMs;
}

// refreshDelay returns the ms to wait (in browser time) until a token should be
// replaced, about 30 s before its mock-time expiry. It is never below 5 s, so a
// short-lived token cannot make a hot loop.
export function refreshDelay(expSec, nowMs, offsetMs = 0, skewMs = SKEW_MS) {
  if (typeof expSec !== 'number') return null;
  return Math.min(Math.max(expSec * 1000 - skewMs - (nowMs + offsetMs), 5000), 2 ** 31 - 1);
}

// mockOffset returns how far the mock's clock for ns is ahead of the browser, in ms.
async function mockOffset(ns) {
  const resp = await adminFetch('/admin0/clock', {}, ns);
  if (!resp.ok) throw new Error('clock request failed: ' + resp.status);
  const now = Date.parse((await resp.json()).now);
  if (Number.isNaN(now)) throw new Error('clock response has no time');
  return now - Date.now();
}

// keyPublished reports whether the mock still publishes the key kid for ns: a rotation or
// a reset can remove it, and the mock then refuses the tokens it signed.
async function keyPublished(kid, ns) {
  const resp = await adminFetch('/.well-known/jwks.json', {}, ns);
  if (!resp.ok) throw new Error('keys request failed: ' + resp.status);
  return (await resp.json()).keys.some((k) => k.kid === kid);
}

const scalarCache = new Map();

// scalarToken mints (and caches) the bearer token the API reference sends. A named
// namespace mints through its /ns/<id> prefix, because bearer validation under that
// prefix expects the prefixed issuer; the default namespace uses the plain
// /oauth/token. The cache is separate from mgmtToken's. A cached token is reused only
// while it is fresh against the mock's own clock and its key is still published; if
// the clock or the keys cannot be read the token counts as stale.
export async function scalarToken(ns = '') {
  const key = ns && ns !== '*' ? ns : '';
  const hit = scalarCache.get(key);
  if (hit) {
    try {
      hit.offset = await mockOffset(key);
      if (fresh(hit.exp, Date.now(), hit.offset) && await keyPublished(hit.kid, key)) return hit.token;
    } catch (e) { /* stale: mint a new one */ }
  }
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
  const jwt = decodeJwt(data.access_token);
  let offset = 0;
  try { offset = await mockOffset(key); } catch (e) { /* the next check refetches it */ }
  scalarCache.set(key, { token: data.access_token, exp: jwt && jwt.payload.exp, kid: jwt && jwt.header.kid, offset });
  return data.access_token;
}

// scalarRefreshDelay says in how many ms the cached token for ns should be replaced,
// or null when none is cached.
export function scalarRefreshDelay(ns = '') {
  const hit = scalarCache.get(ns && ns !== '*' ? ns : '');
  return hit ? refreshDelay(hit.exp, Date.now(), hit.offset) : null;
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
