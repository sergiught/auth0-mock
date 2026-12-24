// Section list, hash routing and popup-callback checks for the Playground.
export const SECTIONS = [
  { id: 'token', label: 'Get a token' },
  { id: 'login', label: 'Log in (browser)' },
  { id: 'device', label: 'Device login' },
  { id: 'mfa', label: 'MFA' },
  { id: 'decode', label: 'Decode a JWT' },
  { id: 'exchange', label: 'Token exchange' },
  { id: 'settings', label: 'Mock settings' },
];

export function sectionFromHash(hash) {
  const m = /^#\/playground\/([^/?#]+)/.exec(hash || '');
  return m && SECTIONS.some((s) => s.id === m[1]) ? m[1] : 'token';
}

// Returns null for messages that are not ours, so callers ignore them silently.
export function acceptCallback(event, origin, state) {
  if (event.origin !== origin || event.data?.type !== 'auth0-mock-callback') return null;
  if (event.data.state !== state) return { ok: false, reason: 'state mismatch' };
  return { ok: true, code: event.data.code };
}

const STEP_ERRORS = {
  blocked: 'Popup blocked: allow popups for this page',
  closed: 'Login window closed',
  state: 'State mismatch',
};

export function loginStepError(kind) {
  return STEP_ERRORS[kind] || '';
}

// How far the login popup is by its path: 1 a login page (all are under /u/),
// 2 the callback, 0 anywhere else.
export function popupPathStep(path) {
  if (/^(\/ns\/[^/]+)?\/u\//.test(path)) return 1;
  if (path.endsWith('/ui/callback.html')) return 2;
  return 0;
}

// Picking a stored client fills its secret only over an empty box or over the
// secret the UI last filled in (filled); a secret the user typed is kept.
export function clientPick(clients, id, secret, filled) {
  const c = clients.find((x) => x.client_id === id);
  if (c && c.client_secret && (!secret || secret === filled)) {
    return { clientId: id, secret: c.client_secret };
  }
  return { clientId: id };
}
