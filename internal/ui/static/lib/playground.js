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

// Picking a stored client fills its secret only over an empty box or a secret
// that an earlier pick filled in; a secret the user typed is kept.
export function clientPick(clients, id, secret) {
  const c = clients.find((x) => x.client_id === id);
  if (c && c.client_secret && (!secret || clients.some((x) => x.client_secret === secret))) {
    return { clientId: id, secret: c.client_secret };
  }
  return { clientId: id };
}
