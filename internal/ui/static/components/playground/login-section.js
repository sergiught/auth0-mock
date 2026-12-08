import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { buildRequest, nsPath, sendRequest } from '/ui/lib/request.js';
import { randomString, challengeS256 } from '/ui/lib/pkce.js';
import { acceptCallback, loginStepError } from '/ui/lib/playground.js';
import { ClientFields, AudienceField, ScopeChips } from './fields.js';
import { ResultPanel } from './result-panel.js';
import { StepTracker } from './step-tracker.js';

const LABELS = ['Open the login window', 'Sign in in the window', 'Exchange the code for tokens'];

// /authorize answers a bad request with JSON in the popup itself (same origin, so readable).
function popupError(popup) {
  try {
    if (popup.document.contentType !== 'application/json') return '';
    const j = JSON.parse(popup.document.body.textContent);
    return j.error_description || j.error || '';
  } catch {
    return '';
  }
}

export function LoginSection({ ns, data, onToken }) {
  const [f, setF] = useState({ clientId: '', secret: '', audience: '' });
  const [scopes, setScopes] = useState(['openid', 'profile', 'email']);
  const [at, setAt] = useState(-1); // index of the active step, -1 idle
  const [err, setErr] = useState(null); // { step, note }
  const [result, setResult] = useState(null);
  const alive = useRef(true);
  const stop = useRef(() => {});
  useEffect(() => () => { alive.current = false; stop.current(); }, []);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const fail = (step, note) => { if (alive.current) { setAt(-1); setErr({ step, note }); } };

  const exchange = async (code, verifier, redirect) => {
    setAt(2);
    const form = { grant_type: 'authorization_code', client_id: f.clientId, client_secret: f.secret, code, code_verifier: verifier, redirect_uri: redirect };
    // The popup used the path prefix, so the exchange does too; no namespace header.
    const req = buildRequest({ method: 'POST', path: nsPath(ns, '/oauth/token'), form }, '', location.origin);
    try {
      const res = await sendRequest(req);
      if (!alive.current) return;
      setResult(res);
      setAt(-1);
      if (res.ok) { if (typeof res.body?.access_token === 'string') onToken(res.body.access_token); } else setErr({ step: 2, note: res.body?.error_description || res.body?.error || 'Token exchange failed' });
    } catch (e) {
      fail(2, e.message);
    }
  };

  const start = async (e) => {
    e.preventDefault();
    stop.current();
    setErr(null);
    setResult(null);
    const verifier = randomString();
    const state = randomString(16);
    const redirect = location.origin + '/ui/callback.html';
    const params = new URLSearchParams({
      response_type: 'code', client_id: f.clientId, redirect_uri: redirect, scope: scopes.join(' '),
      state, code_challenge: await challengeS256(verifier), code_challenge_method: 'S256',
    });
    if (f.audience) params.set('audience', f.audience);
    const popup = window.open(nsPath(ns, '/authorize?' + params), 'auth0-mock-login', 'width=480,height=640');
    if (!popup) { fail(0, loginStepError('blocked')); return; }
    setAt(1);
    let timer = 0;
    let grace = 0;
    const onMsg = (ev) => {
      const r = acceptCallback(ev, location.origin, state);
      if (!r) return;
      stop.current();
      if (!r.ok) { fail(1, loginStepError('state')); return; }
      if (ev.data.error) { fail(1, ev.data.error_description || ev.data.error); return; }
      exchange(r.code, verifier, redirect);
    };
    window.addEventListener('message', onMsg);
    stop.current = () => {
      window.removeEventListener('message', onMsg);
      clearInterval(timer);
      clearTimeout(grace);
      stop.current = () => {};
    };
    timer = setInterval(() => {
      if (!popup.closed) {
        const msg = popupError(popup);
        if (msg) { stop.current(); popup.close(); fail(1, msg); }
        return;
      }
      clearInterval(timer);
      // The callback posts just before it closes; give that message a moment to land.
      grace = setTimeout(() => { stop.current(); fail(1, loginStepError('closed')); }, 400);
    }, 500);
  };

  const steps = LABELS.map((label, i) => {
    if (err && err.step === i) return { label, state: 'error', note: err.note };
    if (err ? i < err.step : (at > i || (at === -1 && result))) return { label, state: 'done' };
    return { label, state: at === i ? 'now' : 'todo' };
  });
  const busy = at >= 0;

  return html`<div class="pg-split">
    <form class="pg-form" onSubmit=${start}>
      <h2 class="pg-title">Log in (browser)</h2>
      <p class="muted">Opens a login window, finishes with PKCE and exchanges the code for tokens.</p>
      <${ClientFields} idPrefix="log" clients=${data.clients} clientId=${f.clientId} secret=${f.secret} onChange=${set} />
      <${AudienceField} idPrefix="log" audiences=${data.audiences} value=${f.audience} onInput=${(v) => set({ audience: v })} />
      <${ScopeChips} scopes=${scopes} onChange=${setScopes} />
      <button type="submit" class="btn" disabled=${busy}>${busy ? 'Waiting…' : 'Log in'}</button>
    </form>
    <div class="pg-out">
      <${StepTracker} steps=${steps} />
      <${ResultPanel} result=${result} ctx=${data.ctx} />
    </div>
  </div>`;
}
