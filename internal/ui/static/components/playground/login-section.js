import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { buildRequest, nsPath, sendRequest } from '/ui/lib/request.js';
import { randomString, challengeS256 } from '/ui/lib/pkce.js';
import { acceptCallback, loginStepError } from '/ui/lib/playground.js';
import { ClientFields, AudienceField, ScopeChips } from './fields.js';
import { ResultPanel } from './result-panel.js';
import { StepTracker } from './step-tracker.js';

const LABELS = ['/authorize', 'login page', 'code', 'token'];
const LOGIN_NOTE = 'shown when LOGIN_PAGE=true, skipped otherwise';

// /authorize answers a bad request with JSON in the popup itself (same origin, so readable).
function popupError(popup) {
  try {
    if (popup.document.contentType !== 'application/json') return '';
    const j = JSON.parse((popup.document.querySelector('pre') || popup.document.body).textContent);
    return j.error_description || j.error || '';
  } catch {
    return '';
  }
}

// The popup is same-origin, so its path says how far the flow got: the login form, then the callback.
function popupStep(popup) {
  try {
    const path = popup.location.pathname;
    if (path.endsWith('/u/login')) return 1;
    if (path.endsWith('/ui/callback.html')) return 2;
  } catch {
    // not readable (mid-navigation): keep the last step
  }
  return 0;
}

export function LoginSection({ ns, data, onToken }) {
  const [f, setF] = useState({ clientId: '', secret: '', audience: '' });
  const [scopes, setScopes] = useState(['openid', 'profile', 'email']);
  const [at, setAt] = useState(-1); // index of the active step, -1 idle
  const [err, setErr] = useState(null); // { step, note }
  const [result, setResult] = useState(null);
  const alive = useRef(true);
  const stop = useRef(() => {});
  const open = useRef(null); // the login popup, so leaving the tab can close it
  const run = useRef(0); // bumps on every start so a stale flow can never act
  useEffect(() => () => {
    alive.current = false;
    stop.current();
    if (open.current && !open.current.closed) open.current.close();
  }, []);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const fail = (step, note) => { if (alive.current) { setAt(-1); setErr({ step, note }); } };
  const mine = (id) => alive.current && id === run.current;

  const exchange = async (id, code, verifier, redirect) => {
    setAt(3);
    const form = { grant_type: 'authorization_code', client_id: f.clientId, client_secret: f.secret, code, code_verifier: verifier, redirect_uri: redirect };
    // The popup used the path prefix, so the exchange does too; no namespace header.
    const req = buildRequest({ method: 'POST', path: nsPath(ns, '/oauth/token'), form }, '', location.origin);
    try {
      const res = await sendRequest(req);
      if (!mine(id)) return;
      setResult(res);
      setAt(-1);
      if (res.ok) { if (typeof res.body?.access_token === 'string') onToken(res.body.access_token); } else setErr({ step: 3, note: res.body?.error_description || res.body?.error || 'Token exchange failed' });
    } catch (e) {
      if (mine(id)) fail(3, e.message);
    }
  };

  const start = (e) => {
    e.preventDefault();
    stop.current();
    const id = ++run.current;
    setErr(null);
    setResult(null);
    setAt(0); // busy right away, so a second click cannot start another flow
    // Open synchronously inside the click so browsers keep the user activation.
    const popup = window.open('about:blank', 'auth0-mock-login', 'width=480,height=640');
    if (!popup) { fail(0, loginStepError('blocked')); return; }
    open.current = popup;
    go(id, popup);
  };

  const go = async (id, popup) => {
    const verifier = randomString();
    const state = randomString(16);
    const redirect = location.origin + '/ui/callback.html';
    let challenge;
    try {
      challenge = await challengeS256(verifier);
    } catch {
      // No crypto.subtle on a non-secure origin (plain http outside localhost).
      popup.close();
      if (mine(id)) fail(0, 'Browser login needs a secure context (https or localhost)');
      return;
    }
    const params = new URLSearchParams({
      response_type: 'code', client_id: f.clientId, redirect_uri: redirect, scope: scopes.join(' '),
      state, code_challenge: challenge, code_challenge_method: 'S256',
    });
    if (!mine(id)) { popup.close(); return; }
    if (f.audience) params.set('audience', f.audience);
    popup.location.href = nsPath(ns, '/authorize?' + params);
    let timer = 0;
    let grace = 0;
    let reached = 0; // furthest step the popup got to, so a failure lands on the right row
    const reach = (step) => { if (step > reached) { reached = step; if (mine(id)) setAt(step); } };
    const onMsg = (ev) => {
      const r = acceptCallback(ev, location.origin, state);
      if (!r) return;
      stop.current();
      if (!r.ok) { fail(2, loginStepError('state')); return; }
      // An error callback carries no code: /authorize (or the login page) failed, not the code step.
      if (ev.data.error) { fail(reached, ev.data.error_description || ev.data.error); return; }
      reach(2);
      exchange(id, r.code, verifier, redirect);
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
        if (msg) { stop.current(); popup.close(); fail(reached, msg); }
        else reach(popupStep(popup));
        return;
      }
      clearInterval(timer);
      // The callback posts just before it closes; give that message a moment to land.
      grace = setTimeout(() => { stop.current(); fail(reached, loginStepError('closed')); }, 400);
    }, 500);
  };

  const steps = LABELS.map((label, i) => {
    const note = i === 1 ? LOGIN_NOTE : '';
    if (err && err.step === i) return { label, state: 'error', note: err.note };
    if (err ? i < err.step : (at > i || (at === -1 && result))) return { label, state: 'done', note };
    return { label, state: at === i ? 'now' : 'todo', note };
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
