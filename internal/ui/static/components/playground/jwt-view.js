import { html, useState, useEffect, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { decodeJwt } from '/ui/lib/jwt.js';
import { verifyWithRefresh, NOT_CHECKED, KEYS_UNAVAILABLE } from '/ui/lib/verify.js';
import { claimRows, isLongValue } from '/ui/lib/claims.js';
import { claimNote } from '/ui/lib/claim-notes.js';
import { clockStep, secondsToExpire } from '/ui/lib/clock.js';
import { JsonView } from '/ui/components/json-view.js';

// One JWKS per namespace for the session: each namespace may have its own keys.
const jwksCache = new Map();
function loadJwks(ns) {
  const key = ns && ns !== '*' ? ns : '';
  if (!jwksCache.has(key)) {
    const p = adminFetch('/.well-known/jwks.json', {}, key)
      .then((r) => { if (!r.ok) throw new Error('jwks ' + r.status); return r.json(); })
      .catch(() => { jwksCache.delete(key); return { keys: [], unavailable: true }; });
    jwksCache.set(key, p);
  }
  return jwksCache.get(key);
}
const evictJwks = (ns) => jwksCache.delete(ns && ns !== '*' ? ns : '');

function Signature({ token, ns }) {
  const [res, setRes] = useState(null);
  useEffect(() => {
    let gone = false;
    setRes(null);
    verifyWithRefresh(token, () => loadJwks(ns), () => evictJwks(ns)).then((r) => { if (!gone) setRes(r); });
    return () => { gone = true; };
  }, [token, ns]);
  if (!res) return html`<span class="sig-badge muted">Checking signature…</span>`;
  if (res.reason === NOT_CHECKED) return html`<span class="sig-badge muted">Signature not checked (needs https or localhost)</span>`;
  if (res.reason === KEYS_UNAVAILABLE) return html`<span class="sig-badge muted">Signature not checked (couldn't load the mock's keys)</span>`;
  return res.valid
    ? html`<span class="sig-badge ok">✓ signature valid (kid ${res.kid})</span>`
    : html`<span class="sig-badge err">✗ Not signed by this mock: ${res.reason}</span>`;
}

function Value({ row }) {
  if (row.time) return html`<span>${row.time.local} <span class="muted">(${row.time.relative ?? '…'})</span></span>`;
  if (row.value !== null && typeof row.value === 'object') return html`<${JsonView} value=${row.value} />`;
  if (isLongValue(row.value)) return html`<span class="clamp3">${row.value}</span>`;
  return html`<span>${typeof row.value === 'string' ? row.value : JSON.stringify(row.value)}</span>`;
}

function ExpireButton({ exp, ns, onAdvanced }) {
  const { toast } = useContext(App);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      const cr = await adminFetch('/admin0/clock', {}, ns);
      if (!cr.ok) throw new Error('could not read the clock');
      const clock = await cr.json();
      const step = clockStep(clock.mode, secondsToExpire(exp, Date.parse(clock.now)));
      const resp = await adminFetch(step.path, {
        method: step.method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(step.body),
      }, ns);
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      toast('Clock advanced: this token has now expired');
      onAdvanced();
    } catch (e) {
      toast('Could not advance the clock: ' + e.message);
    }
    setBusy(false);
  };
  return html`<button type="button" class="btn2" disabled=${busy} onClick=${run}>Advance clock to expire</button>`;
}

const CLOCK_REREAD_MS = 30000;

// useMockNow reads the mock's clock; relative times use it so they follow the mock, not the browser.
// It returns null until the first read for this namespace finishes, then the mock time, or browser time if the read fails.
function useMockNow(ns) {
  // mock time minus browser time, so the clock keeps ticking; a frozen clock does not tick, so pin its time.
  const [clock, setClock] = useState(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    let gone = false;
    // A failed read falls back to browser time, but never replaces an earlier reading for this namespace.
    const fallback = () => { if (!gone) setClock((c) => (c && c.ns === ns ? c : { ns, offset: 0, pinned: null })); };
    adminFetch('/admin0/clock', {}, ns)
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        const t = j ? Date.parse(j.now) : NaN;
        if (Number.isNaN(t)) fallback();
        else if (!gone) setClock({ ns, offset: t - Date.now(), pinned: j.mode === 'frozen' ? t : null });
      })
      .catch(fallback);
    return () => { gone = true; };
  }, [ns, n]);
  // Re-read the clock when the tab regains focus and every 30 s, so a clock changed elsewhere does not leave this view stale.
  useEffect(() => {
    const bump = () => setN((v) => v + 1);
    const t = setInterval(bump, CLOCK_REREAD_MS);
    window.addEventListener('focus', bump);
    return () => { clearInterval(t); window.removeEventListener('focus', bump); };
  }, []);
  const [, setTick] = useState(0);
  const ticking = clock !== null && clock.pinned === null;
  useEffect(() => {
    if (!ticking) return undefined;
    const t = setInterval(() => setTick((v) => v + 1), 1000);
    return () => clearInterval(t);
  }, [ticking]);
  // A reading for another namespace is not shown: wait for the new one.
  const current = clock !== null && clock.ns === ns;
  return [current ? (clock.pinned ?? Date.now() + clock.offset) : null, () => setN((v) => v + 1)];
}

export function JwtView({ token, ctx = {}, label }) {
  const { namespace } = useContext(App);
  const [mockMs, reread] = useMockNow(namespace);
  const jwt = decodeJwt(String(token || '').trim());
  if (!jwt) return html`<p class="err" role="alert">Not a JWT</p>`;
  const { header, payload, parts } = jwt;
  const rows = claimRows(payload, mockMs);
  return html`<section class="token-card jwt-view">
    ${label ? html`<h3>${label}</h3>` : null}
    <div class="jwt-raw" aria-label="Token parts"><span class="jwt-h">${parts[0]}</span>.<span class="jwt-p">${parts[1]}</span>.<span class="jwt-s">${parts[2]}</span></div>
    <${Signature} token=${token.trim()} ns=${namespace} />
    <h4 class="jwt-sub">Header</h4>
    <${JsonView} value=${header} />
    <h4 class="jwt-sub">Claims</h4>
    <table class="kv"><tbody>
      ${rows.map((r) => {
    const note = claimNote(r.name, r.value, { ...ctx, aud: payload.aud });
    return html`<tr key=${r.name}>
          <th scope="row">${r.name}</th>
          <td><${Value} row=${r} />${note ? html`<div class="claim-note">${note}</div>` : null}${r.name === 'exp' && typeof r.value === 'number'
    ? html`<div><${ExpireButton} exp=${r.value} ns=${namespace} onAdvanced=${reread} /></div>` : null}</td>
        </tr>`;
  })}
    </tbody></table>
  </section>`;
}
