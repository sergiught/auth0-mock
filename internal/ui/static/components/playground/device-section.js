import { html, useState, useEffect, useRef, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { buildRequest, nsPath, sendRequest } from '/ui/lib/request.js';
import { devicePollStep } from '/ui/lib/device.js';
import { ClientFields, AudienceField, ScopeChips } from './fields.js';
import { ResultPanel } from './result-panel.js';
import { StepTracker } from './step-tracker.js';

const GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const LABELS = ['Request a device code', 'Approve it on the activation page', 'Collect the tokens'];

export function DeviceSection({ ns, data, onToken }) {
  const { toast } = useContext(App);
  const [f, setF] = useState({ clientId: '', secret: '', audience: '' });
  const [scopes, setScopes] = useState(['openid']);
  const [code, setCode] = useState(null); // device-code response body
  const [codeRes, setCodeRes] = useState(null); // the whole device-code request and response, kept for display
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState(null);
  const [result, setResult] = useState(null);
  const alive = useRef(true);
  const timer = useRef(0);
  const run = useRef(0); // bumps on every start and cancel so stale polls drop out
  const stopPolling = () => { run.current++; clearTimeout(timer.current); };
  useEffect(() => () => { alive.current = false; stopPolling(); }, []);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));

  const poll = (id, dc, intervalS) => {
    timer.current = setTimeout(async () => {
      const form = { grant_type: GRANT, device_code: dc.device_code, client_id: f.clientId, client_secret: f.secret };
      const req = buildRequest({ method: 'POST', path: '/oauth/token', form }, ns, location.origin);
      let res;
      try {
        res = await sendRequest(req);
      } catch (e) {
        if (alive.current && id === run.current) { setRunning(false); setErr(e.message); }
        return;
      }
      if (!alive.current || id !== run.current) return;
      const step = devicePollStep(res.status, res.body, intervalS);
      if (!step.done) { poll(id, dc, step.wait); return; }
      setRunning(false);
      setResult(res);
      if (step.tokens) { if (typeof step.tokens.access_token === 'string') onToken(step.tokens.access_token); } else setErr(step.description || step.error || 'Device login failed');
    }, intervalS * 1000);
  };

  const start = async (e) => {
    e.preventDefault();
    stopPolling();
    const id = run.current;
    setErr(null);
    setResult(null);
    setCode(null);
    setCodeRes(null);
    const form = { client_id: f.clientId, scope: scopes.join(' '), audience: f.audience };
    const req = buildRequest({ method: 'POST', path: '/oauth/device/code', form }, ns, location.origin);
    setRunning(true);
    try {
      const res = await sendRequest(req);
      if (!alive.current || id !== run.current) return;
      if (!res.ok || typeof res.body?.device_code !== 'string') {
        setRunning(false);
        setResult(res);
        setErr(res.body?.error_description || res.body?.error || 'Device code request failed');
        return;
      }
      setCode(res.body);
      setCodeRes(res);
      poll(id, res.body, res.body.interval || 5);
    } catch (e2) {
      if (alive.current && id === run.current) { setRunning(false); setErr(e2.message); }
    }
  };

  const cancel = () => { stopPolling(); setRunning(false); setCode(null); setCodeRes(null); setErr(null); toast('Device login cancelled'); };

  let at = 0;
  if (code) at = 1;
  if (result) at = result.ok ? 3 : (code ? 1 : 0);
  const steps = LABELS.map((label, i) => {
    if (err && i === at) return { label, state: 'error', note: err };
    if (i < at) return { label, state: 'done' };
    return { label, state: i === at && (running || code) ? 'now' : 'todo' };
  });
  const link = code ? nsPath(ns, '/activate?user_code=' + encodeURIComponent(code.user_code)) : '';

  return html`<div class="pg-split">
    <form class="pg-form" onSubmit=${start}>
      <h2 class="pg-title">Device login</h2>
      <p class="muted">Gets a device code, then polls until you approve it on the activation page.</p>
      <${ClientFields} idPrefix="dev" clients=${data.clients} clientId=${f.clientId} secret=${f.secret} onChange=${set} />
      <${AudienceField} idPrefix="dev" audiences=${data.audiences} value=${f.audience} onInput=${(v) => set({ audience: v })} />
      <${ScopeChips} scopes=${scopes} onChange=${setScopes} />
      <button type="submit" class="btn" disabled=${running}>${running ? 'Waiting…' : 'Start device login'}</button>
      ${running ? html`<button type="button" class="btn2" onClick=${cancel}>Cancel</button>` : null}
    </form>
    <div class="pg-out">
      <${StepTracker} steps=${steps} />
      ${code && !result ? html`<div class="device-code">
        <div class="muted">Your code</div>
        <div class="user-code">${code.user_code}</div>
        <a href=${link} target="_blank" rel="noopener">Open the activation page</a>
      </div>` : null}
      <${ResultPanel} result=${result || codeRes} ctx=${data.ctx} />
      ${result && codeRes ? html`<details class="pg-earlier">
        <summary>Device code request</summary>
        <${ResultPanel} result=${codeRes} ctx=${data.ctx} />
      </details>` : null}
    </div>
  </div>`;
}
