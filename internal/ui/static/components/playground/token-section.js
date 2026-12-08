import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { buildRequest, sendRequest } from '/ui/lib/request.js';
import { ClientFields, AudienceField, ScopeChips } from './fields.js';
import { ResultPanel } from './result-panel.js';

const GRANTS = [
  ['client_credentials', 'Client credentials'],
  ['password', 'Password'],
  ['refresh_token', 'Refresh token'],
];

export function TokenSection({ ns, data, onToken }) {
  const [grant, setGrant] = useState('client_credentials');
  const [f, setF] = useState({ clientId: '', secret: '', audience: '', username: '', password: '', refresh: '' });
  const [scopes, setScopes] = useState([]);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));

  const submit = async (e) => {
    e.preventDefault();
    const form = { grant_type: grant, client_id: f.clientId, client_secret: f.secret, audience: f.audience, scope: scopes.join(' ') };
    if (grant === 'password') Object.assign(form, { username: f.username, password: f.password });
    if (grant === 'refresh_token') form.refresh_token = f.refresh;
    const req = buildRequest({ method: 'POST', path: '/oauth/token', form }, ns, location.origin);
    setBusy(true);
    try {
      const res = await sendRequest(req);
      if (!alive.current) return;
      setResult(res);
      if (res.ok && typeof res.body?.access_token === 'string') onToken(res.body.access_token);
    } catch (err) {
      if (!alive.current) return;
      setResult({ request: req, status: 0, ok: false, body: { error: 'network_error', error_description: err.message } });
    }
    if (alive.current) setBusy(false);
  };

  return html`<div class="pg-split">
    <form class="pg-form" onSubmit=${submit}>
      <h2 class="pg-title">Get a token</h2>
      <div class="seg" role="group" aria-label="Grant type">
        ${GRANTS.map(([id, label]) => html`<button type="button" key=${id} class=${'seg-btn' + (grant === id ? ' on' : '')} aria-pressed=${grant === id} onClick=${() => setGrant(id)}>${label}</button>`)}
      </div>
      <${ClientFields} idPrefix="tok" clients=${data.clients} clientId=${f.clientId} secret=${f.secret} onChange=${set} />
      ${grant === 'password' ? html`
        <label class="fld">Username<input type="text" value=${f.username} autocomplete="off" onInput=${(e) => set({ username: e.target.value })} /></label>
        <label class="fld">Password<input type="text" value=${f.password} autocomplete="off" onInput=${(e) => set({ password: e.target.value })} /></label>` : null}
      ${grant === 'refresh_token' ? html`
        <label class="fld">Refresh token<input type="text" value=${f.refresh} autocomplete="off" onInput=${(e) => set({ refresh: e.target.value })} /></label>` : null}
      <${AudienceField} idPrefix="tok" audiences=${data.audiences} value=${f.audience} onInput=${(v) => set({ audience: v })} />
      <${ScopeChips} scopes=${scopes} onChange=${setScopes} />
      <button type="submit" class="btn" disabled=${busy}>${busy ? 'Sending…' : 'Get token'}</button>
    </form>
    <div class="pg-out"><${ResultPanel} result=${result} ctx=${data.ctx} /></div>
  </div>`;
}
