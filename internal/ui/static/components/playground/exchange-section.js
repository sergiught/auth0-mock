import { html, useState } from '/ui/vendor/preact-htm.js';
import { buildRequest, sendRequest } from '/ui/lib/request.js';
import { ClientFields, AudienceField, ScopeChips } from './fields.js';
import { ResultPanel } from './result-panel.js';

export function ExchangeSection({ ns, data, lastToken }) {
  const [f, setF] = useState({ subject: lastToken || '', type: 'urn:acme:legacy-token', clientId: '', secret: '', audience: '' });
  const [scopes, setScopes] = useState([]);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (patch) => setF((s) => ({ ...s, ...patch }));

  const submit = async (e) => {
    e.preventDefault();
    const form = {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: f.subject,
      subject_token_type: f.type,
      client_id: f.clientId,
      client_secret: f.secret,
      audience: f.audience,
      scope: scopes.join(' '),
    };
    const req = buildRequest({ method: 'POST', path: '/oauth/token', form }, ns, location.origin);
    setBusy(true);
    try {
      setResult(await sendRequest(req));
    } catch (err) {
      setResult({ request: req, status: 0, ok: false, body: { error: 'network_error', error_description: err.message } });
    }
    setBusy(false);
  };

  return html`<div class="pg-split">
    <form class="pg-form" onSubmit=${submit}>
      <h2 class="pg-title">Token exchange</h2>
      <label class="fld">Subject token
        <textarea class="stub-text" rows="4" spellcheck="false" value=${f.subject} onInput=${(e) => set({ subject: e.target.value })}></textarea>
      </label>
      <label class="fld">Subject token type
        <input type="text" value=${f.type} autocomplete="off" onInput=${(e) => set({ type: e.target.value })} />
      </label>
      <${ClientFields} idPrefix="exc" clients=${data.clients} clientId=${f.clientId} secret=${f.secret} onChange=${set} />
      <${AudienceField} idPrefix="exc" audiences=${data.audiences} value=${f.audience} onInput=${(v) => set({ audience: v })} />
      <${ScopeChips} scopes=${scopes} onChange=${setScopes} />
      <button type="submit" class="btn" disabled=${busy}>${busy ? 'Sending…' : 'Exchange token'}</button>
    </form>
    <div class="pg-out"><${ResultPanel} result=${result} ctx=${data.ctx} /></div>
  </div>`;
}
