import { html, useRef, useState } from '/ui/vendor/preact-htm.js';
import { clientPick } from '/ui/lib/playground.js';

// Client id with a datalist of stored clients; picking one fills the secret
// unless the box holds a secret the user typed.
export function ClientFields({ idPrefix, clients, clientId, secret, onChange }) {
  const list = idPrefix + '-clients';
  const filled = useRef('');
  const pick = (v) => {
    const r = clientPick(clients, v, secret, filled.current);
    if ('secret' in r) filled.current = r.secret;
    onChange(r);
  };
  return html`<label class="fld">Client
      <input type="text" list=${list} value=${clientId} autocomplete="off" onInput=${(e) => pick(e.target.value)} />
      <datalist id=${list}>${clients.map((c) => html`<option key=${c.client_id} value=${c.client_id}>${c.name || ''}</option>`)}</datalist>
    </label>
    <label class="fld">Client secret
      <input type="text" value=${secret} autocomplete="off" onInput=${(e) => { filled.current = ''; onChange({ secret: e.target.value }); }} />
    </label>`;
}

export function AudienceField({ idPrefix, audiences, value, onInput }) {
  const list = idPrefix + '-auds';
  return html`<label class="fld">Audience
    <input type="text" list=${list} value=${value} autocomplete="off" onInput=${(e) => onInput(e.target.value)} />
    <datalist id=${list}>${audiences.map((a) => html`<option key=${a} value=${a}></option>`)}</datalist>
  </label>`;
}

// Scopes as chips: Enter adds one, the x removes it.
export function ScopeChips({ scopes, onChange }) {
  const [draft, setDraft] = useState('');
  const add = () => {
    const v = draft.trim();
    if (v && !scopes.includes(v)) onChange([...scopes, v]);
    setDraft('');
  };
  return html`<div class="scope-field">
    <label class="fld">Scopes
      <input type="text" value=${draft} placeholder="Type a scope, press Enter" autocomplete="off"
        onInput=${(e) => setDraft(e.target.value)} onBlur=${add}
        onKeyDown=${(e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } }} />
    </label>
    <div class="chips">
      ${scopes.map((s) => html`<span class="chip on scope-chip" key=${s}>${s}<button type="button" class="chip-x" aria-label=${'Remove ' + s} onClick=${() => onChange(scopes.filter((x) => x !== s))}>×</button></span>`)}
    </div>
  </div>`;
}
