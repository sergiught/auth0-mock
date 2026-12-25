import { html, useState } from '/ui/vendor/preact-htm.js';
import { faultFromForm, faultSummary } from '/ui/lib/settings.js';
import { Card, useCard } from './card.js';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
const BLANK = { path: '', method: '', status: '', headers: '', body: '', delay: '', drop: false, times: '', pairs: [{ k: '', v: '' }] };

export function FaultsCard({ ns }) {
  const { data, error, setError, busy, send, reload } = useCard(ns, '/admin0/faults');
  const [form, setForm] = useState(BLANK);
  const [ask, setAsk] = useState(null);
  const rules = data && Array.isArray(data.rules) ? data.rules : [];

  const set = (patch) => setForm((f) => ({ ...f, ...patch }));
  const text = (name) => ({ value: form[name], onInput: (e) => set({ [name]: e.target.value }) });
  const setPairs = (change) => setForm((f) => ({ ...f, pairs: change(f.pairs) }));
  const setPair = (i, patch) => setPairs((ps) => ps.map((p, j) => (j === i ? { ...p, ...patch } : p)));
  // Removing the only row leaves one empty row so the form never has none.
  const removePair = (i) => setPairs((ps) => (ps.length > 1 ? ps.filter((_, j) => j !== i) : BLANK.pairs));

  const add = async (e) => {
    e.preventDefault();
    const { rule, error: formError } = faultFromForm(form);
    if (formError) { setError(formError); return; }
    if (await send('/admin0/faults', 'POST', rule)) setForm(BLANK);
  };
  const removeOne = (r) => setAsk({
    title: 'Delete rule?', body: 'This removes the rule for ' + r.path + '.', label: 'Delete',
    run: () => send('/admin0/faults/' + encodeURIComponent(r.id), 'DELETE'),
  });
  const removeAll = () => setAsk({
    title: 'Delete all rules?', body: 'This removes every failure rule in this namespace.', label: 'Delete all',
    run: () => send('/admin0/faults', 'DELETE'),
  });

  return html`<${Card} title="Failing endpoints" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    ${data && rules.length === 0 ? html`<p class="muted">No rules. Every endpoint answers normally.</p>` : null}
    <ul class="set-list">
      ${rules.map((r) => html`<li class="set-item" key=${r.id}>
        <span class="grow">${r.method ? r.method + ' ' : ''}${r.path}</span>
        <span class="muted">${faultSummary(r)}</span>
        <span class="chips">${Object.entries(r.match || {}).map(([k, v]) => html`<span class="chip" key=${k}>${k}=${v}</span>`)}</span>
        <button type="button" class="btn2 danger" aria-label=${'Delete rule for ' + r.path} disabled=${busy} onClick=${() => removeOne(r)}>Delete</button>
      </li>`)}
    </ul>
    <form class="set-form" onSubmit=${add}>
      <label class="fld">Path<input type="text" placeholder="/oauth/token" ...${text('path')} /></label>
      <div class="set-row">
        <label class="fld">Method
          <select value=${form.method} onChange=${(e) => set({ method: e.target.value })}>
            <option value="">Any</option>
            ${METHODS.map((m) => html`<option key=${m} value=${m}>${m}</option>`)}
          </select>
        </label>
        <label class="fld">Status<input type="number" min="200" max="599" placeholder="503" ...${text('status')} /></label>
        <label class="fld">Delay<input type="text" placeholder="3s" ...${text('delay')} /></label>
        <label class="fld">Number of calls<input type="number" min="1" placeholder="every call" ...${text('times')} /></label>
        <label class="set-check"><input type="checkbox" checked=${form.drop} onChange=${(e) => set({ drop: e.target.checked })} />Drop the connection</label>
      </div>
      <label class="fld">Headers (JSON object, needs a status)<input type="text" placeholder=${'{"Retry-After":"1"}'} ...${text('headers')} /></label>
      <label class="fld">Body (JSON, needs a status)<textarea rows="3" spellcheck="false" ...${text('body')}></textarea></label>
      ${form.pairs.map((p, i) => html`<div class="set-row" key=${i}>
        <label class="fld">Match parameter<input type="text" value=${p.k} onInput=${(e) => setPair(i, { k: e.target.value })} placeholder="grant_type" /></label>
        <label class="fld">Value<input type="text" value=${p.v} onInput=${(e) => setPair(i, { v: e.target.value })} /></label>
        <button type="button" class="btn2" aria-label=${'Remove match row ' + (i + 1)} onClick=${() => removePair(i)}>Remove</button>
      </div>`)}
      <div class="set-row">
        <button type="button" class="btn2" onClick=${() => setPairs((ps) => [...ps, { k: '', v: '' }])}>Add match</button>
        <button type="submit" class="btn" disabled=${busy}>Add rule</button>
        <button type="button" class="btn2" disabled=${busy} onClick=${() => { setError(''); reload(); }}>Refresh</button>
        <button type="button" class="btn2 danger" disabled=${busy || rules.length === 0} onClick=${removeAll}>Delete all</button>
      </div>
    </form>
  <//>`;
}
