import { html, useState } from '/ui/vendor/preact-htm.js';
import { Card, useCard } from './card.js';
import { matchFromPairs } from '/ui/lib/settings.js';

export function AuthorizeErrorsCard({ ns }) {
  const { data, error, setError, busy, send } = useCard(ns, '/admin0/authorize-errors');
  const [code, setCode] = useState('');
  const [desc, setDesc] = useState('');
  const [pairs, setPairs] = useState([{ k: '', v: '' }]);
  const [ask, setAsk] = useState(null);
  const rules = data && Array.isArray(data.rules) ? data.rules : [];

  const setPair = (i, patch) => setPairs((ps) => ps.map((p, j) => (j === i ? { ...p, ...patch } : p)));
  const add = async (e) => {
    e.preventDefault();
    if (!code.trim()) { setError('Error code is required'); return; }
    const body = { error: code.trim() };
    if (desc.trim()) body.error_description = desc.trim();
    const { match, error: matchError } = matchFromPairs(pairs);
    if (matchError) { setError(matchError); return; }
    if (Object.keys(match).length) body.match = match;
    if (await send('/admin0/authorize-errors', 'POST', body)) { setCode(''); setDesc(''); setPairs([{ k: '', v: '' }]); }
  };
  // Removing the only row leaves one empty row so the form never has none.
  const removePair = (i) => setPairs((ps) => (ps.length > 1 ? ps.filter((_, j) => j !== i) : [{ k: '', v: '' }]));
  const removeOne = (r) => setAsk({
    title: 'Delete rule?', body: 'This removes the rule that returns ' + r.error + '.', label: 'Delete',
    run: () => send('/admin0/authorize-errors/' + encodeURIComponent(r.id), 'DELETE'),
  });
  const removeAll = () => setAsk({
    title: 'Delete all rules?', body: 'This removes every authorize error rule in this namespace.', label: 'Delete all',
    run: () => send('/admin0/authorize-errors', 'DELETE'),
  });

  return html`<${Card} title="Authorize errors" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    ${data && rules.length === 0 ? html`<p class="muted">No rules. /authorize behaves normally.</p>` : null}
    <ul class="set-list">
      ${rules.map((r) => html`<li class="set-item" key=${r.id}>
        <span class="grow">${r.error}${r.error_description ? ' - ' + r.error_description : ''}</span>
        <span class="chips">${Object.entries(r.match || {}).map(([k, v]) => html`<span class="chip" key=${k}>${k}=${v}</span>`)}</span>
        <button type="button" class="btn2 danger" aria-label=${'Delete rule ' + r.error} disabled=${busy} onClick=${() => removeOne(r)}>Delete</button>
      </li>`)}
    </ul>
    <form class="set-form" onSubmit=${add}>
      <label class="fld">Error<input type="text" value=${code} onInput=${(e) => setCode(e.target.value)} placeholder="access_denied" /></label>
      <label class="fld">Error description (optional)<input type="text" value=${desc} onInput=${(e) => setDesc(e.target.value)} /></label>
      ${pairs.map((p, i) => html`<div class="set-row" key=${i}>
        <label class="fld">Match parameter<input type="text" value=${p.k} onInput=${(e) => setPair(i, { k: e.target.value })} placeholder="client_id" /></label>
        <label class="fld">Value<input type="text" value=${p.v} onInput=${(e) => setPair(i, { v: e.target.value })} /></label>
        <button type="button" class="btn2" aria-label=${'Remove match row ' + (i + 1)} onClick=${() => removePair(i)}>Remove</button>
      </div>`)}
      <div class="set-row">
        <button type="button" class="btn2" onClick=${() => setPairs((ps) => [...ps, { k: '', v: '' }])}>Add match</button>
        <button type="submit" class="btn" disabled=${busy}>Add rule</button>
        <button type="button" class="btn2 danger" disabled=${busy || rules.length === 0} onClick=${removeAll}>Delete all</button>
      </div>
    </form>
  <//>`;
}
