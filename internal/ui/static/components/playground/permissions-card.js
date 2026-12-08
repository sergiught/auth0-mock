import { html, useState } from '/ui/vendor/preact-htm.js';
import { permissionsPath, parsePermissionsInput } from '/ui/lib/settings.js';
import { Card, useCard } from './card.js';

export function PermissionsCard({ ns }) {
  const { data, error, setError, busy, send } = useCard(ns, '/admin0/permissions');
  const [aud, setAud] = useState('');
  const [perms, setPerms] = useState('');
  const [ask, setAsk] = useState(null);
  const entries = data ? Object.entries(data).sort(([a], [b]) => (a < b ? -1 : 1)) : [];

  const save = async (e) => {
    e.preventDefault();
    const audience = aud.trim();
    if (!audience) { setError('Audience is required'); return; }
    if (await send(permissionsPath(audience), 'PUT', parsePermissionsInput(perms))) { setAud(''); setPerms(''); }
  };
  const edit = ([a, list]) => { setAud(a); setPerms((list || []).join(', ')); setError(''); };
  const removeOne = (a) => setAsk({
    title: 'Remove permissions?', body: 'This removes the permissions overlay for ' + a + '.', label: 'Remove',
    run: () => send(permissionsPath(a), 'DELETE'),
  });
  const removeAll = () => setAsk({
    title: 'Clear all permissions?', body: 'This removes every per-audience permissions overlay in this namespace.', label: 'Clear all',
    run: () => send('/admin0/permissions', 'DELETE'),
  });

  return html`<${Card} title="Permissions" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    ${data && entries.length === 0 ? html`<p class="muted">No permissions overlays. Tokens get the permissions their grant allows.</p>` : null}
    <ul class="set-list">
      ${entries.map(([a, list]) => html`<li class="set-item" key=${a}>
        <span class="grow">${a}</span>
        <span class="chips">${(list || []).map((p) => html`<span class="chip" key=${p}>${p}</span>`)}</span>
        <button type="button" class="btn2" aria-label=${'Edit permissions for ' + a} onClick=${() => edit([a, list])}>Edit</button>
        <button type="button" class="btn2 danger" aria-label=${'Remove permissions for ' + a} disabled=${busy} onClick=${() => removeOne(a)}>Remove</button>
      </li>`)}
    </ul>
    <form class="set-form" onSubmit=${save}>
      <label class="fld">Audience<input type="text" value=${aud} onInput=${(e) => setAud(e.target.value)} placeholder="https://api.example.com/" /></label>
      <label class="fld">Permissions (comma or space separated)<input type="text" value=${perms} onInput=${(e) => setPerms(e.target.value)} placeholder="read:items write:items" /></label>
      <div class="set-row">
        <button type="submit" class="btn" disabled=${busy}>Save</button>
        <button type="button" class="btn2 danger" disabled=${busy || entries.length === 0} onClick=${removeAll}>Clear all</button>
      </div>
    </form>
  <//>`;
}
