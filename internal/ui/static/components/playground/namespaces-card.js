import { html, useState, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { Card, useCard } from './card.js';

const OFF = { off: true }; // the routes are not served when namespaces are off

// The namespace routes are global: they ignore the namespace header, so this card always
// talks to them without one.
export function NamespacesCard({ ns }) {
  const { refreshNamespaces } = useContext(App);
  const { data, error, busy, send } = useCard(ns, '/admin0/namespaces', { global: true, empty: [], onNotFound: OFF });
  const [ask, setAsk] = useState(null);
  const off = data !== null && !Array.isArray(data);

  const remove = (n) => setAsk({
    title: 'Delete namespace?', body: 'This deletes the namespace ' + n.id + ' and everything stored in it.', label: 'Delete',
    run: async () => { if (await send('/admin0/namespaces/' + encodeURIComponent(n.id), 'DELETE')) refreshNamespaces(); },
  });

  if (off) {
    return html`<${Card} title="Namespaces"><p class="muted">Namespaces are off (NAMESPACE_MAX=0).</p><//>`;
  }
  const list = data || [];
  return html`<${Card} title="Namespaces" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    ${data && list.length === 0 ? html`<p class="muted">No namespaces yet. They are created on first use.</p>` : null}
    <ul class="set-list">
      ${list.map((n) => html`<li class="set-item" key=${n.id}>
        <span class="grow">${n.id}</span>
        <span class="muted">created ${n.created_at}, last used ${n.last_used_at}</span>
        <button type="button" class="btn2 danger" aria-label=${'Delete namespace ' + n.id} disabled=${busy} onClick=${() => remove(n)}>Delete</button>
      </li>`)}
    </ul>
  <//>`;
}
