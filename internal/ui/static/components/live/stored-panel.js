import { html, useState, useContext, useRef } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch, mgmtFetch } from '/ui/lib/api.js';
import { collectionTabs, itemPath } from '/ui/lib/panels.js';
import { useData, failure } from './use-data.js';

// Per-instance id prefix keeps tab and panel ids unique across instances.
let seq = 0;

export function StoredPanel({ ns, tick, open, confirm }) {
  const { toast } = useContext(App);
  const uid = useRef(0);
  if (!uid.current) uid.current = ++seq;
  const [tab, setTab] = useState('users');
  const { data, error, reload } = useData(async () => {
    const resp = await adminFetch('/admin0/export', {}, ns);
    if (!resp.ok) throw await failure(resp);
    const tabs = collectionTabs(await resp.json());
    return { tabs };
  }, open, [ns, tick]);

  const remove = (coll, item) => confirm({
    title: 'Delete this item?',
    body: `${item.name} (${item.id}) is removed from the mock's stored data.`,
    label: 'Delete',
    run: async () => {
      try {
        const resp = await mgmtFetch(itemPath(coll, item.id), { method: 'DELETE' }, ns);
        if (!resp.ok) throw await failure(resp);
        toast('Deleted');
        reload();
      } catch (e) {
        toast('Could not delete: ' + e.message);
      }
    },
  });

  if (error && !data) return html`<p class="rail-note err" role="alert">${error}</p>`;
  if (!data) return html`<p class="rail-note">Loading…</p>`;
  if (data.tabs.length === 0) return html`<p class="rail-note">Nothing stored yet. If you expected data, check that MGMT_STORE=true.</p>`;
  const current = data.tabs.find((t) => t.key === tab) || data.tabs[0];
  return html`<div>
    <div class="rail-tabs" role="tablist" aria-label="Stored data">
      ${data.tabs.map((t) => html`<button key=${t.key} type="button" role="tab" id=${'stored-' + uid.current + '-tab-' + t.key} aria-controls=${'stored-' + uid.current + '-panel'} aria-selected=${t.key === current.key} class=${'chip' + (t.key === current.key ? ' on' : '')} onClick=${() => setTab(t.key)}>${t.label} <span class="rail-count">${t.count}</span></button>`)}
    </div>
    <div id=${'stored-' + uid.current + '-panel'} role="tabpanel" aria-labelledby=${'stored-' + uid.current + '-tab-' + current.key}>
      <ul class="rail-list">
        ${current.items.map((item) => html`<li key=${item.id} class="rail-item">
          <span class="rail-path" title=${item.id}>${item.name}</span>
          <button type="button" class="rail-x" aria-label=${'Delete ' + item.name} onClick=${() => remove(current.key, item)}>×</button>
        </li>`)}
      </ul>
    </div>
  </div>`;
}
