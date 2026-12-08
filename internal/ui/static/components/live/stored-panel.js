import { html, useState, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch, mgmtFetch } from '/ui/lib/api.js';
import { collectionTabs, itemPath } from '/ui/lib/panels.js';
import { useData, failure } from './use-data.js';

// An empty export looks the same whether the store is empty or off, so ask the Management API:
// with the store off nothing answers /api/v2/users unless a stub does.
async function storeOff(ns) {
  const resp = await mgmtFetch('/api/v2/users?per_page=1', {}, ns);
  if (resp.status !== 404) return false;
  try { return (await resp.json()).errorCode === 'no_match'; } catch { return false; }
}

export function StoredPanel({ ns, tick, open, confirm }) {
  const { toast } = useContext(App);
  const [tab, setTab] = useState('users');
  const { data, error, reload } = useData(async () => {
    const resp = await adminFetch('/admin0/export', {}, ns);
    if (!resp.ok) throw await failure(resp);
    const tabs = collectionTabs(await resp.json());
    return { tabs, off: tabs.length === 0 && await storeOff(ns) };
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
  if (data.off) return html`<p class="rail-note">The stored Management API is off. Set MGMT_STORE=true and restart the mock to keep users, clients and roles.</p>`;
  if (data.tabs.length === 0) return html`<p class="rail-note">Nothing stored yet. Create users, clients or roles through the Management API.</p>`;
  const current = data.tabs.find((t) => t.key === tab) || data.tabs[0];
  return html`<div>
    <div class="rail-tabs" role="tablist">
      ${data.tabs.map((t) => html`<button key=${t.key} type="button" role="tab" aria-selected=${t.key === current.key} class=${'chip' + (t.key === current.key ? ' on' : '')} onClick=${() => setTab(t.key)}>${t.label} <span class="rail-count">${t.count}</span></button>`)}
    </div>
    <ul class="rail-list">
      ${current.items.map((item) => html`<li key=${item.id} class="rail-item">
        <span class="rail-path" title=${item.id}>${item.name}</span>
        <button type="button" class="rail-x" aria-label=${'Delete ' + item.name} onClick=${() => remove(current.key, item)}>×</button>
      </li>`)}
    </ul>
  </div>`;
}
