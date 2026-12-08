import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { useData, failure } from './use-data.js';

export function StubsPanel({ ns, tick, open, confirm }) {
  const { toast } = useContext(App);
  const { data, error, reload } = useData(async () => {
    const resp = await adminFetch('/admin0/expectations', {}, ns);
    if (!resp.ok) throw await failure(resp);
    return (await resp.json()).expectations || [];
  }, open, [ns, tick]);

  const send = async (path, done) => {
    try {
      const resp = await adminFetch(path, { method: 'DELETE' }, ns);
      if (!resp.ok) throw await failure(resp);
      toast(done);
      reload();
    } catch (e) {
      toast('Could not delete: ' + e.message);
    }
  };
  const removeOne = (x) => send('/admin0/expectations/' + encodeURIComponent(x.id), 'Stub deleted');
  const removeAll = () => confirm({
    title: 'Delete all stubs?',
    body: 'This removes every stub in this namespace.',
    label: 'Delete all',
    run: () => send('/admin0/expectations', 'All stubs deleted'),
  });

  if (error && !data) return html`<p class="rail-note err" role="alert">${error}</p>`;
  if (!data) return html`<p class="rail-note">Loading…</p>`;
  return html`<div>
    ${data.length === 0 ? html`<p class="rail-note">No stubs. Create one from a request in the feed.</p>` : html`<ul class="rail-list">
      ${data.map((x) => html`<li key=${x.id} class="rail-item">
        <span class="m">${x.method}</span>
        <span class="rail-path" title=${x.path}>${x.path}</span>
        <span class="rail-hits" title="Times this stub answered" aria-label=${x.hits + (x.hits === 1 ? ' hit' : ' hits')}>${x.hits}</span>
        <button type="button" class="rail-x" aria-label=${'Delete stub ' + x.method + ' ' + x.path} onClick=${() => removeOne(x)}>×</button>
      </li>`)}
    </ul>`}
    ${data.length ? html`<button type="button" class="btn2 rail-btn" onClick=${removeAll}>Delete all</button>` : null}
  </div>`;
}
