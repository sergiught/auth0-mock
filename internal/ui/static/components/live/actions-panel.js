import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { failure } from './use-data.js';

export function ActionsPanel({ ns, confirm }) {
  const { toast } = useContext(App);

  const reset = () => confirm({
    title: 'Reset everything?',
    body: 'This clears stubs, stored data, claims, the clock and the rest of the mock\'s state in this namespace.',
    label: 'Reset',
    run: async () => {
      try {
        const resp = await adminFetch('/admin0/reset', { method: 'POST' }, ns);
        if (!resp.ok) throw await failure(resp);
        toast('Mock reset');
      } catch (e) {
        toast('Reset failed: ' + e.message);
      }
    },
  });

  const download = async () => {
    try {
      const resp = await adminFetch('/admin0/export?format=yaml', {}, ns);
      if (!resp.ok) throw await failure(resp);
      const url = URL.createObjectURL(await resp.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = 'auth0-mock-seed.yaml';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (e) {
      toast('Download failed: ' + e.message);
    }
  };

  return html`<div class="rail-row">
    <button type="button" class="btn2" onClick=${download}>Download seed file</button>
    <button type="button" class="btn2 danger" onClick=${reset}>Reset everything</button>
  </div>`;
}
