import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { useData, failure } from './use-data.js';

export function ClockPanel({ ns, tick, open }) {
  const { toast } = useContext(App);
  const { data, error, reload } = useData(async () => {
    const resp = await adminFetch('/admin0/clock', {}, ns);
    if (!resp.ok) throw await failure(resp);
    return resp.json();
  }, open, [ns, tick]);

  const call = async (path, opts) => {
    try {
      const resp = await adminFetch(path, opts, ns);
      if (!resp.ok) throw await failure(resp);
      reload();
    } catch (e) {
      toast('Clock change failed: ' + e.message);
    }
  };
  // The real clock cannot be advanced: the first step moves it into offset mode instead.
  const advance = (by) => (data.mode === 'real'
    ? call('/admin0/clock', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ offset: by }) })
    : call('/admin0/clock/advance', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ by }) }));
  const reset = () => call('/admin0/clock', { method: 'DELETE' });

  if (error && !data) return html`<p class="rail-note err" role="alert">${error}</p>`;
  if (!data) return html`<p class="rail-note">Loading…</p>`;
  return html`<div>
    <table class="kv">
      <tbody>
        <tr><th>Now</th><td>${data.now}</td></tr>
        <tr><th>Mode</th><td>${data.mode}</td></tr>
        ${data.offset ? html`<tr><th>Offset</th><td>${data.offset}</td></tr>` : null}
      </tbody>
    </table>
    <div class="rail-row">
      <button type="button" class="btn2" onClick=${() => advance('1h')}>+1 h</button>
      <button type="button" class="btn2" onClick=${() => advance('24h')}>+1 d</button>
      <button type="button" class="btn2" onClick=${reset}>Reset</button>
    </div>
  </div>`;
}
