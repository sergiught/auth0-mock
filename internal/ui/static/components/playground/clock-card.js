import { html, useState } from '/ui/vendor/preact-htm.js';
import { adminFetch } from '/ui/lib/api.js';
import { clockStep } from '/ui/lib/clock.js';
import { failure } from '/ui/components/live/use-data.js';
import { Card, useCard } from './card.js';

const STEPS = [['+1 m', 60], ['+1 h', 3600], ['+1 d', 86400]];

export function ClockCard({ ns }) {
  const { data, error, setError, busy, send, reload, alive } = useCard(ns, '/admin0/clock');
  const [at, setAt] = useState('');
  const [ask, setAsk] = useState(null);
  const [stepping, setStepping] = useState(false);

  const setTime = async (e) => {
    e.preventDefault();
    const d = new Date(at);
    if (!at || Number.isNaN(d.getTime())) { setError('Pick a date and time first'); return; }
    if (await send('/admin0/clock', 'PUT', { now: d.toISOString() })) setAt('');
  };
  // The mode may have changed since the card loaded, so read it again right before advancing.
  const advance = async (seconds) => {
    setError('');
    setStepping(true);
    try {
      const cur = await adminFetch('/admin0/clock', {}, ns);
      if (!cur.ok) throw await failure(cur);
      const step = clockStep((await cur.json()).mode, seconds);
      const resp = await adminFetch(step.path, { method: step.method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(step.body) }, ns);
      if (!resp.ok) throw await failure(resp);
      if (alive.current) reload();
    } catch (e) {
      if (alive.current) setError(e.message);
    } finally {
      if (alive.current) setStepping(false);
    }
  };
  const reset = () => setAsk({
    title: 'Reset the clock?', body: 'This puts the mock clock back on real time.', label: 'Reset',
    run: () => send('/admin0/clock', 'DELETE'),
  });

  return html`<${Card} title="Clock" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    ${data ? html`<table class="kv"><tbody>
      <tr><th>Now</th><td>${data.now}</td></tr>
      <tr><th>Mode</th><td>${data.mode}</td></tr>
      ${data.offset ? html`<tr><th>Offset</th><td>${data.offset}</td></tr>` : null}
    </tbody></table>` : html`<p class="muted">Loading…</p>`}
    <form class="set-form" onSubmit=${setTime}>
      <label class="fld">Freeze at<input type="datetime-local" step="1" value=${at} onInput=${(e) => setAt(e.target.value)} /></label>
      <div class="set-row"><button type="submit" class="btn" disabled=${busy || stepping}>Set time</button></div>
    </form>
    <div class="set-row">
      ${STEPS.map(([label, s]) => html`<button type="button" class="btn2" key=${label} disabled=${busy || stepping || !data}
        onClick=${() => advance(s)}>${label}</button>`)}
      <button type="button" class="btn2 danger" disabled=${busy || stepping} onClick=${reset}>Reset</button>
    </div>
  <//>`;
}
