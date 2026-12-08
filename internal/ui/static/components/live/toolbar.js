import { html } from '/ui/vendor/preact-htm.js';
import { KINDS } from '/ui/lib/feed.js';
import { KIND_LABELS } from '/ui/lib/live.js';

export function Toolbar({ filters, setFilters, paused, pending, onTogglePause, onClear, connected, canClear }) {
  const toggleKind = (k) => {
    const kinds = filters.kinds.includes(k) ? filters.kinds.filter((x) => x !== k) : [...filters.kinds, k];
    setFilters({ ...filters, kinds });
  };
  return html`<div class="toolbar">
    <div class="toolbar-main">
      <input class="search" type="search" placeholder="Search path, client, error…" aria-label="Search requests" value=${filters.text} onInput=${(e) => setFilters({ ...filters, text: e.target.value })} />
      ${connected ? null : html`<span class="pill" role="status">reconnecting…</span>`}
      <button type="button" class="btn2" onClick=${onTogglePause}>${paused ? `Resume${pending ? ` (${pending} new)` : ''}` : 'Pause'}</button>
      <button type="button" class="btn2" disabled=${!canClear} onClick=${onClear}>Clear</button>
    </div>
    <div class="toolbar-chips">
      ${KINDS.map((k) => html`<button key=${k} type="button" class=${'chip' + (filters.kinds.includes(k) ? ' on' : '')} aria-pressed=${filters.kinds.includes(k)} onClick=${() => toggleKind(k)}>${KIND_LABELS[k]}</button>`)}
      <button type="button" class=${'chip err-chip' + (filters.errorsOnly ? ' on' : '')} aria-pressed=${filters.errorsOnly} onClick=${() => setFilters({ ...filters, errorsOnly: !filters.errorsOnly })}>Errors only</button>
    </div>
  </div>`;
}
