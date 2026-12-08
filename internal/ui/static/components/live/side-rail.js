import { html, useState, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { railNamespace, loadOpen, saveOpen } from '/ui/lib/panels.js';
import { safeStorage } from '/ui/lib/storage.js';
import { StubsPanel } from './stubs-panel.js';
import { StoredPanel } from './stored-panel.js';
import { ClockPanel } from './clock-panel.js';
import { ActionsPanel } from './actions-panel.js';

const SECTIONS = [
  { id: 'stubs', title: 'Stubs', Panel: StubsPanel },
  { id: 'stored', title: 'Stored data', Panel: StoredPanel },
  { id: 'clock', title: 'Clock', Panel: ClockPanel },
  { id: 'actions', title: 'Actions', Panel: ActionsPanel },
];

// SideRail: collapsible accordion of mock controls. `tick` changes when a write may have
// changed what the panels show; `confirm` asks live-tab to show a confirm dialog.
export function SideRail({ tick, confirm }) {
  const { namespace } = useContext(App);
  const ns = railNamespace(namespace);
  const [state, setState] = useState(() => loadOpen(safeStorage, window.matchMedia('(max-width: 1100px)').matches));
  // Updaters take the latest state, so two quick clicks do not overwrite each other.
  const update = (fn) => setState((prev) => { const next = fn(prev); saveOpen(safeStorage, next); return next; });
  const toggle = (id) => update((s) => ({ ...s, sections: s.sections.includes(id) ? s.sections.filter((x) => x !== id) : [...s.sections, id] }));

  if (!state.rail) {
    return html`<button type="button" class="rail-open glass" aria-label="Show mock controls" aria-expanded="false" onClick=${() => update((s) => ({ ...s, rail: true }))}><span aria-hidden="true">‹</span> Mock controls</button>`;
  }
  return html`<div class="rail glass">
    <div class="rail-head">
      <span class="rail-title">Mock controls</span>
      <button type="button" class="rail-x" aria-label="Hide the side panels" aria-expanded="true" onClick=${() => update((s) => ({ ...s, rail: false }))}>›</button>
    </div>
    ${namespace === '*' ? html`<p class="rail-note">Showing the default namespace. Pick a namespace in the header to see another.</p>` : null}
    ${SECTIONS.map(({ id, title, Panel }) => {
      const open = state.sections.includes(id);
      return html`<section key=${id} class="rail-sec">
        <button type="button" class="rail-sec-head" aria-expanded=${open} aria-controls=${'rail-' + id} onClick=${() => toggle(id)}>
          <span class="rail-caret" aria-hidden="true">${open ? '▾' : '▸'}</span>${title}
        </button>
        ${open ? html`<div class="rail-body" id=${'rail-' + id}><${Panel} key=${ns} ns=${ns} tick=${tick} open=${open} confirm=${confirm} /></div>` : null}
      </section>`;
    })}
  </div>`;
}
