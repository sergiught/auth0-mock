import { html } from '/ui/vendor/preact-htm.js';
import { SECTIONS } from '/ui/lib/playground.js';

export function SectionNav({ current }) {
  return html`<nav class="pg-nav" aria-label="Playground sections">
    ${SECTIONS.map((s) => html`<a key=${s.id} href=${'#/playground/' + s.id} aria-current=${current === s.id ? 'page' : null}>${s.label}</a>`)}
  </nav>`;
}
