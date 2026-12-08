import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { explain } from '/ui/lib/why.js';
import { toCurl } from '/ui/lib/curl.js';

export function WhyBox({ entry, onCreateStub }) {
  const { toast } = useContext(App);
  const why = explain(entry);
  const copy = () => {
    const done = () => toast('Copied');
    const fail = () => toast('Copy failed, select the text instead');
    if (navigator.clipboard) navigator.clipboard.writeText(toCurl(entry, location.origin)).then(done, fail); else fail();
  };
  const actions = html`<div class="why-actions">
    <button type="button" class="btn2" onClick=${copy}>Copy curl</button>
    ${why && why.canStub ? html`<button type="button" class="btn" onClick=${onCreateStub}>Create stub for this call</button>` : null}
  </div>`;
  if (!why) return actions;
  return html`<div class=${'why ' + why.tone}>
    <div class="why-title">${why.title}</div>
    ${why.lines.map((l) => html`<div class="why-line">${l}</div>`)}
    ${actions}
  </div>`;
}
