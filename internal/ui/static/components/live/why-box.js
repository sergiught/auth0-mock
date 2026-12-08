import { html, useContext, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { explain } from '/ui/lib/why.js';
import { toCurl } from '/ui/lib/curl.js';

export function WhyBox({ entry, onCreateStub }) {
  const { toast } = useContext(App);
  const why = explain(entry);
  const [manual, setManual] = useState(false);
  const area = useRef(null);
  const seq = entry.seq;
  const curl = toCurl(entry, location.origin);
  useEffect(() => { setManual(false); }, [seq]);
  useEffect(() => { if (manual && area.current) area.current.select(); }, [manual]);
  const copy = () => {
    const done = () => toast('Copied');
    const fail = () => { setManual(true); toast('Copy failed, select the text instead'); };
    if (navigator.clipboard) navigator.clipboard.writeText(curl).then(done, fail); else fail();
  };
  const actions = html`<div class="why-actions">
    <button type="button" class="btn2" onClick=${copy}>Copy curl</button>
    ${why && why.canStub ? html`<button type="button" class="btn" onClick=${onCreateStub}>Create stub for this call</button>` : null}
  </div>`;
  const fallback = manual ? html`<textarea ref=${area} class="stub-text snippet-area" readonly rows="6" aria-label="curl command, press Ctrl+C to copy" value=${curl}></textarea>` : null;
  if (!why) return html`<div>${actions}${fallback}</div>`;
  return html`<div class=${'why ' + why.tone}>
    <div class="why-title">${why.title}</div>
    ${why.lines.map((l) => html`<div class="why-line">${l}</div>`)}
    ${actions}
    ${fallback}
  </div>`;
}
