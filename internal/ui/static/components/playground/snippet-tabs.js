import { html, useState, useEffect, useRef, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { snippets } from '/ui/lib/snippets.js';

const TABS = [['curl', 'curl'], ['go', 'Go'], ['node', 'Node']];

export function SnippetTabs({ req }) {
  const { toast } = useContext(App);
  const [tab, setTab] = useState('curl');
  const [manual, setManual] = useState(false);
  const area = useRef(null);
  const text = snippets(req)[tab];
  useEffect(() => { setManual(false); }, [tab, req]);
  useEffect(() => { if (manual && area.current) area.current.select(); }, [manual]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied');
    } catch {
      setManual(true);
    }
  };
  return html`<div class="snippets">
    <div class="snippet-head">
      <div class="subtabs" role="tablist" aria-label="Snippet language">
        ${TABS.map(([id, label]) => html`<button type="button" role="tab" key=${id} id=${'snippet-tab-' + id} aria-controls="snippet-panel" class=${'subtab' + (tab === id ? ' on' : '')} aria-selected=${tab === id} onClick=${() => setTab(id)}>${label}</button>`)}
      </div>
      <button type="button" class="btn2 push" onClick=${copy}>Copy</button>
    </div>
    <div id="snippet-panel" role="tabpanel" aria-labelledby=${'snippet-tab-' + tab}>
      ${manual
    ? html`<textarea ref=${area} class="stub-text snippet-area" readonly rows="8" aria-label="Snippet text, press Ctrl+C to copy" value=${text}></textarea>`
    : html`<pre class="curl">${text}</pre>`}
    </div>
  </div>`;
}
