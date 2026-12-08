import { html, useState, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { stubFromEntry } from '/ui/lib/stub.js';
import { Dialog } from '/ui/components/dialog.js';

export function StubEditor({ entry, onClose }) {
  const { toast } = useContext(App);
  const [text, setText] = useState(() => JSON.stringify(stubFromEntry(entry), null, 2));
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true);
    setError('');
    try {
      const resp = await adminFetch('/admin0/expectations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: text,
      }, entry.namespace || '');
      if (!resp.ok) {
        let msg = 'Request failed: ' + resp.status;
        try { const body = await resp.json(); if (body && body.message) msg = body.message; } catch { /* keep status text */ }
        setError(msg);
        return;
      }
      onClose();
      toast('Stub created');
    } catch (e) {
      setError('Request failed: ' + e.message);
    } finally {
      setBusy(false);
    }
  };

  return html`<${Dialog} title="Create stub for this call" onClose=${onClose}
    actions=${html`<button type="button" class="btn2" onClick=${onClose}>Cancel</button><button type="button" class="btn" disabled=${busy} onClick=${save}>Save</button>`}>
    <textarea class="stub-text" spellcheck="false" aria-label="Stub JSON" value=${text} onInput=${(e) => setText(e.target.value)}></textarea>
    ${error ? html`<p class="stub-error" role="alert">${error}</p>` : null}
  <//>`;
}
