import { html, useState, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { adminFetch } from '/ui/lib/api.js';
import { stubFromEntry } from '/ui/lib/stub.js';
import { Dialog } from '/ui/components/dialog.js';

export function StubEditor({ entry, onClose }) {
  const { toast } = useContext(App);
  const [initial] = useState(() => JSON.stringify(stubFromEntry(entry), null, 2));
  const [text, setText] = useState(initial);
  const [discarding, setDiscarding] = useState(false);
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

  // Esc, a backdrop click and Cancel ask first when there are unsaved edits.
  const requestClose = () => (text === initial ? onClose() : setDiscarding(true));

  // The discard dialog is a sibling, not a child: a dialog inside another dialog's
  // box would be trapped by its backdrop-filter, like the settings cards.
  return html`<${Dialog} title="Create stub for this call" onClose=${requestClose}
    actions=${html`<button type="button" class="btn2" onClick=${requestClose}>Cancel</button><button type="button" class="btn" disabled=${busy} onClick=${save}>Save</button>`}>
    <textarea class="stub-text" spellcheck="false" aria-label="Stub JSON" value=${text} onInput=${(e) => setText(e.target.value)}></textarea>
    ${error ? html`<p class="stub-error" role="alert">${error}</p>` : null}
  <//>
  ${discarding ? html`<${Dialog} title="Discard changes?" onClose=${() => setDiscarding(false)}
    actions=${html`<button type="button" class="btn2" onClick=${() => setDiscarding(false)}>Keep editing</button><button type="button" class="btn" onClick=${onClose}>Discard</button>`}>
    <p class="muted">Your edits to this stub have not been saved.</p>
  <//>` : null}`;
}
