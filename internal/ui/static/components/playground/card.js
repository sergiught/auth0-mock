import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { adminFetch } from '/ui/lib/api.js';
import { Dialog } from '/ui/components/dialog.js';
import { useData, failure } from '/ui/components/live/use-data.js';

// useCard loads one /admin0 GET and gives the card a way to change things. Every change goes
// through the namespace header; on success the card reloads. Errors land in `error`.
// A reload that fails keeps the old data and shows its message. A JSON null becomes `empty`.
// When `onNotFound` is given, a 404 yields that value instead of an error.
export function useCard(ns, path, { global = false, empty = {}, onNotFound } = {}) {
  const scope = global ? '' : ns;
  const { data, error: loadError, reload } = useData(async () => {
    const resp = await adminFetch(path, {}, scope);
    if (resp.status === 404 && onNotFound !== undefined) return onNotFound;
    if (!resp.ok) throw await failure(resp);
    return (await resp.json()) ?? empty;
  }, true, [scope, path]);
  const [actError, setActError] = useState('');
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);

  // send returns true when the mock accepted the change. A string body is JSON already.
  const send = async (to, method, body) => {
    setActError('');
    setBusy(true);
    try {
      const opts = { method };
      if (body !== undefined) {
        opts.headers = { 'Content-Type': 'application/json' };
        opts.body = typeof body === 'string' ? body : JSON.stringify(body);
      }
      const resp = await adminFetch(to, opts, scope);
      if (!resp.ok) throw await failure(resp);
      if (alive.current) reload();
      return true;
    } catch (e) {
      if (alive.current) setActError(e.message);
      return false;
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  return { data, error: actError || loadError, setError: setActError, busy, send, reload, alive };
}

// The confirm Dialog is a sibling of the section, not inside it: .glass has a backdrop-filter,
// which would trap the Dialog's fixed backdrop inside the card.
export function Card({ title, error, ask, onClose, children }) {
  return html`<section class="set-card glass" aria-label=${title}>
    <h3 class="set-title">${title}</h3>
    ${error ? html`<p class="err-box" role="alert">${error}</p>` : null}
    ${children}
  </section>
  <${Confirm} ask=${ask} onClose=${onClose} />`;
}

// Confirm shows a Dialog for ask = {title, body, label, run}, or nothing when ask is null.
export function Confirm({ ask, onClose }) {
  if (!ask) return null;
  return html`<${Dialog} title=${ask.title} onClose=${onClose}
    actions=${html`<button type="button" class="btn2" onClick=${onClose}>Cancel</button><button type="button" class="btn" onClick=${() => { const run = ask.run; onClose(); run(); }}>${ask.label}</button>`}>
    <p class="muted">${ask.body}</p><//>`;
}

// JsonCard edits a whole JSON object kept at `path`: a textarea, Save and Clear. `parse` checks
// the text first, so nothing is sent while it is invalid.
export function JsonCard({ ns, title, path, parse, hint, clearBody }) {
  const { data, error, setError, busy, send } = useCard(ns, path);
  const [text, setText] = useState(null); // null: show what the mock has
  const [bad, setBad] = useState('');
  const [ask, setAsk] = useState(null);
  const shown = text ?? (data ? JSON.stringify(data, null, 2) : '');
  const id = 'json-' + path.replace(/\W+/g, '-');

  const save = async (e) => {
    e.preventDefault();
    const r = parse(shown);
    if (!r.ok) { setBad(r.error); return; }
    setBad('');
    if (await send(path, 'PUT', r.value)) setText(null);
  };
  const clear = async () => {
    setBad('');
    if (await send(path, 'DELETE')) setText(null);
  };
  return html`<${Card} title=${title} error=${bad || error} ask=${ask} onClose=${() => setAsk(null)}>
    <form class="set-form" onSubmit=${save}>
      <label class="fld" for=${id}>${hint}
        <textarea id=${id} rows="6" spellcheck="false" value=${shown} disabled=${!data && !error}
          onInput=${(e) => { setText(e.target.value); setBad(''); }}></textarea>
      </label>
      <div class="set-row">
        <button type="submit" class="btn" disabled=${busy || !data}>Save</button>
        <button type="button" class="btn2 danger" disabled=${busy || !data} onClick=${() => setAsk({
          title: 'Clear ' + title.toLowerCase() + '?', body: clearBody, label: 'Clear', run: clear,
        })}>Clear</button>
      </div>
    </form>
  <//>`;
}
