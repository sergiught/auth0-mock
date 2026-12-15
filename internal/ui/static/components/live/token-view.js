import { html, useState, useRef, useLayoutEffect } from '/ui/vendor/preact-htm.js';
import { tokenCards, claimRows, isLongValue } from '/ui/lib/claims.js';
import { JsonView } from '/ui/components/json-view.js';

function LongText({ text }) {
  const [open, setOpen] = useState(false);
  const [cut, setCut] = useState(false);
  const ref = useRef(null);
  // A long value can still fit in three lines, so offer "Show all" only when the clamp hides text.
  // Re-measure when the pane is resized too, since a narrower pane can clip a value that fit before.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || open) return undefined;
    const measure = () => setCut(el.scrollHeight > el.clientHeight + 1);
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [text, open]);
  const toggle = open || cut
    ? html` <button type="button" class="link-btn" aria-expanded=${open} onClick=${() => setOpen(!open)}>${open ? 'Show less' : 'Show all'}</button>`
    : null;
  return html`<span><span ref=${ref} class=${open ? '' : 'clamp3'}>${text}</span>${toggle}</span>`;
}

function Value({ row }) {
  if (row.time) return html`<span>${row.time.local} <span class="muted">(${row.time.relative})</span></span>`;
  if (row.value !== null && typeof row.value === 'object') return html`<${JsonView} value=${row.value} />`;
  if (isLongValue(row.value)) return html`<${LongText} text=${row.value} />`;
  return html`<span>${typeof row.value === 'string' ? row.value : JSON.stringify(row.value)}</span>`;
}

// One card per token present in `claims` (the entry's tokenClaims).
export function TokenView({ claims }) {
  const now = Date.now();
  const cards = tokenCards(claims);
  if (!cards.length) return html`<p class="muted">No tokens in this request.</p>`;
  return html`<div class="token-view">
    ${cards.map((c) => html`<section class="token-card" key=${c.key}>
      <h3>${c.label}</h3>
      <table class="kv"><tbody>
        ${claimRows(c.claims, now).map((r) => html`<tr key=${r.name}><th scope="row">${r.name}</th><td><${Value} row=${r} /></td></tr>`)}
      </tbody></table>
    </section>`)}
  </div>`;
}
