import { html } from '/ui/vendor/preact-htm.js';

export function HeadersTable({ headers }) {
  const names = Object.keys(headers || {}).sort((a, b) => a.localeCompare(b));
  if (!names.length) return html`<p class="muted">No headers.</p>`;
  return html`<table class="kv"><tbody>
    ${names.map((n) => html`<tr key=${n}><th scope="row">${n}</th><td>${headers[n].join(', ')}</td></tr>`)}
  </tbody></table>`;
}
