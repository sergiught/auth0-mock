import { html, useState } from '/ui/vendor/preact-htm.js';

// Collapsible JSON with coloured spans. Everything is rendered as text nodes.
function Node({ name, value, last, depth }) {
  const isArr = Array.isArray(value);
  const isObj = value !== null && typeof value === 'object';
  const [open, setOpen] = useState(depth < 2);
  const key = name === null ? null : html`<span class="jv-key">${JSON.stringify(String(name))}</span><span class="jv-punct">: </span>`;
  const comma = last ? null : html`<span class="jv-punct">,</span>`;
  if (!isObj) {
    const cls = value === null ? 'jv-null' : 'jv-' + typeof value;
    return html`<div class="jv-line">${key}<span class=${cls}>${JSON.stringify(value)}</span>${comma}</div>`;
  }
  const entries = isArr ? value.map((v, i) => [i, v]) : Object.entries(value);
  const [o, c] = isArr ? ['[', ']'] : ['{', '}'];
  if (!entries.length) {
    return html`<div class="jv-line">${key}<span class="jv-punct">${o + c}</span>${comma}</div>`;
  }
  return html`<div class="jv-block">
    <div class="jv-line">
      <button type="button" class="jv-toggle" aria-expanded=${open} aria-label=${open ? 'Collapse' : 'Expand'} onClick=${() => setOpen(!open)}>${open ? '▾' : '▸'}</button>
      ${key}<span class="jv-punct">${o}</span>
      ${open ? null : html`<span class="jv-fold" onClick=${() => setOpen(true)}> ${entries.length} ${entries.length === 1 ? 'item' : 'items'} </span><span class="jv-punct">${c}</span>${comma}`}
    </div>
    ${open ? html`<div class="jv-children">
      ${entries.map(([k, v], i) => html`<${Node} key=${k} name=${isArr ? null : k} value=${v} last=${i === entries.length - 1} depth=${depth + 1} />`)}
    </div>
    <div class="jv-line"><span class="jv-punct">${c}</span>${comma}</div>` : null}
  </div>`;
}

export function JsonView({ value }) {
  return html`<div class="json-view"><${Node} name=${null} value=${value} last=${true} depth=${0} /></div>`;
}
