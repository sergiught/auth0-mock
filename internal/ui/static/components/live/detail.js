import { html, useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { statusClass, statusLabel, formatTime, formatDuration, formFields } from '/ui/lib/format.js';
import { JsonView } from '/ui/components/json-view.js';
import { WhyBox } from './why-box.js';
import { HeadersTable } from './headers-table.js';
import { TokenView } from './token-view.js';

// Per-instance id prefix keeps tab and panel ids unique if two details mount.
let uidSeq = 0;

function contentType(headers) {
  const name = Object.keys(headers || {}).find((n) => n.toLowerCase() === 'content-type');
  return name ? (headers[name][0] || '') : '';
}

function Body({ body, truncated, headers }) {
  if (body === undefined || body === null || body === '') return html`<p class="muted">No body.</p>`;
  // A truncated form body may end mid-pair, so only whole bodies become a table.
  const fields = truncated ? null : formFields(body, contentType(headers));
  if (fields) {
    return html`<table class="kv"><tbody>
      ${fields.map(([k, v], i) => html`<tr key=${i}><th scope="row">${k}</th><td>${v}</td></tr>`)}
    </tbody></table>`;
  }
  return html`<div>
    ${truncated ? html`<p class="muted">Body truncated to the first 16 KB.</p>` : null}
    ${truncated || (typeof body !== 'object')
      ? html`<pre class="curl">${typeof body === 'string' ? body : JSON.stringify(body)}</pre>`
      : html`<${JsonView} value=${body} />`}
  </div>`;
}

function Pane({ headers, body, truncated }) {
  return html`<div class="pane"><h3>Headers</h3><${HeadersTable} headers=${headers} /><h3>Body</h3><${Body} body=${body} truncated=${truncated} headers=${headers} /></div>`;
}

// onCreateStub opens the stub editor; the owner renders it outside this
// glass panel, whose backdrop-filter would trap a fixed-position dialog.
export function Detail({ entry, onCreateStub }) {
  const [tab, setTab] = useState('request');
  const uid = useRef(0);
  if (!uid.current) uid.current = ++uidSeq;
  const seq = entry ? entry.seq : null;
  useEffect(() => { setTab('request'); }, [seq]);
  if (!entry) return html`<p class="muted center pad">Select a request to inspect it.</p>`;

  const hasToken = !!entry.tokenClaims;
  const active = tab === 'token' && !hasToken ? 'request' : tab;
  const tabs = [['request', 'Request'], ['response', 'Response'], ...(hasToken ? [['token', 'Token']] : [])];
  const query = new URLSearchParams();
  for (const [k, vs] of Object.entries(entry.query || {})) for (const v of vs) query.append(k, v);
  const qs = query.toString();
  const meta = [entry.clientId && `client ${entry.clientId}`, entry.grantType && `grant ${entry.grantType}`, entry.expectationId && `stub ${entry.expectationId}`, entry.outcome].filter(Boolean);

  return html`<div class="detail">
    <div class="detail-sum">
      <div class="detail-line"><span class="m">${entry.method}</span> <span class="detail-path">${entry.path}${qs ? '?' + qs : ''}</span></div>
      <div class="detail-meta">
        <span class=${'chip-status ' + statusClass(entry.status, entry.error)}>${statusLabel(entry.status)}</span>
        <span>${formatDuration(entry.durationMs || 0)}</span>
        <span class="tag ns-tag">${entry.namespace || 'default'}</span>
        <span class="muted">${formatTime(entry.time)}</span>
        ${meta.map((m) => html`<span class="muted">${m}</span>`)}
      </div>
    </div>
    <${WhyBox} entry=${entry} onCreateStub=${onCreateStub} />
    <div class="subtabs" role="tablist" aria-label="Request details">
      ${tabs.map(([id, label]) => html`<button type="button" role="tab" id=${'detail-' + uid.current + '-tab-' + id} aria-controls=${'detail-' + uid.current + '-panel'} aria-selected=${active === id} class=${'subtab' + (active === id ? ' on' : '')} onClick=${() => setTab(id)}>${label}</button>`)}
    </div>
    <div id=${'detail-' + uid.current + '-panel'} role="tabpanel" aria-labelledby=${'detail-' + uid.current + '-tab-' + active}>
      ${active === 'request' ? html`<${Pane} headers=${entry.requestHeaders} body=${entry.requestBody} truncated=${entry.requestBodyTruncated} />` : null}
      ${active === 'response' ? html`<${Pane} headers=${entry.responseHeaders} body=${entry.responseBody} truncated=${entry.responseBodyTruncated} />` : null}
      ${active === 'token' ? html`<${TokenView} claims=${entry.tokenClaims} />` : null}
    </div>
  </div>`;
}
