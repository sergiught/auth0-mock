import { html } from '/ui/vendor/preact-htm.js';
import { statusClass } from '/ui/lib/format.js';
import { hintFor } from '/ui/lib/hints.js';
import { JsonView } from '/ui/components/json-view.js';
import { JwtView } from './jwt-view.js';
import { SnippetTabs } from './snippet-tabs.js';

const isObj = (v) => v !== null && typeof v === 'object';

// The form parameters the request sent, so claim notes can tell which mappings applied.
function sentParams(request) {
  if (typeof request.body !== 'string' || request.headers?.['Content-Type'] !== 'application/x-www-form-urlencoded') return {};
  return Object.fromEntries(new URLSearchParams(request.body));
}

export function ResultPanel({ result, ctx }) {
  if (!result) return html`<div class="result-empty muted">Send a request and the response appears here.</div>`;
  const { request, status, ok, body } = result;
  const obj = isObj(body);
  const error = obj && typeof body.error === 'string' ? body.error : '';
  const desc = obj && typeof body.error_description === 'string' ? body.error_description : '';
  const hint = !ok ? hintFor(error, desc) : '';
  // Global claims and mappings reach access tokens (and /userinfo) only, never the ID token.
  return html`<div class="result">
    <div class="result-head">
      <span class=${'chip-status ' + statusClass(status, error)}>${status}</span>
      <span class="muted">${request.method} ${request.url}</span>
    </div>
    ${error ? html`<div class="err-box" role="alert">
      <div><strong>${error}</strong></div>
      ${desc ? html`<div>${desc}</div>` : null}
      ${hint ? html`<div class="muted">${hint}</div>` : null}
    </div>` : null}
    ${obj ? html`<${JsonView} value=${body} />` : html`<pre class="curl">${String(body)}</pre>`}
    ${obj && typeof body.access_token === 'string' ? html`<${JwtView} token=${body.access_token} ctx=${{ ...ctx, params: sentParams(request) }} label="Access token" />` : null}
    ${obj && typeof body.id_token === 'string' ? html`<${JwtView} token=${body.id_token} ctx=${{ ...ctx, globalClaims: {}, mappings: {} }} label="ID token" />` : null}
    <${SnippetTabs} req=${request} />
  </div>`;
}
