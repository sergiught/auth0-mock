import { html, useState } from '/ui/vendor/preact-htm.js';
import { decodeJwt } from '/ui/lib/jwt.js';
import { JwtView } from './jwt-view.js';

export function DecodeSection({ data }) {
  const [text, setText] = useState('');
  const token = text.trim();
  const ok = token !== '' && decodeJwt(token) !== null;
  return html`<div class="pg-split">
    <div class="pg-form">
      <h2 class="pg-title">Decode a JWT</h2>
      <label class="fld">Token
        <textarea class="stub-text" rows="10" spellcheck="false" placeholder="Paste a JWT" value=${text} onInput=${(e) => setText(e.target.value)}></textarea>
      </label>
      ${token !== '' && !ok ? html`<p class="err" role="alert">Not a JWT</p>` : null}
    </div>
    <div class="pg-out">
      ${ok ? html`<${JwtView} token=${token} ctx=${data.ctx} />`
    : html`<div class="result-empty muted">The decoded token appears here as you type.</div>`}
    </div>
  </div>`;
}
