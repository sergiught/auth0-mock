import { html, useState } from '/ui/vendor/preact-htm.js';
import { publishedKids } from '/ui/lib/settings.js';
import { Card, useCard } from './card.js';

const ROTATE = '/admin0/signing-key/rotate';

export function SigningKeyCard({ ns }) {
  const { data, error, busy, send } = useCard(ns, '/.well-known/jwks.json');
  const [ask, setAsk] = useState(null);

  const revoke = () => setAsk({
    title: 'Rotate and revoke?', body: 'This makes a new signing key and stops publishing the earlier ones. Every token signed so far stops verifying.', label: 'Rotate and revoke',
    run: () => send(ROTATE, 'POST', { revokePrevious: true }),
  });

  return html`<${Card} title="Signing key" error=${error} ask=${ask} onClose=${() => setAsk(null)}>
    <ul class="set-list">
      ${publishedKids(data).map((kid, i) => html`<li class="set-item" key=${kid}>
        <span class="grow">${kid}</span>
        <span class="muted">${i === 0 ? 'signs new tokens' : 'still published'}</span>
      </li>`)}
    </ul>
    <div class="set-row">
      <button type="button" class="btn" disabled=${busy} onClick=${() => send(ROTATE, 'POST')}>Rotate</button>
      <button type="button" class="btn2 danger" disabled=${busy} onClick=${revoke}>Rotate and revoke earlier keys</button>
    </div>
  <//>`;
}
