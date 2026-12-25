import { html } from '/ui/vendor/preact-htm.js';
import { parseClaimsInput } from '/ui/lib/settings.js';
import { JsonCard } from './card.js';

export function IDTokenClaimsCard({ ns }) {
  return html`<${JsonCard} ns=${ns} title="ID token claims" path="/admin0/claims/id-token" parse=${parseClaimsInput}
    hint="Custom claims added to every ID token (JSON object)"
    clearBody="This removes the claims added to every ID token." />`;
}
