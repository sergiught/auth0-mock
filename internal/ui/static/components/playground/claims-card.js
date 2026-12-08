import { html } from '/ui/vendor/preact-htm.js';
import { parseClaimsInput } from '/ui/lib/settings.js';
import { JsonCard } from './card.js';

export function ClaimsCard({ ns }) {
  return html`<${JsonCard} ns=${ns} title="Global claims" path="/admin0/claims" parse=${parseClaimsInput}
    hint="Custom claims added to every access token, and so shown by /userinfo (JSON object)"
    clearBody="This removes the global claims. Claim mappings are left alone." />`;
}
