import { html } from '/ui/vendor/preact-htm.js';
import { parseMappingsInput } from '/ui/lib/settings.js';
import { JsonCard } from './card.js';

export function MappingsCard({ ns }) {
  return html`<${JsonCard} ns=${ns} title="Claim mappings" path="/admin0/claims/mappings" parse=${parseMappingsInput}
    hint="Token request parameter to claim name (JSON object of strings)"
    clearBody="This turns claim mappings off." />`;
}
