import { html } from '/ui/vendor/preact-htm.js';
import { PermissionsCard } from './permissions-card.js';
import { MfaCard } from './mfa-card.js';
import { ClaimsCard } from './claims-card.js';
import { IDTokenClaimsCard } from './id-token-claims-card.js';
import { MappingsCard } from './mappings-card.js';
import { AuthorizeErrorsCard } from './authorize-errors-card.js';
import { FaultsCard } from './faults-card.js';
import { ClockCard } from './clock-card.js';
import { SigningKeyCard } from './signing-key-card.js';
import { NamespacesCard } from './namespaces-card.js';

export function SettingsSection({ ns }) {
  return html`<div class="set-stack">
    <h2 class="pg-title">Mock settings</h2>
    <${PermissionsCard} ns=${ns} />
    <${MfaCard} ns=${ns} />
    <${ClaimsCard} ns=${ns} />
    <${IDTokenClaimsCard} ns=${ns} />
    <${MappingsCard} ns=${ns} />
    <${AuthorizeErrorsCard} ns=${ns} />
    <${FaultsCard} ns=${ns} />
    <${ClockCard} ns=${ns} />
    <${SigningKeyCard} ns=${ns} />
    <${NamespacesCard} ns=${ns} />
  </div>`;
}
