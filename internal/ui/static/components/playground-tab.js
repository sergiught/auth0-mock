import { html, useState, useEffect, useContext, useRef } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { SECTIONS, sectionFromHash } from '/ui/lib/playground.js';
import { safeStorage } from '/ui/lib/storage.js';
import { SectionNav } from './playground/section-nav.js';
import { usePlaygroundData } from './playground/use-playground-data.js';
import { TokenSection } from './playground/token-section.js';
import { DecodeSection } from './playground/decode-section.js';
import { ExchangeSection } from './playground/exchange-section.js';
import { LoginSection } from './playground/login-section.js';
import { DeviceSection } from './playground/device-section.js';
import { MfaSection } from './playground/mfa-section.js';
import { SettingsSection } from './playground/settings-section.js';

export const SECTION_KEY = 'auth0-mock-ui-playground-section';

function currentSection(hash) {
  if (/^#\/playground\/?$/.test(hash || '')) {
    const saved = safeStorage.getItem(SECTION_KEY);
    return SECTIONS.some((s) => s.id === saved) ? saved : 'token';
  }
  return sectionFromHash(hash);
}

export function PlaygroundTab() {
  const { namespace: ns } = useContext(App);
  const [section, setSection] = useState(currentSection(location.hash));
  const [lastToken, setLastToken] = useState('');
  const data = usePlaygroundData(ns);

  useEffect(() => {
    const onHash = () => setSection(currentSection(location.hash));
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  // Mock settings edits change the global claims, mappings and audiences: reload when leaving a section.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    data.reload();
  }, [section]);
  useEffect(() => { safeStorage.setItem(SECTION_KEY, section); }, [section]);

  let body;
  if (section === 'token') body = html`<${TokenSection} ns=${ns} data=${data} onToken=${setLastToken} />`;
  else if (section === 'login') body = html`<${LoginSection} ns=${ns} data=${data} onToken=${setLastToken} />`;
  else if (section === 'device') body = html`<${DeviceSection} ns=${ns} data=${data} onToken=${setLastToken} />`;
  else if (section === 'mfa') body = html`<${MfaSection} ns=${ns} data=${data} onToken=${setLastToken} />`;
  else if (section === 'decode') body = html`<${DecodeSection} data=${data} />`;
  else if (section === 'exchange') body = html`<${ExchangeSection} ns=${ns} data=${data} lastToken=${lastToken} />`;
  else body = html`<${SettingsSection} ns=${ns} />`;

  return html`<section class="page pg">
    <${SectionNav} current=${section} />
    <div class="pg-body" key=${section + '|' + ns}>${body}</div>
  </section>`;
}
