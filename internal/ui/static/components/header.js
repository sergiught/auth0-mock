import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';

const TABS = [['live', 'Live'], ['playground', 'Playground'], ['api', 'API reference']];

export function Header({ route }) {
  const { theme, setTheme, namespace, setNamespace, namespaces, refreshNamespaces } = useContext(App);
  return html`<header class="header glass">
    <div class="brand"><span class="wordmark">auth0-mock</span><span class="badge">MOCK</span></div>
    <nav class="tabs" aria-label="Sections">
      ${TABS.map(([id, label]) => html`<a key=${id} class=${'tab' + (route === id ? ' on' : '')} href=${'#/' + id} aria-current=${route === id ? 'page' : null}>${label}</a>`)}
    </nav>
    <div class="actions">
      ${namespaces ? html`<label class="ns"><span class="sr-only">Namespace</span>
        <select value=${namespace} onFocus=${refreshNamespaces} onPointerDown=${refreshNamespaces} onChange=${(e) => setNamespace(e.target.value)} aria-label="Namespace">
          ${route === 'live' ? html`<option value="*">All</option>` : null}
          <option value="">default</option>
          ${namespaces.map((id) => html`<option key=${id} value=${id}>${id}</option>`)}
        </select></label>` : null}
      <a class="link" href="https://github.com/sergiught/auth0-mock" target="_blank" rel="noopener noreferrer">GitHub</a>
      <button type="button" class="icon-btn" aria-label=${'Switch to ' + (theme === 'dark' ? 'light' : 'dark') + ' theme'} onClick=${() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
        <svg class="theme-icon" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          ${theme === 'dark'
            ? html`<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />`
            : html`<circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />`}
        </svg>
      </button>
    </div>
  </header>`;
}
