import { html, useContext } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';

const TABS = [['live', 'Live'], ['playground', 'Playground'], ['api', 'API reference']];

export function Header({ route }) {
  const { theme, setTheme, namespace, setNamespace, namespaces } = useContext(App);
  return html`<header class="header glass">
    <div class="brand"><span class="wordmark">auth0-mock</span><span class="badge">MOCK</span></div>
    <nav class="tabs" aria-label="Sections">
      ${TABS.map(([id, label]) => html`<a key=${id} class=${'tab' + (route === id ? ' on' : '')} href=${'#/' + id} aria-current=${route === id ? 'page' : null}>${label}</a>`)}
    </nav>
    <div class="actions">
      ${namespaces ? html`<label class="ns"><span class="sr-only">Namespace</span>
        <select value=${namespace} onChange=${(e) => setNamespace(e.target.value)} aria-label="Namespace">
          ${route === 'live' ? html`<option value="*">All</option>` : null}
          <option value="">default</option>
          ${namespaces.map((id) => html`<option key=${id} value=${id}>${id}</option>`)}
        </select></label>` : null}
      <a class="link" href="https://github.com/sergiught/auth0-mock" target="_blank" rel="noopener noreferrer">GitHub</a>
      <button type="button" class="icon-btn" aria-label=${'Switch to ' + (theme === 'dark' ? 'light' : 'dark') + ' theme'} onClick=${() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
        <span class=${'theme-icon ' + theme} aria-hidden="true"></span>
      </button>
    </div>
  </header>`;
}
