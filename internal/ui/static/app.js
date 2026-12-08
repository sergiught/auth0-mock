import { html, render, useState, useEffect, useMemo, useRef, useCallback } from '/ui/vendor/preact-htm.js';
import { App } from '/ui/lib/context.js';
import { parseRoute } from '/ui/lib/route.js';
import { adminFetch } from '/ui/lib/api.js';
import { Header } from '/ui/components/header.js';
import { ApiTab } from '/ui/components/api-tab.js';
import { PlaygroundTab } from '/ui/components/playground-tab.js';
import { LiveTab } from '/ui/components/live/live-tab.js';
import { ToastHost, toast } from '/ui/components/toast.js';

const THEME_KEY = 'auth0-mock-ui-theme';
const NS_KEY = 'auth0-mock-ui-namespace';

function store(key, value) {
  try { localStorage.setItem(key, value); } catch (e) { /* storage blocked */ }
}
function read(key) {
  try { return localStorage.getItem(key); } catch (e) { return null; }
}

function applyTheme(theme) {
  for (const el of [document.documentElement, document.body]) {
    el.classList.toggle('dark-mode', theme === 'dark');
    el.classList.toggle('light-mode', theme !== 'dark');
  }
}

function Root() {
  const [route, setRoute] = useState(parseRoute(location.hash));
  const [theme, setThemeState] = useState(document.documentElement.classList.contains('light-mode') ? 'light' : 'dark');
  const [ns, setNs] = useState(read(NS_KEY) || '');
  const [namespaces, setNamespaces] = useState(null);
  const [visitedApi, setVisitedApi] = useState(route === 'api');

  useEffect(() => {
    const onHash = () => {
      const r = parseRoute(location.hash);
      if (location.hash === '' || location.hash === '#') location.replace('#/' + r);
      setRoute(r);
    };
    onHash();
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => { applyTheme(theme); }, [theme]);
  useEffect(() => { if (route === 'api') setVisitedApi(true); }, [route]);

  // With NAMESPACE_MAX=0 this does not answer with a list, and the picker stays hidden.
  // At most one request runs at a time; the saved selection is never touched here.
  const inflight = useRef(false);
  const refreshNamespaces = useCallback(() => {
    if (inflight.current) return;
    inflight.current = true;
    adminFetch('/admin0/namespaces').then(async (resp) => {
      if (!resp.ok) return;
      const list = await resp.json();
      if (Array.isArray(list)) setNamespaces(list.map((n) => n.id));
    }).catch(() => {}).finally(() => { inflight.current = false; });
  }, []);
  useEffect(() => { refreshNamespaces(); }, [refreshNamespaces]);

  const ctx = useMemo(() => {
    const known = namespaces && (ns === '' || ns === '*' || namespaces.includes(ns));
    let namespace = known ? ns : '';
    if (namespace === '*' && route !== 'live') namespace = '';
    return {
      theme,
      setTheme: (t) => { store(THEME_KEY, t); setThemeState(t); },
      namespace,
      setNamespace: (id) => { store(NS_KEY, id); setNs(id); },
      namespaces,
      refreshNamespaces,
      toast,
    };
  }, [theme, ns, namespaces, route, refreshNamespaces]);

  return html`<${App.Provider} value=${ctx}>
    <div class="glow" aria-hidden="true"></div>
    <${Header} route=${route} />
    <main class=${'main' + (route === 'live' ? ' fixed' : '')}>
      ${route === 'live' ? html`<${LiveTab} />` : null}
      ${route === 'playground' ? html`<${PlaygroundTab} />` : null}
      ${visitedApi ? html`<${ApiTab} theme=${theme} ns=${ctx.namespace} hidden=${route !== 'api'} />` : null}
    </main>
    <${ToastHost} />
  <//>`;
}

render(html`<${Root} />`, document.getElementById('app'));
