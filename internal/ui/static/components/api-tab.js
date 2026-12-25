import { html, useEffect, useRef, useState } from '/ui/vendor/preact-htm.js';
import { SCALAR, scalarConfig } from '/ui/lib/scalar-config.js';
import { scalarToken, scalarRefreshDelay } from '/ui/lib/api.js';

let loading = null;

// Loads the pinned Scalar bundle once, on first open.
function loadScalar() {
  if (window.Scalar) return Promise.resolve();
  if (!loading) {
    loading = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = SCALAR.src;
      s.integrity = SCALAR.integrity;
      s.crossOrigin = 'anonymous';
      s.onload = () => resolve();
      s.onerror = () => { loading = null; s.remove(); reject(new Error('Scalar bundle failed to load')); };
      document.head.appendChild(s);
    });
  }
  return loading;
}

function fallbackNode(onRetry) {
  const p = document.createElement('p');
  p.className = 'api-fallback';
  p.append('The API reference UI failed to load (the Scalar bundle could not be fetched). The raw OpenAPI document is still available at ');
  for (const [i, path] of ['/openapi.json', '/openapi.yaml'].entries()) {
    if (i) p.append(' and ');
    const a = document.createElement('a');
    a.href = path;
    a.textContent = path;
    p.append(a);
  }
  p.append('. ');
  const retry = document.createElement('button');
  retry.type = 'button';
  retry.className = 'btn2';
  retry.textContent = 'Try again';
  retry.onclick = onRetry;
  p.append(retry);
  return p;
}

export function ApiTab({ theme, hidden, ns = '' }) {
  const host = useRef(null);
  const app = useRef(null);
  const config = useRef(null); // the full current Scalar config: updateConfiguration replaces it
  const [state, setState] = useState('loading');
  const nsRef = useRef(ns);
  nsRef.current = ns;
  const themeRef = useRef(theme);
  themeRef.current = theme;

  // push merges a change into the full config and hands Scalar the whole object.
  const push = (patch) => {
    if (!app.current || typeof app.current.updateConfiguration !== 'function') return;
    config.current = { ...config.current, ...patch };
    app.current.updateConfiguration(config.current);
  };

  // refreshToken mints (or reuses a cached) token for the namespace and pushes it with
  // the namespace's server. An empty token is pushed too, so a failed mint never leaves
  // another namespace's token attached.
  const timer = useRef(0);
  const latest = useRef(0); // the newest refreshToken call: an older one that finishes later is dropped
  const refreshToken = async (next) => {
    const call = ++latest.current;
    clearTimeout(timer.current);
    // Another namespace's server and token must not stay attached while the new token
    // is minted: point Scalar at the new server with an empty token first.
    const server = scalarConfig(false, '', next).servers[0].url;
    if (app.current && config.current && config.current.servers[0].url !== server) {
      push({ servers: [{ url: server }], authentication: { preferredSecurityScheme: 'bearerAuth', securitySchemes: { bearerAuth: { token: '' } } } });
    }
    let token = '';
    try { token = await scalarToken(next); } catch (e) { console.warn('api reference: token failed', e); }
    if (call !== latest.current || nsRef.current !== next || !app.current) return;
    const { servers, authentication } = scalarConfig(themeRef.current === 'dark', token, next);
    const current = config.current && config.current.authentication;
    if (!(current && authentication && current.securitySchemes.bearerAuth.token === token && config.current.servers[0].url === servers[0].url)) {
      push({ servers, authentication: authentication || { preferredSecurityScheme: 'bearerAuth', securitySchemes: { bearerAuth: { token } } } });
    }
    // Replace the token about 30 s before it expires on the mock's clock.
    const delay = token ? scalarRefreshDelay(next) : null;
    if (delay !== null) timer.current = setTimeout(() => refreshToken(next), delay);
  };
  useEffect(() => () => clearTimeout(timer.current), []);

  const gone = useRef(false);
  // start loads Scalar and mounts it. A failed load resets the shared promise
  // (see loadScalar), so "Try again" calls start again and really fetches again.
  const start = async () => {
    const ns = nsRef.current;
    let token = '';
    try { token = await scalarToken(ns); } catch (e) { console.warn('api reference: token preload failed', e); }
    try {
      await loadScalar();
    } catch (e) {
      if (!gone.current) { host.current.replaceChildren(fallbackNode(retry)); setState('failed'); }
      return;
    }
    if (gone.current) return;
    config.current = scalarConfig(themeRef.current === 'dark', token, ns);
    app.current = window.Scalar.createApiReference(host.current, config.current);
    setState('ready');
    // The picker may have moved while the bundle loaded.
    if (nsRef.current !== ns) refreshToken(nsRef.current);
  };
  const retry = () => {
    host.current.replaceChildren();
    setState('loading');
    start();
  };
  useEffect(() => {
    gone.current = false;
    start();
    return () => { gone.current = true; };
  }, []);

  // A namespace switch, the tab becoming active again, or the window regaining focus
  // refreshes the token (a cached one is reused while scalarToken says it is still good).
  useEffect(() => {
    if (hidden) return undefined;
    const refresh = () => { if (app.current) refreshToken(ns); };
    refresh();
    window.addEventListener('focus', refresh);
    return () => window.removeEventListener('focus', refresh);
  }, [ns, hidden]);

  useEffect(() => {
    push({ darkMode: theme === 'dark' });
  }, [theme]);

  return html`<section class="api-tab" hidden=${hidden}>
    ${state === 'loading' ? html`<p class="muted center api-loading">Loading the API reference...</p>` : null}
    <div class="api-host" ref=${host}></div>
  </section>`;
}
