import { html, useEffect, useRef, useState } from '/ui/vendor/preact-htm.js';
import { SCALAR, scalarConfig } from '/ui/lib/scalar-config.js';
import { mgmtToken } from '/ui/lib/api.js';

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
      s.onerror = () => { loading = null; reject(new Error('Scalar bundle failed to load')); };
      document.head.appendChild(s);
    });
  }
  return loading;
}

function fallbackNode() {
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
  p.append('.');
  return p;
}

export function ApiTab({ theme, hidden, ns = '' }) {
  const host = useRef(null);
  const app = useRef(null);
  const [state, setState] = useState('loading');
  const nsRef = useRef(ns);
  nsRef.current = ns;

  useEffect(() => {
    let cancelled = false;
    (async () => {
      let token = '';
      try { token = await mgmtToken(ns); } catch (e) { console.warn('api reference: token preload failed', e); }
      try {
        await loadScalar();
      } catch (e) {
        if (!cancelled) { host.current.replaceChildren(fallbackNode()); setState('failed'); }
        return;
      }
      if (cancelled) return;
      app.current = window.Scalar.createApiReference(host.current, scalarConfig(theme === 'dark', token, ns));
      setState('ready');
      // The picker may have moved while the bundle loaded.
      if (nsRef.current !== ns) applyNamespace(nsRef.current);
    })();
    return () => { cancelled = true; };
  }, []);

  const applyNamespace = async (next) => {
    let token = '';
    try { token = await mgmtToken(next); } catch (e) { console.warn('api reference: token failed', e); }
    if (nsRef.current !== next || !app.current || typeof app.current.updateConfiguration !== 'function') return;
    const { servers } = scalarConfig(false, token, next);
    // Always send the token, even an empty one, so a failed mint never leaves
    // the previous namespace's token attached to the new namespace's server.
    const authentication = { preferredSecurityScheme: 'bearerAuth', securitySchemes: { bearerAuth: { token } } };
    app.current.updateConfiguration({ servers, authentication });
  };
  useEffect(() => {
    if (app.current) applyNamespace(ns);
  }, [ns]);

  useEffect(() => {
    if (app.current && typeof app.current.updateConfiguration === 'function') {
      app.current.updateConfiguration({ darkMode: theme === 'dark' });
    }
  }, [theme]);

  return html`<section class="api-tab" hidden=${hidden}>
    ${state === 'loading' ? html`<p class="muted center api-loading">Loading the API reference...</p>` : null}
    <div class="api-host" ref=${host}></div>
  </section>`;
}
