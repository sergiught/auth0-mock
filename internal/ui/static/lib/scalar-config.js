// Scalar configuration for the API reference tab (same as the old /docs page).
export const SCALAR = {
  src: 'https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.55.3/dist/browser/standalone.min.js',
  integrity: 'sha384-u/Zg79PtgsQJqvDyaod9gOK+Vd81OvakzjgLu6I6m35qTFuFb+MqepR1ErooTvp1',
};

// serverUrl is where the API reference sends requests: the mock itself for the default
// namespace, or its /ns/<id> prefix for another one.
export function serverUrl(origin, ns) {
  return ns && ns !== '*' ? origin + '/ns/' + encodeURIComponent(ns) : origin;
}

export function scalarConfig(dark, token, ns = '', origin = globalThis.location ? globalThis.location.origin : '') {
  const config = {
    url: '/openapi.json',
    servers: [{ url: serverUrl(origin, ns) }],
    theme: 'none',
    layout: 'modern',
    darkMode: dark,
    hideDarkModeToggle: true,
    withDefaultFonts: false,
    hideClientButton: true,
    hideModels: true,
    // The navbar dev tools default to showing on localhost, which is where the mock runs.
    showDeveloperTools: 'never',
    defaultHttpClient: { targetKey: 'shell', clientKey: 'curl' },
    // hiddenClients is a denylist: every other language is hidden outright and the
    // kept languages list the other clients to hide.
    hiddenClients: {
      shell: ['httpie', 'wget'],
      python: ['aiohttp', 'httpx_async', 'httpx_sync', 'python3'],
      go: false,
      rust: false,
      java: ['asynchttp', 'nethttp', 'unirest'],
      js: ['fetch', 'jquery', 'ofetch', 'xhr'],
      php: ['curl', 'laravel'],
      c: true, clojure: true, csharp: true, dart: true, fsharp: true, http: true,
      kotlin: true, node: true, objc: true, ocaml: true, powershell: true, r: true,
      ruby: true, swift: true,
    },
    agent: { disabled: true },
    // "Generate MCP" uploads the spec to Scalar's backend, so it is off.
    mcp: { disabled: true },
  };
  if (token) {
    config.authentication = {
      preferredSecurityScheme: 'bearerAuth',
      securitySchemes: { bearerAuth: { token } },
    };
  }
  return config;
}
