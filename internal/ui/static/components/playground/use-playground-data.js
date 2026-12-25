import { useState, useEffect, useRef } from '/ui/vendor/preact-htm.js';
import { adminFetch } from '/ui/lib/api.js';

async function getJson(path, ns) {
  try {
    const resp = await adminFetch(path, {}, ns);
    return resp.ok ? await resp.json() : null;
  } catch {
    return null;
  }
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

// Loads what the forms suggest (clients, audiences) and what claim notes need (ctx).
export function usePlaygroundData(ns) {
  const [data, setData] = useState({ clients: [], audiences: [], ctx: {} });
  const [n, setN] = useState(0);
  const held = useRef(ns); // namespace the lists on screen belong to
  useEffect(() => {
    let gone = false;
    // Only a new namespace empties the lists; a plain reload keeps them until fresh ones arrive.
    if (held.current !== ns) {
      held.current = ns;
      setData({ clients: [], audiences: [], ctx: {} });
    }
    Promise.all([
      getJson('/admin0/export', ns),
      getJson('/admin0/permissions', ns),
      getJson('/admin0/claims', ns),
      getJson('/admin0/claims/mappings', ns),
      getJson('/admin0/claims/id-token', ns),
      getJson('/admin0/claims/users', ns),
    ]).then(([exp, perms, globalClaims, mappings, idTokenClaims, users]) => {
      if (gone) return;
      const userClaims = (kind) => (Array.isArray(users) ? users.map((u) => u[kind]).filter(isObj) : []);
      const mgmt = exp?.management || {};
      const clients = Array.isArray(mgmt.clients) ? mgmt.clients : [];
      const servers = Array.isArray(mgmt['resource-servers']) ? mgmt['resource-servers'] : [];
      const permKeys = isObj(perms) ? Object.keys(perms) : [];
      const audiences = [...new Set([
        ...servers.map((s) => s.identifier).filter(Boolean),
        ...permKeys,
        location.origin + '/api/v2/',
      ])];
      setData({
        clients,
        audiences,
        ctx: {
          globalClaims: isObj(globalClaims) ? globalClaims : {},
          mappings: isObj(mappings) ? mappings : {},
          overlayAudiences: permKeys,
          userClaims: userClaims('access_token'),
          // What differs for an ID token.
          idToken: {
            globalClaims: {},
            mappings: {},
            idTokenClaims: isObj(idTokenClaims) ? idTokenClaims : {},
            userClaims: userClaims('id_token'),
          },
        },
      });
    });
    return () => { gone = true; };
  }, [ns, n]);
  return { ...data, reload: () => setN((v) => v + 1) };
}
