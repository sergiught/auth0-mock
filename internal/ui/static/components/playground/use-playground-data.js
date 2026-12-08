import { useState, useEffect } from '/ui/vendor/preact-htm.js';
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
  useEffect(() => {
    let gone = false;
    setData({ clients: [], audiences: [], ctx: {} });
    Promise.all([
      getJson('/admin0/export', ns),
      getJson('/admin0/permissions', ns),
      getJson('/admin0/claims', ns),
      getJson('/admin0/claims/mappings', ns),
    ]).then(([exp, perms, globalClaims, mappings]) => {
      if (gone) return;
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
        },
      });
    });
    return () => { gone = true; };
  }, [ns, n]);
  return { ...data, reload: () => setN((v) => v + 1) };
}
