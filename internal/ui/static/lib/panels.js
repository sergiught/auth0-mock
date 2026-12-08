// Pure helpers for the Live side rail: stored-data tabs, the refresh decision and a debounce.

import { isReset } from './feed.js';

export const RAIL_KEY = 'auth0-mock-ui-rail';

// COLLECTIONS lists the stored collections in display order. `idKey` is the item field that
// the Management API path uses; `labelKeys` are tried in order for a readable name.
export const COLLECTIONS = [
  { key: 'users', label: 'Users', idKey: 'user_id', labelKeys: ['email', 'name', 'user_id'] },
  { key: 'clients', label: 'Clients', idKey: 'client_id', labelKeys: ['name', 'client_id'] },
  { key: 'roles', label: 'Roles', idKey: 'id', labelKeys: ['name', 'id'] },
  { key: 'organizations', label: 'Organizations', idKey: 'id', labelKeys: ['display_name', 'name', 'id'] },
  { key: 'connections', label: 'Connections', idKey: 'id', labelKeys: ['name', 'id'] },
  { key: 'resource-servers', label: 'Resource servers', idKey: 'id', labelKeys: ['name', 'identifier', 'id'] },
];

// collectionTabs returns one tab per known collection that the export holds as an array.
// An export without a `management` object (empty store, or the store is off) gives no tabs.
export function collectionTabs(exported) {
  const mgmt = exported && typeof exported === 'object' ? exported.management : null;
  if (!mgmt || typeof mgmt !== 'object') return [];
  return COLLECTIONS.filter((c) => Array.isArray(mgmt[c.key])).map((c) => ({
    key: c.key,
    label: c.label,
    count: mgmt[c.key].length,
    items: mgmt[c.key].map((item) => itemView(c, item)).filter((v) => v.id),
  }));
}

function itemView(coll, item) {
  const id = item && typeof item[coll.idKey] === 'string' ? item[coll.idKey] : '';
  const name = coll.labelKeys.map((k) => item && item[k]).find((v) => typeof v === 'string' && v) || id;
  return { id, name };
}

// itemPath is the Management API path that deletes one stored item.
export function itemPath(collection, id) {
  return '/api/v2/' + collection + '/' + encodeURIComponent(id);
}

// railNamespace is the namespace the rail acts on: "All" has no single namespace, so the rail
// falls back to the default one.
export function railNamespace(namespace) {
  return namespace === '*' ? '' : namespace || '';
}

// shouldRefresh reports whether a traffic entry may have changed what the rail shows:
// a write (any method but GET) or a matched stub (its hit count changes) in the namespace the rail is showing, or a reset.
export function shouldRefresh(entry, namespace) {
  if (!entry) return false;
  const ns = railNamespace(namespace);
  if (isReset(entry)) return true;
  if ((entry.namespace || '') !== ns) return false;
  if (entry.outcome === 'matched') return true;
  return Boolean(entry.method) && entry.method !== 'GET';
}

// throttle returns fn that, on its first call, schedules one run `ms` later; calls made
// while that run is pending do not postpone it, so steady traffic still refreshes.
// `timers` is injectable for tests.
export function throttle(fn, ms, timers = globalThis) {
  let id = null;
  const run = () => {
    if (id !== null) return;
    id = timers.setTimeout(() => { id = null; fn(); }, ms);
  };
  run.cancel = () => { if (id !== null) { timers.clearTimeout(id); id = null; } };
  return run;
}

// loadOpen reads the saved open state; never throws. Default: the rail is open with Stubs
// expanded, or collapsed when `narrow` (the rail then sits below the feed).
export function loadOpen(storage, narrow = false) {
  try {
    const raw = JSON.parse(storage.getItem(RAIL_KEY));
    if (raw && typeof raw === 'object') {
      return { rail: typeof raw.rail === 'boolean' ? raw.rail : !narrow, sections: Array.isArray(raw.sections) ? raw.sections.filter((s) => typeof s === 'string') : ['stubs'] };
    }
  } catch (e) { /* fall through */ }
  return { rail: !narrow, sections: ['stubs'] };
}

export function saveOpen(storage, state) {
  try { storage.setItem(RAIL_KEY, JSON.stringify(state)); } catch (e) { /* storage blocked */ }
}
