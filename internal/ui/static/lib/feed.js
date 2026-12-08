// Pure filtering and merging for the live feed.

export const KINDS = ['auth', 'mgmt', 'admin', 'other'];

export function isReset(entry) {
  return entry.label === 'reset';
}

export function matchesFilter(entry, { kinds, errorsOnly, namespace, text }) {
  if (kinds && !kinds.includes(entry.kind)) return false;
  if (errorsOnly && !(entry.status >= 400 && !(entry.status === 403 && entry.error === 'mfa_required'))) return false;
  if (namespace !== '*' && namespace !== undefined && (entry.namespace || '') !== namespace) return false;
  const q = (text || '').trim().toLowerCase();
  if (!q) return true;
  const hay = [entry.method, entry.path, entry.status, entry.clientId, entry.grantType, entry.error, entry.expectationId]
    .filter((v) => v !== undefined && v !== null && v !== '')
    .join('\n')
    .toLowerCase();
  return hay.includes(q);
}

// mergeEntries returns a new oldest-first list capped to the newest cap
// entries. A seq at or below the current last seq means the mock restarted
// (or the log was replayed), so the list starts again from that entry.
export function mergeEntries(list, incoming, cap) {
  let out = list.slice();
  for (const entry of incoming) {
    if (out.length > 0 && entry.seq <= out[out.length - 1].seq) out = [];
    out.push(entry);
  }
  return out.length > cap ? out.slice(out.length - cap) : out;
}

// isRestart reports whether an incoming seq means the mock restarted, so
// seqs seen before no longer identify the same requests.
export function isRestart(lastSeq, seq) {
  return lastSeq > 0 && seq <= lastSeq;
}
