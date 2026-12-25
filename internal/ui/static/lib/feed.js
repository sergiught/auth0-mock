// Pure filtering and merging for the live feed.

import { statusLabel } from './format.js';

export const KINDS = ['auth', 'mgmt', 'admin', 'other'];

export function isReset(entry) {
  return entry.label === 'reset';
}

// The listbox may only point at a row that is actually rendered: a filtered-out
// or reset-marker selection would leave aria-activedescendant dangling.
export function activeRowId(rows, selected) {
  const row = rows.find((r) => r.seq === selected);
  return row && !isReset(row) ? 'feed-row-' + selected : undefined;
}

export function matchesFilter(entry, { kinds, errorsOnly, namespace, text }) {
  if (kinds && !kinds.includes(entry.kind)) return false;
  const failed = entry.status === 0 || entry.status >= 400;
  if (errorsOnly && !(failed && !(entry.status === 403 && entry.error === 'mfa_required'))) return false;
  if (namespace !== '*' && namespace !== undefined && (entry.namespace || '') !== namespace) return false;
  const q = (text || '').trim().toLowerCase();
  if (!q) return true;
  const hay = [entry.method, entry.path, statusLabel(entry.status), entry.clientId, entry.grantType, entry.error, entry.expectationId]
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

// eventBoot returns the boot part of an SSE id "<boot>-<seq>" (empty when absent).
export function eventBoot(id) {
  if (typeof id !== 'string') return '';
  const at = id.lastIndexOf('-');
  return at > 0 ? id.slice(0, at) : '';
}

// bootChanged reports whether the stream now comes from another mock start than
// `prev`. Unknown boots (empty) never count as a change.
export function bootChanged(prev, id) {
  const cur = eventBoot(id);
  return prev !== '' && cur !== '' && cur !== prev;
}

// pushCapped appends entry to buf in place and drops the oldest entries beyond cap.
export function pushCapped(buf, entry, cap) {
  buf.push(entry);
  if (buf.length > cap) buf.splice(0, buf.length - cap);
  return buf;
}

// visibleEntries returns the newest cap entries of an oldest-first list, and
// how many older ones are left out.
export function visibleEntries(entries, cap = 500) {
  const hidden = Math.max(0, entries.length - cap);
  return { shown: hidden ? entries.slice(hidden) : entries, hidden };
}

// restartAction says how to react to an incoming event: 'boot' for a new mock
// start (full reset), 'seq' for a restart seen only through the seq going back
// (ids without a boot part), or null for no action.
export function restartAction(knownBoot, lastSeq, lastEventId, seq) {
  if (bootChanged(knownBoot, lastEventId)) return 'boot';
  if (!eventBoot(lastEventId) && isRestart(lastSeq, seq)) return 'seq';
  return null;
}
