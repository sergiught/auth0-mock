// Pure helpers for the Live tab: saved filters and the row's outcome tag.
import { KINDS } from './feed.js';
import { explain } from './why.js';

export const FILTERS_KEY = 'auth0-mock-ui-live-filters';

export const KIND_LABELS = { auth: 'Auth', mgmt: 'Management', admin: 'Mock control', other: 'Other' };

export const DEFAULT_FILTERS = { kinds: KINDS, errorsOnly: false, text: '' };

// loadFilters never throws: blocked storage or bad JSON gives the defaults.
export function loadFilters(storage) {
  try {
    const raw = JSON.parse(storage.getItem(FILTERS_KEY));
    if (!raw || typeof raw !== 'object') return DEFAULT_FILTERS;
    const kinds = Array.isArray(raw.kinds) ? raw.kinds.filter((k) => KINDS.includes(k)) : KINDS;
    return { kinds, errorsOnly: raw.errorsOnly === true, text: typeof raw.text === 'string' ? raw.text : '' };
  } catch (e) {
    return DEFAULT_FILTERS;
  }
}

export function saveFilters(storage, filters) {
  try {
    storage.setItem(FILTERS_KEY, JSON.stringify(filters));
  } catch (e) { /* storage blocked */ }
}

// rowTags returns {kind, outcome}: kind is the muted tag (grant type for auth
// calls, else the kind label); outcome is {text, tone} or null.
export function rowTags(entry) {
  const kind = (entry.kind === 'auth' && entry.grantType) || KIND_LABELS[entry.kind] || entry.kind || '';
  const why = explain(entry);
  if (why) return { kind, outcome: { text: why.title, tone: why.tone } };
  if (entry.outcome) return { kind, outcome: { text: entry.outcome.replace('_', ' '), tone: 'ok' } };
  return { kind, outcome: null };
}
