// Pure helpers for the Playground's Mock settings cards.

// permissionsPath builds the /admin0/permissions path for an audience. Audiences go in raw
// (slashes and colons are fine); only %, ?, # and spaces would change the URL, so only they
// are escaped.
export function permissionsPath(audience) {
  return '/admin0/permissions/' + audience.replace(/[%?# ]/g, (c) => encodeURIComponent(c));
}

function parseObject(text) {
  let value;
  try { value = JSON.parse(text); } catch (e) { return { ok: false, error: 'Invalid JSON: ' + e.message }; }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, error: 'Claims must be a JSON object' };
  }
  return { ok: true, value };
}

export function parseClaimsInput(text) {
  return parseObject(text);
}

export function parseMappingsInput(text) {
  const r = parseObject(text);
  if (!r.ok) return r;
  if (!Object.values(r.value).every((v) => typeof v === 'string')) {
    return { ok: false, error: 'Every mapping value must be a string (claim name)' };
  }
  return r;
}

// parsePermissionsInput turns "a, b  c" into ['a', 'b', 'c'] without empties or duplicates.
export function parsePermissionsInput(text) {
  return [...new Set(text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean))];
}

// Turns the match rows into a { key: value } object. Fully blank rows are
// skipped, but a half-filled row is an error so it is not silently dropped.
export function matchFromPairs(pairs) {
  const match = {};
  for (const p of pairs) {
    const k = p.k.trim();
    // The value is kept as typed, since a match may depend on exact spaces; it only counts as blank when it is all whitespace.
    const v = p.v;
    const blank = !v.trim();
    if (!k && blank) continue;
    if (!k) return { match: {}, error: 'Match key required' };
    if (blank) return { match: {}, error: 'Match value required for ' + k };
    if (Object.hasOwn(match, k)) return { match: {}, error: 'Duplicate match key ' + k };
    match[k] = v;
  }
  return { match, error: '' };
}
