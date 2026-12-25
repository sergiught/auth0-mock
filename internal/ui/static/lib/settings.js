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
  const match = new Map();
  for (const p of pairs) {
    const k = p.k.trim();
    // The value is kept as typed, since a match may depend on exact spaces; it only counts as blank when it is all whitespace.
    const v = p.v;
    const blank = !v.trim();
    if (!k && blank) continue;
    if (!k) return { match: {}, error: 'Match key required' };
    if (blank) return { match: {}, error: 'Match value required for ' + k };
    if (match.has(k)) return { match: {}, error: 'Duplicate match key ' + k };
    match.set(k, v);
  }
  return { match: Object.fromEntries(match), error: '' };
}

function parseField(name, text) {
  try { return { value: JSON.parse(text), error: '' }; } catch (e) { return { error: name + ': invalid JSON: ' + e.message }; }
}

// faultFromForm turns the failing endpoints form into the JSON of an /admin0/faults rule. It
// leaves out blank fields. The mock checks the values, so only what cannot be sent is refused here.
export function faultFromForm(form) {
  const fail = (error) => ({ json: '', error });
  const path = form.path.trim();
  if (!path) return fail('Path is required');
  const rule = { path };
  if (form.method) rule.method = form.method;
  if (form.status) rule.status = Number(form.status);
  if (form.headers.trim()) {
    const { value, error } = parseField('Headers', form.headers);
    if (error) return fail(error);
    if (value === null || typeof value !== 'object' || Array.isArray(value) || !Object.values(value).every((v) => typeof v === 'string')) {
      return fail('Headers must be a JSON object of strings');
    }
    rule.headers = value;
  }
  if (form.body.trim()) {
    const { error } = parseField('Body', form.body);
    if (error) return fail(error);
  }
  if (form.delay.trim()) rule.delay = form.delay.trim();
  if (form.drop) rule.drop = true;
  if (form.times) rule.times = Number(form.times);
  const { match, error } = matchFromPairs(form.pairs);
  if (error) return fail(error);
  if (Object.keys(match).length) rule.match = match;
  let json = JSON.stringify(rule);
  // The body goes in as it was typed: JavaScript would round its large numbers.
  if (form.body.trim()) json = json.slice(0, -1) + ',"body":' + form.body + '}';
  return { json, error: '' };
}

// faultSummary says what a rule does. The mock counts `times` down, so it is what is left.
export function faultSummary(rule) {
  let text = 'answers normally';
  if (rule.drop) text = 'drops the connection';
  else if (rule.status) text = 'answers ' + rule.status;
  if (rule.delay) text += ' after ' + rule.delay;
  if (rule.times) text += ', ' + rule.times + (rule.times === 1 ? ' call' : ' calls') + ' left';
  return text;
}

// publishedKids lists the key IDs in a JWKS, the signing key first. A failure rule can make the
// JWKS endpoint answer with any JSON, so what is not a key is skipped.
export function publishedKids(jwks) {
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  return keys.map((k) => k?.kid).filter((kid) => typeof kid === 'string');
}
