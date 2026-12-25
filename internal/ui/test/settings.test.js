import test from 'node:test';
import assert from 'node:assert/strict';
import { permissionsPath, parseClaimsInput, parseMappingsInput, parsePermissionsInput, matchFromPairs, faultFromForm, faultSummary, publishedKids } from '../static/lib/settings.js';

test('permissionsPath escapes only %, ?, # and spaces', () => {
  assert.equal(permissionsPath('https://a/b?x#y'), '/admin0/permissions/https://a/b%3Fx%23y');
  assert.equal(permissionsPath('http://e/api/v2/'), '/admin0/permissions/http://e/api/v2/');
  assert.equal(permissionsPath('a b%c'), '/admin0/permissions/a%20b%25c');
});

test('parseClaimsInput accepts only a JSON object', () => {
  assert.deepEqual(parseClaimsInput('{"a":1}'), { ok: true, value: { a: 1 } });
  for (const bad of ['[1]', '1', '"x"', 'null', 'true']) {
    assert.deepEqual(parseClaimsInput(bad), { ok: false, error: 'Claims must be a JSON object' });
  }
  const r = parseClaimsInput('{oops');
  assert.equal(r.ok, false);
  assert.match(r.error, /^Invalid JSON/);
  assert.equal(parseClaimsInput('').ok, false);
});

test('parseMappingsInput needs an object of strings', () => {
  assert.deepEqual(parseMappingsInput('{"resource":"res"}'), { ok: true, value: { resource: 'res' } });
  assert.deepEqual(parseMappingsInput('{"a":1}'), { ok: false, error: 'Every mapping value must be a string (claim name)' });
  assert.deepEqual(parseMappingsInput('[]'), { ok: false, error: 'Claims must be a JSON object' });
  assert.equal(parseMappingsInput('{').ok, false);
});

test('parsePermissionsInput splits, trims and dedupes', () => {
  assert.deepEqual(parsePermissionsInput('read:a, read:a  write:b'), ['read:a', 'write:b']);
  assert.deepEqual(parsePermissionsInput(' ,, \n'), []);
});

test('matchFromPairs skips empty rows', () => {
  assert.deepEqual(matchFromPairs([{ k: '', v: '' }, { k: 'prompt', v: 'login' }]), { match: { prompt: 'login' }, error: '' });
});

test('matchFromPairs flags a key without a value', () => {
  assert.equal(matchFromPairs([{ k: 'prompt', v: ' ' }]).error, 'Match value required for prompt');
});

test('matchFromPairs flags a value without a key', () => {
  assert.equal(matchFromPairs([{ k: ' ', v: 'x' }]).error, 'Match key required');
});

test('matchFromPairs trims keys', () => {
  assert.deepEqual(matchFromPairs([{ k: ' a ', v: '1' }]).match, { a: '1' });
});

test('matchFromPairs flags a duplicate key, including one that only differs by spaces', () => {
  assert.deepEqual(matchFromPairs([{ k: 'prompt', v: 'login' }, { k: ' prompt ', v: 'none' }]), { match: {}, error: 'Duplicate match key prompt' });
});

test('matchFromPairs keeps a parameter named __proto__', () => {
  assert.equal(JSON.stringify(matchFromPairs([{ k: '__proto__', v: 'x' }]).match), '{"__proto__":"x"}');
  assert.equal(matchFromPairs([{ k: '__proto__', v: 'x' }, { k: '__proto__', v: 'y' }]).error, 'Duplicate match key __proto__');
});

test('matchFromPairs keeps values exactly as typed', () => {
  assert.deepEqual(matchFromPairs([{ k: 'a', v: ' x y ' }]).match, { a: ' x y ' });
});

const blankFault = { path: '', method: '', status: '', headers: '', body: '', delay: '', drop: false, times: '', pairs: [{ k: '', v: '' }] };

test('faultFromForm sends only the fields that were filled in', () => {
  assert.deepEqual(faultFromForm({ ...blankFault, path: ' /oauth/token ', delay: ' 3s ' }), { json: '{"path":"/oauth/token","delay":"3s"}', error: '' });
  assert.equal(faultFromForm({ ...blankFault, path: '/userinfo', drop: true }).json, '{"path":"/userinfo","drop":true}');
});

test('faultFromForm turns every field into its rule value', () => {
  const { json, error } = faultFromForm({
    path: '/oauth/token', method: 'post', status: '429', headers: '{"Retry-After":"1"}', body: '{"error":"too_many_requests"}',
    delay: '1s', drop: false, times: '2', pairs: [{ k: 'grant_type', v: 'refresh_token' }],
  });
  assert.equal(error, '');
  assert.deepEqual(JSON.parse(json), {
    path: '/oauth/token', method: 'post', status: 429, headers: { 'Retry-After': '1' }, body: { error: 'too_many_requests' },
    delay: '1s', times: 2, match: { grant_type: 'refresh_token' },
  });
});

test('faultFromForm sends the body as it was typed', () => {
  for (const body of ['null', 'false', '0', '{"id":9007199254740993,"n":1.0}', '{\n  "a": 1\n}\n']) {
    assert.equal(faultFromForm({ ...blankFault, path: '/x', status: '500', body }).json, '{"path":"/x","status":500,"body":' + body + '}');
  }
});

test('faultFromForm says what is wrong with the form', () => {
  assert.equal(faultFromForm(blankFault).error, 'Path is required');
  assert.match(faultFromForm({ ...blankFault, path: '/x', body: '{' }).error, /^Body: invalid JSON: /);
  assert.match(faultFromForm({ ...blankFault, path: '/x', headers: 'Retry-After: 1' }).error, /^Headers: invalid JSON: /);
  for (const headers of ['[]', 'null', '1', '{"Retry-After":1}']) {
    assert.equal(faultFromForm({ ...blankFault, path: '/x', headers }).error, 'Headers must be a JSON object of strings');
  }
  assert.equal(faultFromForm({ ...blankFault, path: '/x', pairs: [{ k: 'a', v: '' }] }).error, 'Match value required for a');
});

test('faultSummary says what a rule does and how many calls it has left', () => {
  assert.equal(faultSummary({ status: 503 }), 'answers 503');
  assert.equal(faultSummary({ status: 429, delay: '1s', times: 2 }), 'answers 429 after 1s, 2 calls left');
  assert.equal(faultSummary({ drop: true, times: 1 }), 'drops the connection, 1 call left');
  assert.equal(faultSummary({ delay: '3s' }), 'answers normally after 3s');
});

test('publishedKids lists the key IDs in order', () => {
  assert.deepEqual(publishedKids({ keys: [{ kid: 'new' }, { kid: 'old' }] }), ['new', 'old']);
});

// A failure rule can make /.well-known/jwks.json answer 200 with any body.
test('publishedKids skips what is not a key', () => {
  for (const bad of [null, 'x', [], {}, { keys: null }, { keys: {} }, { keys: 'x' }]) {
    assert.deepEqual(publishedKids(bad), []);
  }
  assert.deepEqual(publishedKids({ keys: [null, 1, {}, { kid: {} }, { kid: 'a' }] }), ['a']);
});
