import test from 'node:test';
import assert from 'node:assert/strict';
import { permissionsPath, parseClaimsInput, parseMappingsInput, parsePermissionsInput, matchFromPairs } from '../static/lib/settings.js';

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

test('matchFromPairs keeps values exactly as typed', () => {
  assert.deepEqual(matchFromPairs([{ k: 'a', v: ' x y ' }]).match, { a: ' x y ' });
});
