import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeJwt } from '../static/lib/jwt.js';

const b64u = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');

test('decodes a token', () => {
  const t = `${b64u({ alg: 'RS256' })}.${b64u({ sub: 'auth0|1', name: 'Zoë ✓' })}.sig`;
  const d = decodeJwt(t);
  assert.deepEqual(d.header, { alg: 'RS256' });
  assert.deepEqual(d.payload, { sub: 'auth0|1', name: 'Zoë ✓' });
  assert.equal(d.signature, 'sig');
  assert.equal(d.parts.length, 3);
  assert.equal(d.parts[2], 'sig');
});

test('malformed tokens give null', () => {
  assert.equal(decodeJwt('abc'), null);
  assert.equal(decodeJwt('a.b'), null);
  assert.equal(decodeJwt('!!.@@.sig'), null);
  assert.equal(decodeJwt(`${b64u('not json')}.${b64u('{}')}.s`), null);
  assert.equal(decodeJwt(''), null);
  assert.equal(decodeJwt(undefined), null);
});

test('decodeJwt rejects a payload or header that is not an object', () => {
  const b = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  assert.equal(decodeJwt(`${b({ alg: 'RS256' })}.${b(null)}.sig`), null);
  assert.equal(decodeJwt(`${b({ alg: 'RS256' })}.${b([1])}.sig`), null);
  assert.equal(decodeJwt(`${b({ alg: 'RS256' })}.${b(5)}.sig`), null);
  assert.equal(decodeJwt(`${b('x')}.${b({ a: 1 })}.sig`), null);
  assert.ok(decodeJwt(`${b({ alg: 'RS256' })}.${b({ a: 1 })}.sig`));
});
