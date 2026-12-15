import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyJwt, verifyWithRefresh, NOT_CHECKED, KEYS_UNAVAILABLE } from '../static/lib/verify.js';

const b64 = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
const alg = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };

async function setup(kid = 'k1') {
  const pair = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const head = b64({ alg: 'RS256', typ: 'JWT', kid });
  const pay = b64({ sub: 'u' });
  const sig = Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, new TextEncoder().encode(`${head}.${pay}`))).toString('base64url');
  return { token: `${head}.${pay}.${sig}`, jwks: { keys: [{ ...jwk, kid: 'k1' }] }, head, sig };
}

test('valid token', async () => {
  const { token, jwks } = await setup();
  assert.deepEqual(await verifyJwt(token, jwks), { valid: true, kid: 'k1', alg: 'RS256' });
});

test('tampered payload', async () => {
  const { jwks, head, sig, token } = await setup();
  const r = await verifyJwt(`${head}.${b64({ sub: 'evil' })}.${sig}`, jwks);
  assert.equal(r.valid, false);
  assert.equal(r.reason, 'bad signature');
  assert.equal((await verifyJwt(token, jwks)).valid, true);
});

test('unknown kid', async () => {
  const { token, jwks } = await setup('other');
  const r = await verifyJwt(token, jwks);
  assert.equal(r.valid, false);
  assert.equal(r.reason, 'unknown kid');
});

test('alg none and HS256 give their reasons', async () => {
  const mk = (h) => `${b64(h)}.${b64({})}.sig`;
  assert.equal((await verifyJwt(mk({ alg: 'none' }), { keys: [] })).reason, 'alg none');
  const r = await verifyJwt(mk({ alg: 'HS256', kid: 'k1' }), { keys: [] });
  assert.deepEqual(r, { valid: false, kid: 'k1', alg: 'HS256', reason: 'unsupported alg HS256' });
});

test('RS256 without kid', async () => {
  assert.equal((await verifyJwt(`${b64({ alg: 'RS256' })}.${b64({})}.sig`, { keys: [] })).reason, 'no kid');
});

test('not a JWT never throws', async () => {
  for (const t of ['abc', '', undefined, 'a.b.c', '!!.!!.!!']) {
    const r = await verifyJwt(t, { keys: [] });
    assert.equal(r.valid, false);
    assert.equal(r.reason, 'not a JWT');
  }
});

test('real unsigned alg:none token with trailing dot', async () => {
  const r = await verifyJwt(`${b64({ alg: 'none' })}.${b64({ sub: 'u' })}.`, { keys: [] });
  assert.equal(r.valid, false);
  assert.equal(r.reason, 'alg none');
});

test('bad jwks shapes give unknown kid without throwing', async () => {
  const { token } = await setup();
  for (const jwks of [null, undefined, { keys: {} }, { keys: [null] }]) {
    const r = await verifyJwt(token, jwks);
    assert.equal(r.valid, false);
    assert.equal(r.reason, 'unknown kid');
  }
});

test('no WebCrypto: signature not checked, never bad signature', async () => {
  const { token, jwks } = await setup();
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  try {
    const r = await verifyJwt(token, jwks);
    assert.equal(r.valid, false);
    assert.equal(r.reason, NOT_CHECKED);
  } finally {
    Object.defineProperty(globalThis, 'crypto', saved);
  }
});

test('verifyWithRefresh refetches once on unknown kid', async () => {
  const { token, jwks } = await setup();
  const calls = [];
  const r = await verifyWithRefresh(token, async () => { calls.push('load'); return calls.length === 1 ? { keys: [] } : jwks; }, () => calls.push('evict'));
  assert.equal(r.valid, true);
  assert.deepEqual(calls, ['load', 'evict', 'load']);
});

test('verifyWithRefresh does not refetch otherwise', async () => {
  const { token, jwks } = await setup();
  let n = 0;
  const r = await verifyWithRefresh(token, async () => { n++; return jwks; }, () => {});
  assert.equal(r.valid, true);
  assert.equal(n, 1);
});

test('verifyJwt reports KEYS_UNAVAILABLE when keys could not be loaded', async () => {
  const { token } = await setup();
  const r = await verifyJwt(token, { keys: [], unavailable: true });
  assert.equal(r.valid, false);
  assert.equal(r.reason, KEYS_UNAVAILABLE);
});

test('verifyJwt still rejects alg none without checking keys', async () => {
  const r = await verifyJwt(`${b64({ alg: 'none' })}.${b64({ sub: 'u' })}.`, { keys: [], unavailable: true });
  assert.equal(r.reason, 'alg none');
});

test('verifyWithRefresh does not retry when keys are unavailable', async () => {
  const { token } = await setup();
  let loads = 0;
  let evicts = 0;
  const r = await verifyWithRefresh(token, async () => { loads++; return { keys: [], unavailable: true }; }, () => { evicts++; });
  assert.equal(r.reason, KEYS_UNAVAILABLE);
  assert.equal(loads, 1);
  assert.equal(evicts, 0);
});
