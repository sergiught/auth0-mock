import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyJwt } from '../static/lib/verify.js';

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
  assert.deepEqual(await verifyJwt(token, jwks), { ok: true });
});

test('tampered payload', async () => {
  const { jwks, head, sig, token } = await setup();
  const r = await verifyJwt(`${head}.${b64({ sub: 'evil' })}.${sig}`, jwks);
  assert.deepEqual(r, { ok: false, reason: 'bad signature' });
  assert.equal((await verifyJwt(token, jwks)).ok, true);
});

test('unknown kid', async () => {
  const { token, jwks } = await setup('other');
  assert.deepEqual(await verifyJwt(token, jwks), { ok: false, reason: 'unknown kid' });
});

test('non-RS256 algs give a reason', async () => {
  for (const a of ['none', 'HS256']) {
    const r = await verifyJwt(`${b64({ alg: a })}.${b64({})}.sig`, { keys: [] });
    assert.equal(r.ok, false);
    assert.match(r.reason, new RegExp(a));
  }
});

test('not a JWT', async () => {
  assert.deepEqual(await verifyJwt('abc', { keys: [] }), { ok: false, reason: 'not JWT' });
});
