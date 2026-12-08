import test from 'node:test';
import assert from 'node:assert/strict';
import { challengeS256, randomString } from '../static/lib/pkce.js';

test('RFC 7636 appendix B vector', async () => {
  assert.equal(await challengeS256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
});

test('verifier is url-safe and 43 chars for 32 bytes', () => {
  const v = randomString();
  assert.match(v, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(v, randomString());
});
