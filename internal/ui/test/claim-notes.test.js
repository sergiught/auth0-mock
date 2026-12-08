import test from 'node:test';
import assert from 'node:assert/strict';
import { claimNote } from '../static/lib/claim-notes.js';

test('global claims win', () => {
  assert.equal(claimNote('sub', 'x', { globalClaims: { sub: 'y' } }), 'from global claims');
});

test('permissions overlay by aud string or array', () => {
  const ctx = { overlayAudiences: ['https://a/'] };
  assert.equal(claimNote('permissions', [], { ...ctx, aud: ['https://a/', 'x'] }), 'from the permissions overlay');
  assert.equal(claimNote('permissions', [], { ...ctx, aud: 'https://a/' }), 'from the permissions overlay');
  assert.match(claimNote('permissions', [], { ...ctx, aud: 'other' }), /permissions/i);
});

test('claim mappings name the parameter', () => {
  assert.equal(claimNote('res', 'v', { mappings: { resource: 'res' } }), 'from claim mappings (resource)');
});

test('known and unknown claims', () => {
  for (const k of ['iss', 'sub', 'aud', 'exp', 'iat', 'nbf', 'azp', 'scope', 'permissions', 'gty', 'org_id', 'auth_time', 'nonce', 'amr', 'email', 'name', 'sid', 'jti']) {
    assert.notEqual(claimNote(k, '', {}), '', k);
  }
  assert.equal(claimNote('custom', '', {}), '');
});
