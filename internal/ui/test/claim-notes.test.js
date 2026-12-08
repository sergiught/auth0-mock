import test from 'node:test';
import assert from 'node:assert/strict';
import { claimNote } from '../static/lib/claim-notes.js';

test('global claims win', () => {
  assert.equal(claimNote('sub', 'x', { globalClaims: { sub: 'y' } }), 'from global claims');
});

test('permissions overlay by aud string or array', () => {
  const ctx = { overlayAudiences: ['https://a/'] };
  assert.equal(claimNote('permissions', [], { ...ctx, aud: ['https://a/', 'x'] }), 'from the permissions overlay (or the stored user\'s roles when MGMT_STORE is on)');
  assert.equal(claimNote('permissions', [], { ...ctx, aud: 'https://a/' }), 'from the permissions overlay (or the stored user\'s roles when MGMT_STORE is on)');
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

test('a mapped parameter that was sent beats global claims and the overlay', () => {
  const ctx = { globalClaims: { res: 'g' }, mappings: { resource: 'res' }, params: { resource: 'v' } };
  assert.equal(claimNote('res', 'v', ctx), 'from claim mappings (resource)');
  const perm = { overlayAudiences: ['a'], aud: 'a', mappings: { p: 'permissions' }, params: { p: 'x' } };
  assert.equal(claimNote('permissions', [], perm), 'from claim mappings (p)');
});

test('a mapping whose parameter was not sent falls back to the other sources', () => {
  const ctx = { globalClaims: { res: 'g' }, mappings: { resource: 'res' }, params: {} };
  assert.equal(claimNote('res', 'g', ctx), 'from global claims');
});

test('two sent parameters mapping to one claim report the last in sorted order', () => {
  const m = { a: 'custom', z: 'custom' };
  assert.equal(claimNote('custom', 'v', { mappings: m, params: { a: '1', z: '2' } }), 'from claim mappings (z)');
  assert.equal(claimNote('custom', 'v', { mappings: m, params: { a: '1' } }), 'from claim mappings (a)');
  assert.equal(claimNote('custom', 'v', { mappings: m }), 'from claim mappings (z)');
});
