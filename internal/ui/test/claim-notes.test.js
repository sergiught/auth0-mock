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

test('claims set for every ID token', () => {
  assert.equal(claimNote('nonce', 'wrong', { idTokenClaims: { nonce: 'wrong' } }), 'from the ID token claims');
});

test('claims set for one user are only a possible source, and only when the value matches', () => {
  const ctx = { globalClaims: { tier: 'free' }, userClaims: [{ other: 1 }, { tier: 'gold', roles: ['a', 'b'] }] };
  assert.equal(claimNote('tier', 'gold', ctx), 'may come from the claims set for one user');
  assert.equal(claimNote('tier', 'free', ctx), 'from global claims');
  assert.equal(claimNote('roles', ['a', 'b'], ctx), 'may come from the claims set for one user');
  assert.equal(claimNote('roles', ['a'], ctx), '');
  assert.equal(claimNote('tier', 'gold', { ...ctx, idTokenClaims: { tier: 'x' }, globalClaims: {} }), 'may come from the claims set for one user');
  assert.equal(claimNote('permissions', ['p'], { userClaims: [{ permissions: ['p'] }], overlayAudiences: ['a'], aud: 'a' }), 'may come from the claims set for one user');
});

test('a sent mapping beats the claims set for one user', () => {
  const ctx = { userClaims: [{ res: 'v' }], mappings: { resource: 'res' }, params: { resource: 'v' } };
  assert.equal(claimNote('res', 'v', ctx), 'from claim mappings (resource)');
});
