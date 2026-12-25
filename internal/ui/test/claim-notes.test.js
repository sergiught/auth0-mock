import test from 'node:test';
import assert from 'node:assert/strict';
import { claimNote, pastedCtx } from '../static/lib/claim-notes.js';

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

test('a pasted ID token gets the notes for ID tokens', () => {
  const ctx = {
    globalClaims: { tier: 'free' }, mappings: { resource: 'res' }, userClaims: [{ plan: 'api' }],
    idToken: { globalClaims: {}, mappings: {}, idTokenClaims: { nonce: 'wrong' }, userClaims: [{ plan: 'web' }] },
  };
  const note = (payload, name) => claimNote(name, payload[name], pastedCtx(ctx, payload));

  // What a test can set wrong on purpose, such as aud, does not change the answer.
  const id = { aud: ['other'], azp: 'app', auth_time: 1, nonce: 'wrong', plan: 'web', tier: 'x', res: 'x' };
  assert.equal(note(id, 'nonce'), 'from the ID token claims');
  assert.equal(note(id, 'plan'), 'may come from the claims set for one user');
  assert.equal(note(id, 'tier'), '');
  assert.equal(note(id, 'res'), '');

  // A login's access token has no gty, and a test can add auth_time to it.
  for (const access of [
    { aud: ['https://api/'], azp: 'app', scope: 'openid', tier: 'free' },
    { aud: ['https://api/'], azp: 'app', scope: 'openid', auth_time: 1, tier: 'free' },
    { aud: ['https://api/'], azp: 'app', gty: 'password', auth_time: 1, tier: 'free' },
  ]) {
    assert.equal(note(access, 'tier'), 'from global claims');
  }
  assert.deepEqual(pastedCtx({}, id), {});
});

test('a pasted ID token can have scope and gty set as claims', () => {
  const ctx = {
    globalClaims: { tier: 'free' },
    idToken: { globalClaims: {}, idTokenClaims: { scope: 'openid', plan: 'web' }, userClaims: [{ gty: 'custom' }] },
  };
  const note = (payload, name) => claimNote(name, payload[name], pastedCtx(ctx, payload));

  assert.equal(note({ auth_time: 1, scope: 'openid', plan: 'web' }, 'plan'), 'from the ID token claims');
  assert.equal(note({ auth_time: 1, gty: 'custom', plan: 'web' }, 'plan'), 'from the ID token claims');
  // Other values were not set for ID tokens, so they still belong to an access token.
  assert.equal(note({ auth_time: 1, scope: 'openid email', tier: 'free' }, 'tier'), 'from global claims');
  assert.equal(note({ auth_time: 1, gty: 'password', tier: 'free' }, 'tier'), 'from global claims');
});

test('a pasted ID token can have text set as its auth_time', () => {
  const mappings = { login_time: 'auth_time' };
  const token = { auth_time: 'sentinel', plan: 'web' };
  const note = (idToken) => claimNote('plan', 'web', pastedCtx({ mappings, idToken: { mappings: {}, ...idToken } }, token));

  assert.equal(note({ idTokenClaims: token }), 'from the ID token claims');
  assert.equal(note({ userClaims: [token] }), 'may come from the claims set for one user');
});

test('a pasted access token without a scope can have auth_time set as a claim', () => {
  const note = (ctx, payload) => claimNote('tier', payload.tier, pastedCtx({ ...ctx, idToken: { globalClaims: {}, userClaims: [] } }, payload));
  const token = { aud: ['https://api/'], azp: 'app', auth_time: 1, tier: 'free' };

  assert.equal(note({ globalClaims: { auth_time: 1, tier: 'free' } }, token), 'from global claims');
  assert.equal(note({ globalClaims: { tier: 'free' }, userClaims: [{ auth_time: 1 }] }, token), 'from global claims');
  // A mapped request parameter is text; the mock's own auth_time is a number, also when a mapping exists.
  const mapped = { globalClaims: { tier: 'free' }, mappings: { login_time: 'auth_time' } };
  assert.equal(note(mapped, { ...token, auth_time: '1' }), 'from global claims');
  assert.equal(note(mapped, token), '');
  // The auth_time of a real login is another value.
  assert.equal(note({ globalClaims: { auth_time: 1, tier: 'free' } }, { ...token, auth_time: 1766700000 }), '');
});

test('the note on aud fits both kinds of token', () => {
  assert.match(claimNote('aud', ['app'], {}), /API.*client/);
});
