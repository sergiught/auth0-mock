import test from 'node:test';
import assert from 'node:assert/strict';
import { SECTIONS, sectionFromHash, acceptCallback, loginStepError, clientPick } from '../static/lib/playground.js';

test('sections order', () => {
  assert.deepEqual(SECTIONS.map((s) => s.id), ['token', 'login', 'device', 'mfa', 'decode', 'exchange', 'settings']);
});

test('sectionFromHash', () => {
  assert.equal(sectionFromHash('#/playground/nope'), 'token');
  assert.equal(sectionFromHash('#/playground'), 'token');
  assert.equal(sectionFromHash('#/playground/mfa'), 'mfa');
});

test('acceptCallback', () => {
  const ev = (o) => ({ origin: 'http://h', data: { type: 'auth0-mock-callback', state: 's', code: 'c' }, ...o });
  assert.equal(acceptCallback(ev({ origin: 'http://evil' }), 'http://h', 's'), null);
  assert.equal(acceptCallback(ev({ data: { type: 'other', state: 's' } }), 'http://h', 's'), null);
  assert.deepEqual(acceptCallback(ev({ data: { type: 'auth0-mock-callback', state: 'x' } }), 'http://h', 's'), { ok: false, reason: 'state mismatch' });
  assert.deepEqual(acceptCallback(ev(), 'http://h', 's'), { ok: true, code: 'c' });
});

test('loginStepError copy', () => {
  assert.equal(loginStepError('blocked'), 'Popup blocked: allow popups for this page');
  assert.equal(loginStepError('closed'), 'Login window closed');
  assert.equal(loginStepError('state'), 'State mismatch');
});

test('clientPick', () => {
  const cs = [{ client_id: 'a', client_secret: 'sa' }, { client_id: 'b', client_secret: 'sb' }, { client_id: 'spa' }];
  assert.deepEqual(clientPick(cs, 'a', '', ''), { clientId: 'a', secret: 'sa' });
  assert.deepEqual(clientPick(cs, 'b', 'sa', 'sa'), { clientId: 'b', secret: 'sb' });
  assert.deepEqual(clientPick(cs, 'a', 'mine', ''), { clientId: 'a' });
  assert.deepEqual(clientPick(cs, 'spa', 'sa', 'sa'), { clientId: 'spa' });
  assert.deepEqual(clientPick(cs, 'x', 'sa', 'sa'), { clientId: 'x' });
  assert.deepEqual(clientPick(cs, 'b', 'sa', ''), { clientId: 'b' });
});
