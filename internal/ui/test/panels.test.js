import test from 'node:test';
import assert from 'node:assert/strict';
import { collectionTabs, itemPath, railNamespace, shouldRefresh, throttle, loadOpen, saveOpen, RAIL_KEY } from '../static/lib/panels.js';

test('collectionTabs: one tab per present collection with counts', () => {
  const tabs = collectionTabs({ expectations: [], management: {
    users: [{ user_id: 'auth0|1', email: 'a@x.io' }, { user_id: 'auth0|2' }],
    clients: [{ client_id: 'c1', name: 'web' }],
    'resource-servers': [{ id: 'rs1', identifier: 'https://api' }],
    tenant_settings: { a: 1 },
  } });
  assert.deepEqual(tabs.map((t) => [t.key, t.count]), [['users', 2], ['clients', 1], ['resource-servers', 1]]);
  assert.deepEqual(tabs[0].items, [{ id: 'auth0|1', name: 'a@x.io' }, { id: 'auth0|2', name: 'auth0|2' }]);
  assert.equal(tabs[2].items[0].name, 'https://api');
});

test('collectionTabs: empty export or store off gives no tabs', () => {
  assert.deepEqual(collectionTabs({}), []);
  assert.deepEqual(collectionTabs(null), []);
  assert.deepEqual(collectionTabs({ management: 'x' }), []);
});

test('itemPath encodes the id', () => {
  assert.equal(itemPath('users', 'auth0|1/x'), '/api/v2/users/auth0%7C1%2Fx');
});

test('railNamespace', () => {
  assert.equal(railNamespace('*'), '');
  assert.equal(railNamespace('team'), 'team');
  assert.equal(railNamespace(undefined), '');
});

test('shouldRefresh: non-GET in the shown namespace, or a reset', () => {
  assert.equal(shouldRefresh({ method: 'POST', namespace: '' }, ''), true);
  assert.equal(shouldRefresh({ method: 'DELETE' }, '*'), true);
  assert.equal(shouldRefresh({ method: 'GET' }, ''), false);
  assert.equal(shouldRefresh({ method: 'POST', namespace: 'a' }, ''), false);
  assert.equal(shouldRefresh({ method: 'POST', namespace: 'a' }, 'a'), true);
  assert.equal(shouldRefresh({ label: 'reset' }, 'a'), true);
  assert.equal(shouldRefresh(null, ''), false);
  assert.equal(shouldRefresh({ method: 'GET', namespace: '', outcome: 'matched' }, ''), true);
  assert.equal(shouldRefresh({ method: 'GET', namespace: 'a', outcome: 'matched' }, ''), false);
  assert.equal(shouldRefresh({ method: 'GET', namespace: '', outcome: 'stored' }, ''), false);
});

test('throttle runs once per window and later calls do not postpone it', () => {
  const pending = new Map();
  let n = 0;
  const timers = {
    setTimeout: (f) => { pending.set(++n, f); return n; },
    clearTimeout: (id) => pending.delete(id),
  };
  let calls = 0;
  const t = throttle(() => { calls++; }, 500, timers);
  t(); t(); t();
  assert.equal(pending.size, 1);
  const [[id, f]] = [...pending]; pending.delete(id); f();
  assert.equal(calls, 1);
  t();
  assert.equal(pending.size, 1);
  t.cancel();
  assert.equal(pending.size, 0);
});

test('narrow screens start with the rail collapsed unless saved', () => {
  const empty = { getItem: () => null };
  assert.equal(loadOpen(empty, true).rail, false);
  assert.equal(loadOpen(empty, false).rail, true);
  assert.equal(loadOpen({ getItem: () => JSON.stringify({ rail: true }) }, true).rail, true);
});

test('open state round-trips and survives bad storage', () => {
  const m = new Map();
  const s = { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, v) };
  assert.deepEqual(loadOpen(s), { rail: true, sections: ['stubs'] });
  saveOpen(s, { rail: false, sections: ['clock'] });
  assert.ok(m.has(RAIL_KEY));
  assert.deepEqual(loadOpen(s), { rail: false, sections: ['clock'] });
  assert.deepEqual(loadOpen({ getItem() { throw new Error('x'); } }), { rail: true, sections: ['stubs'] });
});
