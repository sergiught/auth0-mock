import test from 'node:test';
import assert from 'node:assert/strict';
import { FILTERS_KEY, DEFAULT_FILTERS, loadFilters, saveFilters, rowTags } from '../static/lib/live.js';

const mem = (init) => {
  const m = new Map(init ? [[FILTERS_KEY, init]] : []);
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, v) };
};

test('key is prefixed', () => assert.ok(FILTERS_KEY.startsWith('auth0-mock-ui-')));

test('loadFilters defaults when empty, bad or blocked', () => {
  assert.deepEqual(loadFilters(mem()), DEFAULT_FILTERS);
  assert.deepEqual(loadFilters(mem('{nope')), DEFAULT_FILTERS);
  assert.deepEqual(loadFilters(mem('7')), DEFAULT_FILTERS);
  assert.deepEqual(loadFilters({ getItem() { throw new Error('blocked'); } }), DEFAULT_FILTERS);
});

test('save then load round-trips', () => {
  const s = mem();
  saveFilters(s, { kinds: ['auth'], errorsOnly: true, text: 'x' });
  assert.deepEqual(loadFilters(s), { kinds: ['auth'], errorsOnly: true, text: 'x' });
});

test('loadFilters drops unknown kinds and bad types', () => {
  const s = mem(JSON.stringify({ kinds: ['auth', 'bogus'], errorsOnly: 'yes', text: 5 }));
  assert.deepEqual(loadFilters(s), { kinds: ['auth'], errorsOnly: false, text: '' });
});

test('saveFilters survives blocked storage', () => {
  saveFilters({ setItem() { throw new Error('blocked'); } }, DEFAULT_FILTERS);
});

test('rowTags', () => {
  assert.deepEqual(rowTags({ kind: 'auth', grantType: 'password', status: 200 }), { kind: 'password', outcome: null });
  assert.deepEqual(rowTags({ kind: 'mgmt', status: 201, outcome: 'stored' }), { kind: 'Management', outcome: { text: 'stored', tone: 'ok' } });
  assert.deepEqual(rowTags({ kind: 'mgmt', status: 404, outcome: 'no_match' }).outcome, { text: 'No stub matched', tone: 'err' });
  assert.deepEqual(rowTags({ kind: 'auth', grantType: 'password', status: 403, error: 'mfa_required' }).outcome, { text: 'mfa_required', tone: 'warn' });
  assert.equal(rowTags({ kind: 'other', status: 200 }).kind, 'Other');
});
