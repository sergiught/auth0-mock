import test from 'node:test';
import assert from 'node:assert/strict';
import { tokenCards, relativeTime, claimTime, claimRows } from '../static/lib/claims.js';

test('tokenCards keeps a fixed order and skips missing tokens', () => {
  const cards = tokenCards({ idToken: { sub: 'a' }, request: { sub: 'b' } });
  assert.deepEqual(cards.map((c) => c.key), ['request', 'idToken']);
  assert.equal(cards[0].label, 'Request bearer');
  assert.deepEqual(tokenCards(undefined), []);
  assert.deepEqual(tokenCards({ accessToken: null }), []);
});

test('relativeTime', () => {
  const now = 1_000_000_000_000;
  const s = now / 1000;
  assert.equal(relativeTime(s + 23 * 3600, now), 'in 23 h');
  assert.equal(relativeTime(s - 300, now), '5 min ago');
  assert.equal(relativeTime(s + 10, now), 'in 10 s');
  assert.equal(relativeTime(s - 2 * 86400, now), '2 d ago');
});

test('relativeTime picks the unit from the rounded value', () => {
  assert.equal(relativeTime(3590, 0), 'in 1 h');
  assert.equal(relativeTime(-3590, 0), '1 h ago');
  assert.equal(relativeTime(86370, 0), 'in 1 d');
  assert.equal(relativeTime(59, 0), 'in 59 s');
  assert.equal(relativeTime(0, 0), 'now');
});

test('claimTime has no relative part without a clock reading', () => {
  const t = claimTime(1000, null);
  assert.equal(t.relative, null);
  assert.match(t.local, /^\d{4}-\d\d-\d\d /);
  assert.equal(claimRows({ exp: 1000 }, null)[0].time.relative, null);
});

test('claimTime and claimRows', () => {
  const now = 1_000_000_000_000;
  const t = claimTime(now / 1000 + 3600, now);
  assert.equal(t.relative, 'in 1 h');
  assert.match(t.local, /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  assert.equal(claimTime('x', now), null);
  const rows = claimRows({ sub: 'u', exp: now / 1000 + 60 }, now);
  assert.equal(rows[0].time, null);
  assert.equal(rows[1].time.relative, 'in 1 min');
});

test('isLongValue', async () => {
  const { isLongValue, COLLAPSE_AT } = await import('../static/lib/claims.js');
  assert.equal(isLongValue('a'.repeat(COLLAPSE_AT + 1)), true);
  assert.equal(isLongValue('a'.repeat(COLLAPSE_AT)), false);
  assert.equal(isLongValue(12345), false);
});
