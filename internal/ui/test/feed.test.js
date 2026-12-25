import test from 'node:test';
import assert from 'node:assert/strict';
import { KINDS, activeRowId, matchesFilter, mergeEntries, isReset, eventBoot, bootChanged, isRestart, restartAction, pushCapped, visibleEntries } from '../static/lib/feed.js';

const e = (seq, extra = {}) => ({ seq, kind: 'auth', method: 'POST', path: '/oauth/token', status: 200, namespace: '', ...extra });
const all = { kinds: KINDS, errorsOnly: false, namespace: '*', text: '' };

test('KINDS', () => assert.deepEqual(KINDS, ['auth', 'mgmt', 'admin', 'other']));

test('matchesFilter by kind', () => {
  assert.equal(matchesFilter(e(1), all), true);
  assert.equal(matchesFilter(e(1), { ...all, kinds: ['mgmt'] }), false);
});

test('matchesFilter errorsOnly', () => {
  const f = { ...all, errorsOnly: true };
  assert.equal(matchesFilter(e(1), f), false);
  assert.equal(matchesFilter(e(1, { status: 401 }), f), true);
  assert.equal(matchesFilter(e(1, { status: 403, error: 'mfa_required' }), f), false);
});

test('matchesFilter namespace', () => {
  assert.equal(matchesFilter(e(1, { namespace: 'a' }), { ...all, namespace: 'a' }), true);
  assert.equal(matchesFilter(e(1, { namespace: 'a' }), { ...all, namespace: 'b' }), false);
  assert.equal(matchesFilter(e(1, { namespace: '' }), { ...all, namespace: '' }), true);
  assert.equal(matchesFilter(e(1, { namespace: 'a' }), { ...all, namespace: '*' }), true);
});

test('matchesFilter text ignores case over every field', () => {
  const x = e(1, { clientId: 'MyClient', grantType: 'password', error: 'invalid_grant', expectationId: 'stub-9', status: 418 });
  for (const t of ['post', '/OAUTH', '418', 'myclient', 'PASSWORD', 'invalid_', 'STUB-9']) {
    assert.equal(matchesFilter(x, { ...all, text: t }), true, t);
  }
  assert.equal(matchesFilter(x, { ...all, text: 'zzz' }), false);
});

test('mergeEntries appends oldest-first', () => {
  assert.deepEqual(mergeEntries([e(1)], [e(2), e(3)], 10).map((x) => x.seq), [1, 2, 3]);
});

test('mergeEntries does not mutate its input', () => {
  const list = [e(1)];
  mergeEntries(list, [e(2)], 10);
  assert.equal(list.length, 1);
});

test('mergeEntries restart starts a fresh list', () => {
  const out = mergeEntries([e(5), e(6), e(7)], [e(1), e(2)], 10);
  assert.deepEqual(out.map((x) => x.seq), [1, 2]);
});

test('mergeEntries restart inside a batch', () => {
  const out = mergeEntries([e(1)], [e(2), e(1), e(2)], 10);
  assert.deepEqual(out.map((x) => x.seq), [1, 2]);
});

test('mergeEntries cap keeps the newest', () => {
  const out = mergeEntries([], [e(1), e(2), e(3), e(4), e(5)], 3);
  assert.deepEqual(out.map((x) => x.seq), [3, 4, 5]);
});

test('isReset', () => {
  assert.equal(isReset({ label: 'reset' }), true);
  assert.equal(isReset({ label: 'other' }), false);
  assert.equal(isReset({}), false);
});

test('isRestart', () => {
  assert.equal(isRestart(5, 5), true);
  assert.equal(isRestart(5, 1), true);
  assert.equal(isRestart(5, 6), false);
  assert.equal(isRestart(0, 1), false);
});

test('eventBoot parses the boot part of an SSE id', () => {
  assert.equal(eventBoot('ab12cd-7'), 'ab12cd');
  assert.equal(eventBoot('7'), '');
  assert.equal(eventBoot(''), '');
  assert.equal(eventBoot(undefined), '');
});

test('bootChanged detects a restart even when seqs continue', () => {
  assert.equal(bootChanged('aa', 'bb-100'), true);
  assert.equal(bootChanged('aa', 'aa-101'), false);
  assert.equal(bootChanged('', 'bb-1'), false);
  assert.equal(bootChanged('aa', ''), false);
});

test('restartAction', () => {
  // The first event has no known boot, so it is never a change.
  assert.equal(restartAction('', 0, 'ab-1', 1), null);
  assert.equal(restartAction('ab', 5, 'cd-1', 1), 'boot');
  assert.equal(restartAction('ab', 5, 'ab-6', 6), null);
  assert.equal(restartAction('', 5, '1', 1), 'seq');
  assert.equal(restartAction('', 5, '6', 6), null);
  assert.equal(restartAction('ab', 5, 'cd-6', 6), 'boot');
  assert.equal(restartAction('ab', 5, 'ab-1', 1), null);
});

test('pushCapped drops the oldest entries beyond cap', () => {
  const buf = [];
  for (let i = 1; i <= 5; i++) pushCapped(buf, { seq: i }, 3);
  assert.deepEqual(buf.map((x) => x.seq), [3, 4, 5]);
});

test('visibleEntries shows the newest cap entries', () => {
  const list = [e(1), e(2), e(3), e(4)];
  assert.deepEqual(visibleEntries(list, 2), { shown: [e(3), e(4)], hidden: 2 });
  assert.deepEqual(visibleEntries(list, 4), { shown: list, hidden: 0 });
  assert.deepEqual(visibleEntries([], 2), { shown: [], hidden: 0 });
  const big = Array.from({ length: 700 }, (_, i) => e(i + 1));
  const v = visibleEntries(big);
  assert.equal(v.shown.length, 500);
  assert.equal(v.hidden, 200);
  assert.equal(v.shown[0].seq, 201);
});

test('activeRowId names the selected row when it is shown', () => {
  assert.equal(activeRowId([{ seq: 1 }, { seq: 2 }], 2), 'feed-row-2');
});

test('activeRowId is undefined when the selected row is filtered out', () => {
  assert.equal(activeRowId([{ seq: 1 }], 2), undefined);
});

test('activeRowId is undefined when nothing is selected', () => {
  assert.equal(activeRowId([{ seq: 1 }], null), undefined);
});

test('matchesFilter text finds a dropped request by the word it shows', () => {
  assert.equal(matchesFilter(e(1, { status: 0 }), { ...all, text: 'dropped' }), true);
  assert.equal(matchesFilter(e(1), { ...all, text: 'dropped' }), false);
});

test('matchesFilter errorsOnly keeps a dropped request', () => {
  assert.equal(matchesFilter(e(1, { status: 0 }), { ...all, errorsOnly: true }), true);
});
