import test from 'node:test';
import assert from 'node:assert/strict';
import { clockStep, secondsToExpire } from '../static/lib/clock.js';

test('clockStep', () => {
  assert.deepEqual(clockStep('real', 3601), { path: '/admin0/clock', method: 'PUT', body: { offset: '3601s' } });
  assert.deepEqual(clockStep('offset', 60), { path: '/admin0/clock/advance', method: 'POST', body: { by: '60s' } });
});

test('secondsToExpire', () => {
  assert.equal(secondsToExpire(1000, 999_500), 2);
  assert.equal(secondsToExpire(1000, 2_000_000), 1);
});
