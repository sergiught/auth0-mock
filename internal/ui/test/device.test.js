import test from 'node:test';
import assert from 'node:assert/strict';
import { devicePollStep } from '../static/lib/device.js';

test('devicePollStep', () => {
  assert.deepEqual(devicePollStep(200, { access_token: 't' }, 5), { done: true, tokens: { access_token: 't' } });
  assert.deepEqual(devicePollStep(400, { error: 'authorization_pending' }, 5), { wait: 5 });
  assert.deepEqual(devicePollStep(429, { error: 'slow_down' }, 5), { wait: 10 });
  assert.deepEqual(devicePollStep(400, { error: 'expired_token', error_description: 'gone' }, 5), { done: true, error: 'expired_token', description: 'gone' });
  assert.deepEqual(devicePollStep(400, { error: 'access_denied' }, 5).done, true);
});
