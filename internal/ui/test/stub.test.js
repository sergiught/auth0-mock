import test from 'node:test';
import assert from 'node:assert/strict';
import { stubFromEntry } from '../static/lib/stub.js';

test('stubFromEntry', () => {
  assert.deepEqual(stubFromEntry({ method: 'GET', path: '/api/v2/users/auth0|1', status: 404 }), {
    method: 'GET', path: '/api/v2/users/auth0|1', response: { status: 200, body: {} },
  });
});
