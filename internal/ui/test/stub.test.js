import test from 'node:test';
import assert from 'node:assert/strict';
import { stubFromEntry } from '../static/lib/stub.js';

test('stubFromEntry', () => {
  assert.deepEqual(stubFromEntry({ method: 'GET', path: '/api/v2/users/auth0|1', status: 404 }), {
    method: 'GET', path: '/api/v2/users/auth0|1', response: { status: 200, body: {} },
  });
});

test('stubFromEntry keeps a slash inside an ID escaped', () => {
  const entry = { method: 'GET', path: '/api/v2/users/a/b', rawPath: '/api/v2/users/a%2Fb', status: 404 };
  assert.equal(stubFromEntry(entry).path, '/api/v2/users/a%2Fb');
});

test('stubFromEntry leaves any other ID readable', () => {
  const entry = { method: 'GET', path: '/api/v2/users/auth0|1', rawPath: '/api/v2/users/auth0%7C1', status: 404 };
  assert.equal(stubFromEntry(entry).path, '/api/v2/users/auth0|1');
});
