import test from 'node:test';
import assert from 'node:assert/strict';
import { buildRequest, nsPath } from '../static/lib/request.js';

test('form body keeps order and drops empty values', () => {
  const r = buildRequest({ method: 'POST', path: '/oauth/token', form: { grant_type: 'client_credentials', audience: '', client_id: 'c' } }, '', 'http://h');
  assert.equal(r.url, 'http://h/oauth/token');
  assert.equal(r.body, 'grant_type=client_credentials&client_id=c');
  assert.equal(r.headers['Content-Type'], 'application/x-www-form-urlencoded');
});

test('brief example: namespace with a space, empty scope dropped', () => {
  const r = buildRequest({ method: 'POST', path: '/oauth/token', form: { grant_type: 'client_credentials', client_id: 'a', scope: '' } }, 'team 1', 'http://h');
  assert.equal(r.body, 'grant_type=client_credentials&client_id=a');
  assert.equal(r.headers['X-Auth0-Mock-Namespace'], 'team 1');
});

test('json body round-trips, bearer and namespace headers', () => {
  const r = buildRequest({ method: 'PUT', path: '/x', json: { a: [1] }, bearer: 'tok' }, 'ns1', 'http://h');
  assert.deepEqual(JSON.parse(r.body), { a: [1] });
  assert.equal(r.headers.Authorization, 'Bearer tok');
  assert.equal(r.headers['X-Auth0-Mock-Namespace'], 'ns1');
});

test('default and All namespaces send no header', () => {
  for (const ns of ['', '*']) {
    const r = buildRequest({ method: 'GET', path: '/x' }, ns, 'http://h');
    assert.equal(r.headers['X-Auth0-Mock-Namespace'], undefined);
    assert.equal(r.body, undefined);
  }
});

test('nsPath', () => {
  assert.equal(nsPath('', '/authorize'), '/authorize');
  assert.equal(nsPath('*', '/authorize'), '/authorize');
  assert.equal(nsPath('a/b', '/authorize'), '/ns/a%2Fb/authorize');
});
