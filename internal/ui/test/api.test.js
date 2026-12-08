import test from 'node:test';
import assert from 'node:assert/strict';
import { namespaceHeaders, tokenFresh } from '../static/lib/api.js';
import { parseRoute } from '../static/lib/route.js';
import { scalarConfig } from '../static/lib/scalar-config.js';

test('namespaceHeaders', () => {
  assert.deepEqual(namespaceHeaders(''), {});
  assert.deepEqual(namespaceHeaders(undefined), {});
  assert.deepEqual(namespaceHeaders('*'), {});
  assert.deepEqual(namespaceHeaders('team-a'), { 'X-Auth0-Mock-Namespace': 'team-a' });
});

test('tokenFresh refreshes 30s before expiry', () => {
  assert.equal(tokenFresh(100000, 60000), true);
  assert.equal(tokenFresh(100000, 70000), false);
  assert.equal(tokenFresh(100000, 71000), false);
  assert.equal(tokenFresh(undefined, 0), false);
});

test('parseRoute', () => {
  assert.equal(parseRoute(''), 'live');
  assert.equal(parseRoute('#/live'), 'live');
  assert.equal(parseRoute('#/playground'), 'playground');
  assert.equal(parseRoute('#/api'), 'api');
  assert.equal(parseRoute('#/api/x?y=1'), 'api');
  assert.equal(parseRoute('#/nope'), 'live');
  assert.equal(parseRoute('#api'), 'api');
});

test('scalarConfig token and theme', () => {
  assert.equal(scalarConfig(true, '').authentication, undefined);
  const c = scalarConfig(false, 'tok');
  assert.equal(c.darkMode, false);
  assert.equal(c.authentication.securitySchemes.bearerAuth.token, 'tok');
});
