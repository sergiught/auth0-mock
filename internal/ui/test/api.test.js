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
  assert.equal(parseRoute('#/nope'), 'api');
  assert.equal(parseRoute('#tag/users/get-users'), 'api');
  assert.equal(parseRoute('#description/intro'), 'api');
  assert.equal(parseRoute('#'), 'live');
  assert.equal(parseRoute('#/'), 'live');
  assert.equal(parseRoute('#api'), 'api');
});

test('scalarConfig token and theme', () => {
  assert.equal(scalarConfig(true, '').authentication, undefined);
  const c = scalarConfig(false, 'tok');
  assert.equal(c.darkMode, false);
  assert.equal(c.authentication.securitySchemes.bearerAuth.token, 'tok');
});

test('scalarConfig targets the selected namespace', () => {
  assert.deepEqual(scalarConfig(true, '', '', 'http://h:1').servers, [{ url: 'http://h:1' }]);
  assert.deepEqual(scalarConfig(true, '', '*', 'http://h:1').servers, [{ url: 'http://h:1' }]);
  assert.deepEqual(scalarConfig(true, 't', 'team 1', 'http://h:1').servers, [{ url: 'http://h:1/ns/team%201' }]);
});

test('mgmtFetch drops the cached token and retries once on 401', async () => {
  const { mgmtFetch } = await import('../static/lib/api.js');
  const realFetch = globalThis.fetch;
  globalThis.location = { origin: 'http://h' };
  let minted = 0;
  const seen = [];
  globalThis.fetch = async (path, opts) => {
    if (path === '/oauth/token') {
      minted++;
      return { ok: true, json: async () => ({ access_token: 'tok' + minted, expires_in: 3600 }) };
    }
    seen.push(opts.headers.Authorization);
    return { ok: true, status: opts.headers.Authorization === 'Bearer tok1' ? 401 : 200 };
  };
  try {
    const resp = await mgmtFetch('/api/v2/users', {}, 'retry-ns');
    assert.equal(resp.status, 200);
    assert.deepEqual(seen, ['Bearer tok1', 'Bearer tok2']);
    assert.equal(minted, 2);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.location;
  }
});

test('scalarToken mints through the /ns/<id> prefix, without the header, and caches per namespace', async () => {
  const { scalarToken } = await import('../static/lib/api.js');
  const realFetch = globalThis.fetch;
  globalThis.location = { origin: 'http://h' };
  const calls = [];
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, headers: opts.headers, body: String(opts.body) });
    return { ok: true, json: async () => ({ access_token: 't' + calls.length, expires_in: 3600 }) };
  };
  try {
    assert.equal(await scalarToken(''), 't1');
    assert.equal(await scalarToken('team 1'), 't2');
    assert.equal(await scalarToken('team 1'), 't2');
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, '/oauth/token');
    assert.equal(calls[1].url, '/ns/team%201/oauth/token');
    assert.equal(calls[1].headers['X-Auth0-Mock-Namespace'], undefined);
    assert.match(calls[1].body, /audience=http%3A%2F%2Fh%2Fapi%2Fv2%2F/);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.location;
  }
});
