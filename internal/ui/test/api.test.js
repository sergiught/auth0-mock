import test from 'node:test';
import assert from 'node:assert/strict';
import { namespaceHeaders, tokenFresh, fresh, refreshDelay } from '../static/lib/api.js';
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

const jwtWith = (exp, n) => Buffer.from('{"kid":"k"}').toString('base64url') + '.' + Buffer.from(JSON.stringify({ exp, n })).toString('base64url') + '.sig';

test('fresh compares exp with browser time plus the mock offset', () => {
  assert.equal(fresh(1000, 0, 0), true);
  assert.equal(fresh(1000, 971000, 0), false); // within the 30 s skew
  assert.equal(fresh(1000, 0, 971000), false); // the mock clock is ahead
  assert.equal(fresh(1000, 971000, -2000), true); // the mock clock is behind
  assert.equal(fresh(undefined, 0, 0), false);
});

test('refreshDelay waits until 30 s before mock-time expiry, never under 5 s', () => {
  assert.equal(refreshDelay(1000, 0, 0), 970000);
  assert.equal(refreshDelay(1000, 0, 500000), 470000);
  assert.equal(refreshDelay(1000, 2000000, 0), 5000);
  assert.equal(refreshDelay(undefined, 0, 0), null);
});

test('scalarToken mints through the /ns/<id> prefix, without the header, and reuses a token fresh on the mock clock', async () => {
  const { scalarToken } = await import('../static/lib/api.js');
  const realFetch = globalThis.fetch;
  globalThis.location = { origin: 'http://h' };
  const mints = [];
  let offsetSec = 0;
  let clockOK = true;
  globalThis.fetch = async (url, opts) => {
    if (url === '/admin0/clock') {
      if (!clockOK) return { ok: false, status: 500 };
      return { ok: true, json: async () => ({ now: new Date(Date.now() + offsetSec * 1000).toISOString() }) };
    }
    if (url === '/.well-known/jwks.json') return { ok: true, json: async () => ({ keys: [{ kid: 'k' }] }) };
    mints.push({ url, headers: opts.headers, body: String(opts.body) });
    const exp = Math.floor(Date.now() / 1000) + 3600;
    return { ok: true, json: async () => ({ access_token: jwtWith(exp, mints.length), expires_in: 3600 }) };
  };
  try {
    const t1 = await scalarToken('');
    const t2 = await scalarToken('team 1');
    assert.equal(await scalarToken('team 1'), t2);
    assert.equal(mints.length, 2);
    assert.equal(mints[0].url, '/oauth/token');
    assert.equal(mints[1].url, '/ns/team%201/oauth/token');
    assert.equal(mints[1].headers['X-Auth0-Mock-Namespace'], undefined);
    assert.match(mints[1].body, /audience=http%3A%2F%2Fh%2Fapi%2Fv2%2F/);
    offsetSec = 7200; // the mock clock jumped past the token's exp
    const t3 = await scalarToken('team 1');
    assert.notEqual(t3, t2);
    assert.equal(mints.length, 3);
    offsetSec = 0;
    clockOK = false; // an unreadable clock means stale
    assert.notEqual(await scalarToken('team 1'), t3);
    assert.equal(mints.length, 4);
    assert.ok(t1);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.location;
  }
});

test('scalarToken replaces a cached token when its key is no longer published', async () => {
  const { scalarToken } = await import('../static/lib/api.js');
  const realFetch = globalThis.fetch;
  globalThis.location = { origin: 'http://h' };
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 3600;
  let signing = 'k1';
  let published = ['k1'];
  const keyReads = [];
  globalThis.fetch = async (url, opts) => {
    if (url === '/admin0/clock') return { ok: true, json: async () => ({ now: new Date().toISOString() }) };
    if (url === '/.well-known/jwks.json') {
      keyReads.push(opts.headers['X-Auth0-Mock-Namespace']);
      return { ok: true, json: async () => ({ keys: published.map((kid) => ({ kid })) }) };
    }
    return { ok: true, json: async () => ({ access_token: `${b64({ alg: 'RS256', kid: signing })}.${b64({ exp })}.sig` }) };
  };
  try {
    const first = await scalarToken('revoked');
    signing = 'k2';
    published = ['k2', 'k1']; // rotated: the earlier key still works
    assert.equal(await scalarToken('revoked'), first);
    published = ['k2']; // revoked
    const second = await scalarToken('revoked');
    assert.notEqual(second, first);
    assert.equal(await scalarToken('revoked'), second);
    assert.deepEqual([...new Set(keyReads)], ['revoked']);
  } finally {
    globalThis.fetch = realFetch;
    delete globalThis.location;
  }
});
