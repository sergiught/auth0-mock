import test from 'node:test';
import assert from 'node:assert/strict';
import { toCurl } from '../static/lib/curl.js';

const base = {
  method: 'POST', path: '/oauth/token', namespace: '',
  requestHeaders: { 'Content-Type': ['application/json'], Host: ['x'], 'Content-Length': ['9'], 'Accept-Encoding': ['gzip'], Connection: ['close'], 'User-Agent': ['go'] },
  requestBody: { a: 1 },
};

test('basic command', () => {
  const c = toCurl(base, 'http://localhost:3000');
  assert.match(c, /^curl -X 'POST' 'http:\/\/localhost:3000\/oauth\/token'/);
  assert.ok(c.includes("-H 'Content-Type: application/json'"));
  assert.ok(c.includes(`--data-raw '{"a":1}'`));
  assert.ok(c.includes('\n'));
  for (const h of ['Host', 'Content-Length', 'Accept-Encoding', 'Connection', 'User-Agent']) {
    assert.ok(!c.includes(h + ':'), h);
  }
});

test('method is quoted so it cannot inject shell', () => {
  const c = toCurl({ ...base, method: 'GET`id`' }, 'http://h');
  assert.ok(c.startsWith("curl -X 'GET`id`' 'http://h/oauth/token'"));
  assert.ok(toCurl({ ...base, method: "A'B" }, 'http://h').includes("-X 'A'\\''B'"));
});

test('redacted Authorization becomes a token variable; Cookie is dropped', () => {
  const c = toCurl({ ...base, requestHeaders: { Authorization: ['[REDACTED]'], Cookie: ['[REDACTED]'] } }, 'http://h');
  assert.ok(c.includes('-H "Authorization: Bearer $TOKEN"'));
  assert.ok(!c.includes('Cookie'));
});

test('namespace header only when set', () => {
  assert.ok(!toCurl(base, 'http://h').includes('X-Auth0-Mock-Namespace'));
  assert.ok(toCurl({ ...base, namespace: 'team a' }, 'http://h').includes("-H 'X-Auth0-Mock-Namespace: team a'"));
});

test('single quotes in body are escaped', () => {
  const c = toCurl({ ...base, requestBody: { n: "it's" } }, 'http://h');
  assert.ok(c.includes(`'\\''`));
  assert.ok(c.includes(`it'\\''s`));
});

test('query string is included and no body means no -d', () => {
  const c = toCurl({ method: 'GET', path: '/api/v2/users', query: { q: ['a b'], page: ['1'] }, requestHeaders: {} }, 'http://h');
  assert.ok(c.includes("'http://h/api/v2/users?q=a+b&page=1'"));
  assert.ok(!c.includes('-d '));
});

test('string request body is sent as is', () => {
  const c = toCurl({ ...base, requestBody: 'a=1&b=2' }, 'http://h');
  assert.ok(c.includes("--data-raw 'a=1&b=2'"));
});

test('Authorization placeholder uses double quotes so the shell expands it', () => {
  const c = toCurl({ ...base, requestHeaders: { Authorization: ['[REDACTED]'] } }, 'http://h');
  assert.ok(c.includes('-H "Authorization: Bearer $TOKEN"'));
});

test('recorded namespace header is not duplicated', () => {
  const c = toCurl({ ...base, namespace: 'team-a', requestHeaders: { 'X-Auth0-Mock-Namespace': ['team-a'] } }, 'http://h');
  assert.equal(c.split('X-Auth0-Mock-Namespace').length - 1, 1);
});

test('an @-prefixed body is sent as data, not read from a file', () => {
  const c = toCurl({ ...base, requestBody: '@/etc/passwd' }, 'http://h');
  assert.ok(c.includes("--data-raw '@/etc/passwd'"));
  assert.ok(!/ -d /.test(c));
});

test('rawPath keeps the escaped path, path is the fallback', () => {
  const e = { ...base, path: '/a/b?c', rawPath: '/a%2Fb%3Fc' };
  assert.ok(toCurl(e, 'http://h').startsWith("curl -X 'POST' 'http://h/a%2Fb%3Fc'"));
  assert.ok(toCurl({ ...base, path: '/x' }, 'http://h').includes("'http://h/x'"));
});
