import test from 'node:test';
import assert from 'node:assert/strict';
import { buildRequest } from '../static/lib/request.js';
import { snippets } from '../static/lib/snippets.js';

const req = buildRequest({ method: 'POST', path: '/oauth/token', form: { grant_type: 'client_credentials', note: "it's" }, bearer: 'secret' }, '', 'http://h');

test('curl quotes like lib/curl.js and hides the token', () => {
  const { curl } = snippets(req);
  assert.match(curl, /--data-raw 'grant_type=client_credentials&note=it%27s'/);
  assert.match(curl, /-H "Authorization: Bearer \$TOKEN"/);
  assert.ok(!curl.includes('secret'));
  const q = snippets(buildRequest({ method: 'POST', path: '/p', json: { a: "x'y" } }, '', 'http://h')).curl;
  assert.ok(q.includes("'\\''"));
});

test('go snippet is a main package with env token', () => {
  const { go } = snippets(req);
  assert.match(go, /^package main/);
  assert.match(go, /strings\.NewReader\("grant_type=client_credentials&note=it%27s"\)/);
  assert.match(go, /req\.Header\.Set\("Authorization", "Bearer " \+ os\.Getenv\("TOKEN"\)\)/);
  assert.match(go, /"os"/);
  assert.ok(!go.includes('secret'));
});

test('go body string round-trips through Go quoting', () => {
  const r = buildRequest({ method: 'POST', path: '/p', json: { a: 'q"\\n' } }, '', 'http://h');
  const m = /strings\.NewReader\((".*")\)/.exec(snippets(r).go);
  assert.equal(JSON.parse(m[1]), r.body);
});

test('node snippet uses fetch and env token', () => {
  const { node } = snippets(req);
  assert.match(node, /await fetch\("http:\/\/h\/oauth\/token"/);
  assert.match(node, /process\.env\.TOKEN/);
  assert.match(node, /console\.log\(res\.status, await res\.text\(\)\)/);
  assert.ok(!node.includes('secret'));
});
