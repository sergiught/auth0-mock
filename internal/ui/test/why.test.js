import test from 'node:test';
import assert from 'node:assert/strict';
import { explain } from '../static/lib/why.js';
import { hintFor } from '../static/lib/hints.js';

test('success explains nothing', () => {
  assert.equal(explain({ kind: 'auth', status: 200 }), null);
  assert.equal(explain({ kind: 'mgmt', status: 200, outcome: 'matched' }), null);
});

test('no_match with near misses lists each difference', () => {
  const r = explain({
    kind: 'mgmt', status: 404, outcome: 'no_match',
    nearMisses: [{
      expectationId: 'abc', method: 'GET', path: '/api/v2/users',
      differences: [
        { field: 'query.q', reason: 'mismatch', want: 'a', got: 'b' },
        { field: 'headers.X-Foo', reason: 'missing', want: 'x' },
      ],
    }],
  });
  assert.equal(r.tone, 'err');
  assert.equal(r.canStub, true);
  assert.equal(r.lines.length, 2);
  assert.equal(r.lines[0], 'stub abc: query.q mismatch (wanted "a", got "b")');
  assert.match(r.lines[1], /^stub abc: headers\.X-Foo missing \(wanted "x"/);
});

test('no_match without near misses', () => {
  const r = explain({ kind: 'mgmt', status: 404, outcome: 'no_match' });
  assert.deepEqual(r.lines, ['No stub or stored object matches this call']);
  assert.equal(r.canStub, true);
});

const skipped = [{
  expectationId: 'abc', method: 'GET', path: '/api/v2/roles',
  differences: [{ field: 'override', reason: 'missing', want: true }],
}];

test('a stub skipped by stored data is a warning', () => {
  const r = explain({ kind: 'mgmt', status: 200, outcome: 'stored', nearMisses: skipped });
  assert.equal(r.tone, 'warn');
  assert.equal(r.title, 'Stub skipped');
  assert.equal(r.lines.length, 1);
  assert.match(r.lines[0], /^stub abc .*"override": true/);
  assert.equal(r.canStub, false);
});

test('a stored error also names the skipped stub', () => {
  const r = explain({ kind: 'mgmt', status: 404, outcome: 'stored', error: 'Not Found', nearMisses: skipped });
  assert.equal(r.tone, 'err');
  assert.equal(r.lines[0], 'Not Found');
  assert.match(r.lines.at(-1), /^stub abc /);
});

test('canStub only for mgmt no_match', () => {
  assert.equal(explain({ kind: 'admin', status: 404, outcome: 'no_match' }).canStub, false);
  assert.equal(explain({ kind: 'mgmt', status: 400, outcome: 'rejected', error: 'x' }).canStub, false);
});

test('rejected shows error and description', () => {
  const r = explain({ kind: 'mgmt', status: 400, outcome: 'rejected', error: 'Bad Request', errorDescription: 'Payload validation error' });
  assert.equal(r.tone, 'err');
  assert.ok(r.lines.includes('Bad Request'));
  assert.ok(r.lines.includes('Payload validation error'));
});

test('auth error shows error, description and hint', () => {
  const r = explain({ kind: 'auth', status: 403, error: 'invalid_grant', errorDescription: 'Wrong email or password.' });
  assert.equal(r.tone, 'err');
  assert.equal(r.lines[0], 'invalid_grant');
  assert.equal(r.lines[1], 'Wrong email or password.');
  assert.equal(r.lines[2], hintFor('invalid_grant', 'Wrong email or password.'));
});

test('mfa_required is a warning', () => {
  const r = explain({ kind: 'auth', status: 403, error: 'mfa_required' });
  assert.equal(r.tone, 'warn');
});

test('hintFor covers the known errors', () => {
  for (const [err, desc] of [
    ['access_denied', ''], ['invalid_client', ''], ['', 'Unauthorized'], ['unauthorized_client', ''],
    ['invalid_grant', ''], ['mfa_required', ''], ['invalid_scope', ''], ['consent_required', ''],
    ['login_required', ''], ['expired_token', ''], ['authorization_pending', ''], ['slow_down', ''],
    ['invalid_request', ''],
  ]) {
    assert.notEqual(hintFor(err, desc), '', err || desc);
  }
  assert.match(hintFor('invalid_client', ''), /secret/i);
  assert.equal(hintFor('something_else', ''), '');
});

test('a failure rule that answered', () => {
  assert.deepEqual(explain({ kind: 'auth', outcome: 'fault', status: 429 }), {
    tone: 'warn', title: 'Failure rule', lines: ['A rule from /admin0/faults sent this answer'], canStub: false,
  });
});

test('a failure rule without an answer', () => {
  assert.deepEqual(explain({ kind: 'auth', outcome: 'fault', status: 0 }).lines, [
    'No answer was sent: a rule from /admin0/faults dropped the call, or the client gave up during its delay',
  ]);
});
