import test from 'node:test';
import assert from 'node:assert/strict';
import { statusClass, statusLabel, formatTime, formatDuration, formatBytes, formFields } from '../static/lib/format.js';

test('statusClass', () => {
  assert.equal(statusClass(200), 'ok');
  assert.equal(statusClass(204), 'ok');
  assert.equal(statusClass(302), 'warn');
  assert.equal(statusClass(403, 'mfa_required'), 'warn');
  assert.equal(statusClass(403, 'access_denied'), 'err');
  assert.equal(statusClass(403), 'err');
  assert.equal(statusClass(500), 'err');
  assert.equal(statusClass(404), 'err');
});

test('formatTime gives HH:MM:SS', () => {
  assert.match(formatTime('2026-12-07T10:20:30.123Z'), /^\d\d:\d\d:\d\d$/);
  assert.equal(formatTime('nonsense'), '');
});

test('formatDuration', () => {
  assert.equal(formatDuration(0.4), '0.4 ms');
  assert.equal(formatDuration(12), '12 ms');
  assert.equal(formatDuration(12.4), '12 ms');
  assert.equal(formatDuration(1200), '1.2 s');
});

test('formatBytes', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatBytes(5 * 1024 * 1024), '5.0 MB');
});

test('formFields', () => {
  const ct = 'application/x-www-form-urlencoded';
  assert.deepEqual(formFields('a=1&b=x%20y&a=2', ct), [['a', '1'], ['b', 'x y'], ['a', '2']]);
  assert.deepEqual(formFields('client_secret=%5BREDACTED%5D&c=1', ct + '; charset=UTF-8'), [['client_secret', '[REDACTED]'], ['c', '1']]);
  assert.deepEqual(formFields('client_secret=[REDACTED]', ct), [['client_secret', '[REDACTED]']]);
  assert.equal(formFields('a=1', 'application/json'), null);
  assert.equal(formFields('a=1', undefined), null);
  assert.equal(formFields({ a: 1 }, ct), null);
  assert.equal(formFields('', ct), null);
});

test('a dropped request', () => {
  assert.equal(statusClass(0), 'err');
  assert.equal(statusLabel(0), 'dropped');
  assert.equal(statusLabel(429), '429');
});
