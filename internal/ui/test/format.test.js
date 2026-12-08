import test from 'node:test';
import assert from 'node:assert/strict';
import { statusClass, formatTime, formatDuration, formatBytes } from '../static/lib/format.js';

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
