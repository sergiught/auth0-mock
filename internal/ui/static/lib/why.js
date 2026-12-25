// Explains why a request failed, for the detail pane.
import { hintFor } from './hints.js';

const show = (v) => (v === undefined ? 'none' : JSON.stringify(v));

export function explain(entry) {
  const canStub = entry.kind === 'mgmt' && entry.outcome === 'no_match';

  const skipped = entry.outcome === 'stored'
    ? (entry.nearMisses || []).map((nm) => `stub ${nm.expectationId} matched too, but stored data answered first. Add "override": true to the stub to let it answer`)
    : [];

  if (entry.outcome === 'fault') {
    const line = entry.status === 0
      ? 'No answer was sent: a rule from /admin0/faults dropped the call, or the client gave up during its delay'
      : 'A rule from /admin0/faults sent this answer';
    return { tone: 'warn', title: 'Failure rule', lines: [line], canStub };
  }

  if (entry.outcome === 'no_match') {
    const lines = [];
    for (const nm of entry.nearMisses || []) {
      for (const d of nm.differences || []) {
        lines.push(`stub ${nm.expectationId}: ${d.field} ${d.reason} (wanted ${show(d.want)}, got ${show(d.got)})`);
      }
    }
    if (lines.length === 0) lines.push('No stub or stored object matches this call');
    return { tone: 'err', title: 'No stub matched', lines, canStub };
  }

  if (entry.outcome === 'rejected') {
    const lines = [entry.error, entry.errorDescription].filter(Boolean);
    return { tone: 'err', title: 'Request rejected', lines, canStub };
  }

  if (entry.error || entry.status >= 400) {
    const lines = [entry.error, entry.errorDescription, hintFor(entry.error, entry.errorDescription), ...skipped].filter(Boolean);
    const warn = entry.status === 403 && entry.error === 'mfa_required';
    return { tone: warn ? 'warn' : 'err', title: entry.error || `HTTP ${entry.status}`, lines, canStub };
  }

  if (skipped.length > 0) return { tone: 'warn', title: 'Stub skipped', lines: skipped, canStub };

  return null;
}
