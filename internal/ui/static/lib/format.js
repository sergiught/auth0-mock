// Pure display helpers for the traffic log.

// Status 0 means the connection was closed without an answer.
export function statusLabel(status) {
  return status === 0 ? 'dropped' : String(status);
}

export function statusClass(status, error) {
  if (status === 0) return 'err';
  if (status === 403 && error === 'mfa_required') return 'warn';
  if (status >= 400) return 'err';
  if (status >= 300) return 'warn';
  return 'ok';
}

const pad = (n) => String(n).padStart(2, '0');

export function formatTime(iso) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatDuration(ms) {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
  if (ms >= 10) return `${Math.round(ms)} ms`;
  return `${Number(ms.toFixed(1))} ms`;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

// formFields returns [[key, value], ...] for a urlencoded form body, or null
// for any other content type or a body that is not a non-empty string.
export function formFields(body, contentType) {
  if (typeof body !== 'string' || body === '') return null;
  if (!/^application\/x-www-form-urlencoded\b/i.test(contentType || '')) return null;
  return [...new URLSearchParams(body).entries()];
}
