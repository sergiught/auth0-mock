// Builds a curl command that replays a recorded request.

const DROP = new Set(['host', 'content-length', 'accept-encoding', 'connection', 'user-agent']);
const REDACTED = '[REDACTED]';

export const quote = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;

export function toCurl(entry, origin) {
  const params = new URLSearchParams();
  for (const [k, vs] of Object.entries(entry.query || {})) {
    for (const v of vs) params.append(k, v);
  }
  const qs = params.toString();
  const url = `${origin}${entry.rawPath || entry.path}${qs ? `?${qs}` : ''}`;

  const parts = [`curl -X ${quote(entry.method)} ${quote(url)}`];
  for (const [name, values] of Object.entries(entry.requestHeaders || {})) {
    const lower = name.toLowerCase();
    if (DROP.has(lower) || (entry.namespace && lower === 'x-auth0-mock-namespace')) continue;
    const value = values.join(', ');
    if (lower === 'authorization') {
      if (value === REDACTED) parts.push(`-H "${name}: Bearer $TOKEN"`);
      else parts.push(`-H ${quote(`${name}: ${value}`)}`);
    } else if (lower === 'cookie') {
      if (value !== REDACTED) parts.push(`-H ${quote(`${name}: ${value}`)}`);
    } else {
      parts.push(`-H ${quote(`${name}: ${value}`)}`);
    }
  }
  if (entry.namespace) parts.push(`-H ${quote(`X-Auth0-Mock-Namespace: ${entry.namespace}`)}`);
  const body = entry.requestBody;
  if (body !== undefined && body !== null && body !== '') {
    parts.push(`--data-raw ${quote(typeof body === 'string' ? body : JSON.stringify(body))}`);
  }
  return parts.join(' \\\n  ');
}
