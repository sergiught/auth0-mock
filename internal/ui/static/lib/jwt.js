// Decodes a JWT for display. It never verifies the signature.

function decodePart(part) {
  if (!/^[A-Za-z0-9_-]+$/.test(part)) return undefined;
  const b64 = part.replaceAll('-', '+').replaceAll('_', '/');
  const bin = atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}

export function decodeJwt(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = decodePart(parts[0]);
    const payload = decodePart(parts[1]);
    if (header === undefined || payload === undefined) return null;
    const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
    if (!isObj(header) || !isObj(payload)) return null;
    return { header, payload, signature: parts[2], parts };
  } catch {
    return null;
  }
}
