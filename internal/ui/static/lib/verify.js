// Verifies an RS256 JWT against a JWKS using Web Crypto.
const fromB64url = (s) => {
  const bin = atob(s.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const parse = (s) => JSON.parse(new TextDecoder().decode(fromB64url(s)));

export async function verifyJwt(token, jwks) {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 3 || parts.some((p) => !p)) return { ok: false, reason: 'not JWT' };
  let header;
  try {
    header = parse(parts[0]);
    parse(parts[1]);
  } catch {
    return { ok: false, reason: 'not JWT' };
  }
  if (header.alg !== 'RS256') {
    return { ok: false, reason: `cannot verify alg ${header.alg}, only RS256` };
  }
  const jwk = (jwks?.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) return { ok: false, reason: 'unknown kid' };
  try {
    const key = await globalThis.crypto.subtle.importKey(
      'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'],
    );
    const good = await globalThis.crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
    return good ? { ok: true } : { ok: false, reason: 'bad signature' };
  } catch {
    return { ok: false, reason: 'bad signature' };
  }
}
