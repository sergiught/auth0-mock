// Verifies an RS256 JWT against a JWKS using Web Crypto. Never throws.
import { adminFetch } from './api.js';

const fromB64url = (s) => {
  const bin = atob(s.replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};
const parse = (s) => JSON.parse(new TextDecoder().decode(fromB64url(s)));

export const NOT_CHECKED = 'signature not checked (needs https or localhost)';
export const KEYS_UNAVAILABLE = "signature not checked (couldn't load the mock's keys)";

export async function verifyJwt(token, jwks) {
  const parts = String(token || '').trim().split('.');
  let header;
  try {
    if (parts.length !== 3 || !parts[0] || !parts[1]) throw new Error('shape');
    header = parse(parts[0]);
    parse(parts[1]);
    if (!header || typeof header !== 'object') throw new Error('shape');
  } catch {
    return { valid: false, reason: 'not a JWT' };
  }
  const { kid, alg } = header;
  const out = (reason) => ({ valid: false, kid, alg, reason });
  if (alg === 'none') return out('alg none');
  if (alg !== 'RS256') return out(`unsupported alg ${alg}`);
  if (!kid) return out('no kid');
  if (!globalThis.crypto?.subtle) return { valid: false, reason: NOT_CHECKED };
  // The mock's keys could not be fetched: say so instead of blaming the token.
  if (jwks?.unavailable === true) return out(KEYS_UNAVAILABLE);
  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k?.kid === kid);
  if (!jwk) return out('unknown kid');
  if (!parts[2]) return out('bad signature');
  try {
    const key = await globalThis.crypto.subtle.importKey(
      'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'],
    );
    const good = await globalThis.crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
    return good ? { valid: true, kid, alg } : out('bad signature');
  } catch {
    return out('bad signature');
  }
}

// Verifies a token against the keys the mock publishes for ns now. The keys are not kept:
// a rotation or a reset can remove one at any time.
export async function checkSignature(token, ns) {
  const jwks = await adminFetch('/.well-known/jwks.json', {}, ns)
    .then((r) => { if (!r.ok) throw new Error('jwks ' + r.status); return r.json(); })
    .catch(() => ({ keys: [], unavailable: true }));
  return verifyJwt(token, jwks);
}
