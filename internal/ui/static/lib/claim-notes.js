// One-line explanations of where a token claim comes from.
const KNOWN = {
  iss: 'The issuer: the mock URL that signed this token.',
  sub: 'The subject: the user or client this token is about.',
  aud: 'The audience: the API an access token is meant for, or the client an ID token is meant for.',
  exp: 'Expiry time, in seconds since 1970.',
  iat: 'The time this token was issued, in seconds since 1970.',
  nbf: 'The token is not valid before this time, in seconds since 1970.',
  azp: 'The client that asked for this token.',
  scope: 'The scopes granted to this token, separated by spaces.',
  permissions: 'The permissions granted to this token.',
  gty: 'The grant type that produced this token.',
  org_id: 'The organization this token was issued for.',
  auth_time: 'When the user last logged in, in seconds since 1970.',
  nonce: 'The value the client sent, echoed back to prevent replay.',
  amr: 'How the user authenticated, such as password or MFA.',
  email: 'The email address of the user.',
  name: 'The display name of the user.',
  sid: 'The session this token belongs to.',
  jti: 'A unique ID for this token.',
};

// The token handler applies parameters in sorted order and the last write wins.
function lastParam(mappings, name, sent) {
  return Object.keys(mappings || {}).filter((p) => mappings[p] === name && sent(p)).sort().pop();
}

const holds = (claims, name, value) => Object.hasOwn(claims, name) && JSON.stringify(claims[name]) === JSON.stringify(value);

// pastedCtx picks what the notes of a pasted token need. ctx is for an access token, and ctx.idToken holds what
// differs for an ID token. The mock puts auth_time in every ID token, and only an access token gets gty and scope
// from it. A value that is set as a claim for the other kind of token says nothing. An auth_time that is text comes
// from the claims set for ID tokens, or from a claim mapping, which copies it from the request into an access token.
export function pastedCtx(ctx, payload) {
  const id = ctx.idToken || {};
  const has = (name) => Object.hasOwn(payload, name);
  const setIn = (name, ...set) => set.some((c) => holds(c || {}, name, payload[name]));
  const setForID = (name) => setIn(name, id.idTokenClaims, ...(id.userClaims || []));
  const mapped = typeof payload.auth_time === 'string' && Object.values(ctx.mappings || {}).includes('auth_time');
  const accessTime = setIn('auth_time', ctx.globalClaims, ...(ctx.userClaims || [])) || (mapped && !setForID('auth_time'));
  const accessOnly = (name) => has(name) && !setForID(name);
  return has('auth_time') && !accessTime && !accessOnly('gty') && !accessOnly('scope') ? { ...ctx, ...id } : ctx;
}

export function claimNote(name, value, { globalClaims = {}, idTokenClaims = {}, userClaims = [], overlayAudiences = [], mappings = {}, aud, params } = {}) {
  // Mappings are applied last by the token handler, so they win, but only for
  // request parameters that were actually sent.
  const sent = params ? lastParam(mappings, name, (p) => Object.hasOwn(params, p)) : undefined;
  if (sent !== undefined) return `from claim mappings (${sent})`;
  // The page does not know which user's claims the mock picked, so this is only a possible source.
  if (userClaims.some((c) => holds(c, name, value))) return 'may come from the claims set for one user';
  if (Object.hasOwn(globalClaims || {}, name)) return 'from global claims';
  if (Object.hasOwn(idTokenClaims, name)) return 'from the ID token claims';
  if (name === 'permissions') {
    const auds = Array.isArray(aud) ? aud : [aud];
    if (auds.some((a) => overlayAudiences.includes(a))) return 'from the permissions overlay (or the stored user\'s roles when MGMT_STORE is on)';
  }
  if (!params) {
    const param = lastParam(mappings, name, () => true);
    if (param !== undefined) return `from claim mappings (${param})`;
  }
  return Object.hasOwn(KNOWN, name) ? KNOWN[name] : '';
}
