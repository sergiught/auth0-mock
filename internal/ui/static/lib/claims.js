// Pure helpers for showing decoded token claims.

export const TOKEN_LABELS = { request: 'Request bearer', accessToken: 'Access token', idToken: 'ID token' };
export const TIME_CLAIMS = ['exp', 'iat', 'nbf'];

// tokenCards lists the token cards to show, in a fixed order.
export function tokenCards(tokenClaims) {
  if (!tokenClaims) return [];
  return Object.keys(TOKEN_LABELS)
    .filter((key) => tokenClaims[key] && typeof tokenClaims[key] === 'object')
    .map((key) => ({ key, label: TOKEN_LABELS[key], claims: tokenClaims[key] }));
}

// relativeTime renders a gap such as "in 23 h" or "5 min ago".
export function relativeTime(seconds, nowMs) {
  const diff = Math.round(seconds - nowMs / 1000);
  const abs = Math.abs(diff);
  if (diff === 0) return 'now';
  // The unit follows the rounded value, so 59 min 50 s reads "1 h", not "60 min".
  const mins = Math.round(abs / 60);
  const hours = Math.round(abs / 3600);
  let text;
  if (abs < 60) text = `${abs} s`;
  else if (mins < 60) text = `${mins} min`;
  else if (hours < 24) text = `${hours} h`;
  else text = `${Math.round(abs / 86400)} d`;
  return diff >= 0 ? `in ${text}` : `${text} ago`;
}

const pad = (n) => String(n).padStart(2, '0');

// claimTime formats exp, iat or nbf as local time plus a relative gap.
// A null nowMs means the clock is not known yet, so the relative gap is null.
export function claimTime(seconds, nowMs) {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return null;
  const d = new Date(seconds * 1000);
  const local = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return { local, relative: nowMs === null ? null : relativeTime(seconds, nowMs) };
}

// claimRows turns claims into table rows; time claims carry a `time` field.
export function claimRows(claims, nowMs) {
  return Object.entries(claims).map(([name, value]) => ({
    name,
    value,
    time: TIME_CLAIMS.includes(name) ? claimTime(value, nowMs) : null,
  }));
}

export const COLLAPSE_AT = 160;

// isLongValue reports whether a claim value should start collapsed.
export function isLongValue(value) {
  return typeof value === 'string' && value.length > COLLAPSE_AT;
}
