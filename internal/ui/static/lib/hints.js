// One-line hints for common OAuth and Management API errors.

export function hintFor(error, description) {
  const err = error || '';
  const desc = description || '';
  switch (err) {
    case 'access_denied':
    case 'invalid_client':
      return 'Check the client secret: it is wrong or missing.';
    case 'unauthorized_client':
      return 'This client is not allowed to use this grant type.';
    case 'invalid_grant':
      return 'The credentials, code or refresh token is wrong, expired or already used.';
    case 'mfa_required':
      return 'Multi-factor authentication is required: continue with the mfa_token.';
    case 'invalid_scope':
      return 'A requested scope is not allowed for this client or API.';
    case 'consent_required':
    case 'login_required':
      return 'The user must sign in or consent interactively.';
    case 'expired_token':
      return 'The device code has expired: start the flow again.';
    case 'authorization_pending':
      return 'The user has not approved the device yet: keep polling.';
    case 'slow_down':
      return 'Polling too fast: wait longer between requests.';
    case 'invalid_request':
      return 'A required parameter is missing or malformed.';
    default:
      if (/unauthorized/i.test(err) || /unauthorized/i.test(desc)) {
        return 'Check the client secret: it is wrong or missing.';
      }
      return '';
  }
}
