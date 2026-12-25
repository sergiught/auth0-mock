---
title: Device login, token exchange and other grants
description: Test Auth0 device login, token exchange, the password-realm grant and strict token handling without a tenant.
sidebar:
  order: 7
---

This guide covers the grants that are not a browser login: device login, token exchange, the password-realm grant, and strict checks on codes, refresh tokens and scopes. The browser flows are in [Login flows](/auth0-mock/guides/login-flows/).

## Test a device login

The device flow (RFC 8628) logs in a device that has no browser, such as a TV or a CLI. The device asks for a code, shows a short user code, and polls for tokens. The user types the code on another screen.

Ask for a code:

```bash
DEVICE=$(curl -s -X POST http://localhost:8080/oauth/device/code \
  -d client_id=abc -d scope='openid profile' -d audience=https://api.example.com)
echo "$DEVICE"
DEVICE_CODE=$(echo "$DEVICE" | jq -r .device_code)
```

The answer has `device_code`, `user_code` (like `BCDF-GHJK`), `verification_uri` (`<issuer>/activate`), `verification_uri_complete` (the same with `?user_code=...`), `expires_in` (`900`) and `interval` (`5`). The mock does not make you wait for the interval.

Poll with the `device_code`:

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
  -d client_id=abc -d device_code="$DEVICE_CODE"
```

### With the page off

This is the default. The code is already approved, so the first poll returns tokens for `auth0|mock-user`. Nothing else is needed. `/activate` does not exist in this mode.

### With the page on

With `LOGIN_PAGE=true`, the code starts pending and the poll answers `authorization_pending`. `/activate` is mounted, and a person (or a browser test) approves the code there:

1. Open `/activate`, or the `verification_uri_complete` to have the code filled in.
2. Type the user code and continue. Case, spaces and the dash do not matter.
3. If the browser has no session, a login form shows. Any email and password works, as on the login page.
4. A confirm screen shows the user code. Confirm or cancel.

If MFA is on for the user, the login form is followed by the [MFA pages](/auth0-mock/guides/mfa/#mfa-on-the-login-page). After the second factor, the browser goes back to `/activate?state=...`, which shows the confirm screen.

If the browser already has a login session, the login step is skipped and the code is confirmed for that user. The next poll returns tokens for the email you typed (or the session user), or `access_denied` after a cancel.

| Step | Selector |
|---|---|
| Code | `#code` (`name=code`) |
| Continue | `button[name=action][value=default]` |
| Email | `#username` |
| Password | `#password` |
| Confirm | `button[name=action][value=confirm]` |
| Cancel | `button[name=action][value=cancel]` |

Playwright, for a fresh browser context (with an existing session the login form does not show, so skip the `#username` and `#password` steps):

```js
await page.goto(verificationUriComplete);
await page.click('button[name=action][value=default]');
await page.fill('#username', 'jane@example.com');
await page.fill('#password', 'x');
await page.click('button[name=action][value=default]');
await page.click('button[name=action][value=confirm]');
```

The pages show "Activate your device", "Device Confirmation", then "Congratulations, you're all set!" (or "Device activation cancelled"). A bad code or step gives status `400` and "Invalid or expired code". Empty fields and authorize error rules on `username` behave as on the login page.

### What a poll returns

| Case | Status | `error` |
|---|---|---|
| No `device_code` | 400 | `invalid_request` |
| Unknown, already used, or already reported as expired | 403 | `invalid_grant` |
| `client_id` is not the one that asked for the code | 403 | `invalid_grant` |
| Expired (first poll after the 900 seconds on the mock clock) | 403 | `expired_token` |
| Cancelled | 403 | `access_denied` |
| Not approved yet | 403 | `authorization_pending` |
| Approved | 200 | tokens |

An approved code works once. The tokens match the authorization code grant (access, id and refresh tokens, with the `audience` and `scope` from the code request), but the access token has no `gty` claim.

### Not mocked

- `slow_down`: polling faster than `interval` is fine.
- Choosing the user with the page off: it is always `auth0|mock-user`. Turn the page on to pick one.

## Token exchange

The token-exchange grant (`urn:ietf:params:oauth:grant-type:token-exchange`) mints tokens for a user you name, with no password or browser. It is the mock's version of Auth0's Custom Token Exchange. Send a form or JSON body to `/oauth/token`:

- `subject_token` (required): names the user.
- `subject_token_type` (required): a `https://` or `urn:` URI of your choosing, compared case-insensitively. URIs in the reserved `auth0.com`, `okta.com` (`http://` or `https://`), `urn:ietf`, `urn:auth0` and `urn:okta` namespaces are rejected.
- `client_id`, `audience`, `scope`, `organization`: as for client_credentials. `actor_token` and `requested_token_type` are ignored.

**The subject token is not verified.** If it is a JWT (three dot-separated parts whose header decodes to a JSON object; the signature part may be empty, so unsecured `alg: none` tokens work, and it is never checked), the mock reads the payload and never checks the signature, so any caller can name any user. `sub` is required and becomes the user id; `email`, `email_verified`, `name`, `nickname`, `picture`, `phone_number` and `phone_number_verified` go to the ID token, and profile keys missing from the payload are derived from `sub` the same way the authorization-code flow derives them. A JWT whose `exp` is in the past is rejected. Any other string is used whole as the user id, with the profile derived as for the authorization-code flow. Org claims inside the subject token are ignored.

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=demo&subject_token=auth0|jane&subject_token_type=https://example.com/token-types/legacy&audience=https://api.example.com&scope=openid email offline_access'
# {"access_token":"...","id_token":"...","refresh_token":"...",
#  "issued_token_type":"urn:ietf:params:oauth:token-type:access_token", ...}
```

The response has the same shape as a password grant plus `issued_token_type`. The access token carries `gty=token-exchange`. There is no MFA step and no `act` claim. A `refresh_token` follows the usual `offline_access` rules (in [strict mode](#test-strict-token-handling) it needs `offline_access`), and refreshing keeps the organization.

Failures return `400 invalid_request`:

```json
{"error":"invalid_request","error_description":"Invalid subject token"}
```

Other descriptions are `Missing required parameter: subject_token`, `Missing required parameter: subject_token_type`, and `subject_token_type must be a https:// or urn: URI outside the reserved auth0, okta and ietf namespaces`. An expired JWT is the easy way to test your failure path.

### Organizations and automated logins

Send `organization` to add `org_id` (and `org_name` for a name) to the tokens, as for `client_credentials`: `organization=acme` gives `org_name` `acme` and `org_id` `org_822b33ad87c148a0`. This is the way to get an organization onto a login with no browser. See [Organizations](/auth0-mock/guides/login-flows/#organizations).

## Test the password-realm grant

Auth0 Native SDKs (auth0-android, auth0-swift, auth0-react-native) use the password-realm grant to target a specific connection.

```bash
curl -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=http://auth0.com/oauth/grant-type/password-realm&client_id=demo&username=alice@x&password=ignored&realm=Username-Password-Authentication&audience=http://api/&scope=openid profile email'

# Issued token carries the realm in the connection claim:
# {"connection":"Username-Password-Authentication", "gty":"password-realm", ...}
```

Missing `realm` returns `400 invalid_request`.

## Test strict token handling

By default the mock is lenient. It accepts any authorization code and always issues a refresh token. Set `TOKEN_ENDPOINT_STRICT=true` to make `/oauth/token` behave like Auth0. From release 0.237.0, the ID token and `/userinfo` also [follow the scope](#scopes-in-strict-mode).

In strict mode:

- An authorization code is rejected if it is unknown, expired or already used.
- It is also rejected if `redirect_uri` is missing or differs from the one sent to `/authorize`, or if `client_id` differs.
- A missing `code` gets `400 invalid_request` with "Missing required parameter: code".
- On a code exchange, the scope sent to `/authorize` is used even when it is empty. The scope in the token request is ignored.
- A code is used up by the first request, even when that request fails.
- The password, password-realm, passwordless, authorization code, MFA and token exchange grants issue a `refresh_token` only when the scope includes `offline_access`.

A rejected code returns `403`:

```json
{"error":"invalid_grant","error_description":"Invalid authorization code"}
```

Refresh tokens follow Auth0's rotation rules in strict mode:

- Every refresh rotates. The response has a new `refresh_token` and the old one is used up, whatever the scope.
- Using a used token again revokes the whole chain, so the newest token stops working too.
- A missing `refresh_token` gets `400 invalid_request` with "Missing required parameter: refresh_token".
- A refresh token the mock did not issue is rejected.
- A refresh with a different `client_id` is rejected but does not use up the token. A missing `client_id` is not a mismatch.
- `POST /oauth/revoke` with the `token` (form or JSON body) ends the whole chain. It always answers `200` with an empty body.

A rejected refresh token returns `403`:

```json
{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}
```

A client mismatch returns `403` with this description:

```json
{"error":"invalid_grant","error_description":"The client associated with this refresh token (demo) is different than the one sent in the request (other)."}
```

With `MGMT_STORE=true`, when the token belongs to a [stored client](/auth0-mock/guides/stored-data/#clients), the request must also carry that client's secret. Without it the request gets `401` `access_denied` `Unauthorized` before the mismatch check, and the token stays usable.

With strict mode off, `/oauth/revoke` does nothing and any refresh token is accepted, except one that has [expired](/auth0-mock/guides/login-flows/#test-an-expired-login).

### Scopes in strict mode

From release 0.237.0. In strict mode, the scope of a login decides what you get in the ID token and from `/userinfo`:

| Scope | What you get |
|---|---|
| `openid` | An ID token. Without it the token response has no `id_token`, and `/userinfo` answers `200` with `{}` |
| `email` | `email`, `email_verified` |
| `profile` | `name`, `nickname`, `picture`, `updated_at` |
| `phone` | `phone_number`, `phone_number_verified` |

In strict mode, `scopes_supported` in `/.well-known/openid-configuration` lists `phone` too.

A password login (`password` or `password-realm`) that asks for exactly `openid`, or for no scope, gets every standard scope, as at Auth0. Its scope becomes `openid profile email address phone`, in the response and in the access token. With any other scope, such as `openid offline_access`, the table applies.

The scope does not filter [claims that you set](/auth0-mock/guides/tokens-and-claims/). Those from `/admin0/claims` still go into the access token, those from `/admin0/claims/id-token` into the ID token, and one user's claims into the token you set them for. Without `openid` there is no ID token, and `/userinfo` leaves them all out. If you replace the `scope` claim of a JWT access token with a claim you set, `/userinfo` follows your value, so make it one string that includes `openid`. Claims that belong to no scope, such as `sub`, `azp`, `auth_time`, `nonce` and `org_id`, do not change.

Three more cases:

- `/authorize` with a `response_type` that names `id_token` returns an ID token even without `openid`. The table still decides its profile claims.
- A refresh with a smaller `scope` gives an ID token for that scope. The refresh token keeps the login's `audience` and scope, so a later refresh without them gets the login's again. A refresh cannot add a scope the login did not get: the extra scope is left out, without an error.
- A refresh for another `audience` gets the API scopes it asks for, and none of the login's API scopes. In Auth0 they come from the app's refresh token policies, which the mock does not read.

For example, this code login asks for `openid email`, so `/userinfo` has the email and no name:

```bash
CODE=$(curl -s -o /dev/null -w '%{redirect_url}' 'http://localhost:8080/authorize?client_id=my-app&redirect_uri=https://app/cb&response_type=code&scope=openid+email&login_hint=jane@example.com' \
  | sed 's/.*code=\([^&]*\).*/\1/')

TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -d grant_type=authorization_code -d client_id=my-app -d code="$CODE" -d redirect_uri=https://app/cb \
  | jq -r .access_token)

curl -s http://localhost:8080/userinfo -H "Authorization: Bearer $TOKEN" | jq -c .
# {"azp":"my-app","email":"jane@example.com","email_verified":true,"gty":"authorization-code","sub":"jane@example.com"}
```

To get the name too, ask for `openid profile email`.
