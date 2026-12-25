---
title: Login flows
description: Test Auth0 login and PKCE without a tenant.
sidebar:
  order: 5
---

## Test a PKCE flow end-to-end

```bash
# 1. Compute the S256 challenge from a known verifier
VERIFIER="the-quick-brown-fox-jumps-over-the-lazy-dog-43"
CHALLENGE=$(echo -n "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')

# 2. Hit /authorize with the challenge, server stashes it against the issued code
LOCATION=$(curl -s -i "http://localhost:8080/authorize?client_id=demo&redirect_uri=https://app/cb&state=s1&response_type=code&code_challenge=${CHALLENGE}&code_challenge_method=S256" \
  | grep -i '^location:' | cut -d' ' -f2 | tr -d '\r')

CODE=$(echo "$LOCATION" | sed -n 's/.*code=\([^&]*\).*/\1/p')

# 3. Exchange the code with the matching verifier
curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&client_id=demo&code=${CODE}&redirect_uri=https://app/cb&code_verifier=${VERIFIER}" \
  | jq .access_token

# Wrong verifier? 400 invalid_grant
curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&client_id=demo&code=${CODE}&code_verifier=wrong-verifier" \
  | jq .
# => {"error":"invalid_grant","error_description":"PKCE verification failed: S256 mismatch"}
```

Both `S256` and `plain` are supported. `plain` is the default when `code_challenge_method` is omitted (per RFC 7636).

## Test login errors

Make `/authorize` send the user back to your app with an OAuth error, so you can test cancelled logins and failed silent auth. To make `/oauth/token` or another endpoint fail, see [Make a call fail, hang or drop](/auth0-mock/guides/failures/).

```bash
curl -s -X POST http://localhost:8080/admin0/authorize-errors \
  -H 'Content-Type: application/json' \
  -d '{"match":{"client_id":"my-app"},"error":"access_denied","error_description":"User cancelled login"}'
```

Matching `/authorize` requests now redirect to:

```
https://app/cb?error=access_denied&error_description=User+cancelled+login&state=...
```

The error is delivered per `response_mode`: in the query by default for `response_type=code`, in the fragment for every other `response_type` (anything but plain `code`), as an auto-submitting form for `form_post`, and as a postMessage page for `web_message`. Problems with `redirect_uri` itself still return a 400 JSON error with no redirect, since there is nowhere safe to redirect.

From Go:

```go
rule, err := c.AuthorizeErrors.Add(ctx, auth0mock.AuthorizeError{
	Match:            map[string]string{"client_id": "my-app"},
	Error:            "access_denied",
	ErrorDescription: "User cancelled login",
})
if err != nil {
	t.Fatal(err)
}
t.Cleanup(func() { _ = c.AuthorizeErrors.Delete(context.Background(), rule.ID) })
```

To force a failure that a real session would not produce, match `prompt=none` with `login_required` or `consent_required`. A rule wins over a live session. `DELETE /admin0/authorize-errors` (or `/admin0/reset`) clears all rules.

## Organizations

Pass `organization` to `/authorize` and the tokens carry `org_id` (and `org_name`). Unless the organization is in the [stored data](/auth0-mock/guides/stored-data/), the claims come from the request.

```bash
# A name: org_name is "acme", org_id is derived from it
curl -s -o /dev/null -D - 'http://localhost:8080/authorize?client_id=my-app&redirect_uri=https://app/cb&response_type=code&audience=https://api.example.com&organization=acme'
```

- **Id or name.** A value starting with `org_` is an id and is used as is: you get `org_id` only. Any other value is a name, lowercased: you get `org_name` and an `org_id` derived from the name (`acme` becomes `org_822b33ad87c148a0`). The same name always gives the same id, but it will not match the id of an organization in a real tenant. Real Auth0 only accepts names when the "Allow Organization Names in Authentication API" tenant setting is on; the mock always accepts them. A blank value adds nothing.
- **Which flows.** Code, implicit, hybrid and `prompt=none` on `/authorize`, and `client_credentials` (send `organization` in the form or JSON body). The claims go on the access token, and on the ID token when the flow returns one. Opaque access tokens (no `audience`) carry no claims.
- **Code exchange and refresh keep the org.** The organization is fixed at `/authorize`. An `organization` sent on the `/oauth/token` code request or on a refresh request is ignored, and every refreshed token keeps the original org, with or without `TOKEN_ENDPOINT_STRICT`.
- **Password-style grants ignore it.** `password`, password-realm, passwordless and the `mfa-*` grants add no org claims and return no error, since Auth0 does not support Organizations there. Use the [token exchange](/auth0-mock/guides/other-grants/#token-exchange) grant when you need an organization on an automated login.
- **`invitation`** is accepted and ignored. The login completes as if the invitation was accepted.
- **Org claims are overridable.** Claims you set can override `org_id` and `org_name`, like any other claim. On access tokens these are global claims, one user's claims and claim mappings. On ID tokens they are the ID token claims and one user's claims. See [Tokens and claims](/auth0-mock/guides/tokens-and-claims/).
- **Management API routes** for organizations are stubs by default, so creating an organization there does not affect logins. With `MGMT_STORE=true` it does: a login into a stored organization gets its `org_id` and `org_name`, and a stored user who is not a member is refused with `access_denied`. See [Stored data](/auth0-mock/guides/stored-data/#integrity).

To test "this user is not a member of the organization", add a [login error](#test-login-errors) rule. Rules match any subset of the `/authorize` query parameters:

```bash
curl -s -X POST http://localhost:8080/admin0/authorize-errors \
  -H 'Content-Type: application/json' \
  -d '{"match":{"organization":"org_abc123","login_hint":"bob@example.com"},"error":"access_denied","error_description":"user bob@example.com is not a member of org_abc123"}'
```

Now `/authorize?...&organization=org_abc123&login_hint=bob@example.com` redirects with `error=access_denied`, while the same request for `alice@example.com` logs in. Auth0 does not document the exact error text, so use whatever your app expects.

## Test the login page

By default `/authorize` signs in at once, with no page. To test a browser flow that fills in a login form, turn the page on:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true -e LOGIN_PAGE=true ghcr.io/sergiught/auth0-mock:latest
```

With `LOGIN_PAGE=true`, a logged-out `/authorize` answers `302` to `u/login?state=<id>`. That is also the case with `prompt=login`, a session older than [`max_age`](#ask-for-a-new-login-with-max_age), or a `login_hint` that differs from the session user. `prompt=none` never shows the page, and other requests with a live session work as before. The exception is a request that asks for MFA with `acr_values`, see [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa). With `screen_hint=signup` the redirect goes to the sign-up page instead, see [Sign up](#sign-up). With a social or company `connection` it goes to a stand-in page, and a live session counts only if it came from that connection, see [Social login](#social-login).

By default the login page takes **any email and password**. The login completes as the email you typed (it becomes the `sub`), then goes on to your `redirect_uri` as `/authorize` does, including `form_post` and `web_message`. Empty fields show "Email is required" or "Password is required". Claim mappings and authorize error rules see the original `/authorize` query, so a mapping keyed on `login_hint` won't see the typed email.

With `MGMT_STORE=true`, a stored user who has a password must log in with it, and the `sub` is their `user_id`. An email the store does not know still logs in with any password. See [Stored data](/auth0-mock/guides/stored-data/#logins).

The form fields to drive:

| Field | Selector |
|---|---|
| Email | `#username` (`name=username`) |
| Password | `#password` (`name=password`) |
| Submit | `button[name=action]` (`value=default`) |

Playwright, for a fresh browser context (with an existing session the login form does not show, so skip the `#username` and `#password` steps):

```js
await page.goto('https://my-app.test/login'); // redirects to the mock's login page
await page.fill('#username', 'jane@example.com');
await page.fill('#password', 'x');
await page.click('button[name=action]');
```

For a full setup, see the [Playwright](/auth0-mock/guides/playwright/) and [Cypress](/auth0-mock/guides/cypress/) guides.

If MFA is on for the user, the page asks for a second factor after the password, and only then goes to your `redirect_uri`. See [MFA on the login page](/auth0-mock/guides/mfa/#mfa-on-the-login-page). An app can also ask for MFA on one request with `acr_values`, even when MFA is off, as in [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa).

### Fail a login

An authorize error rule that matches the `/authorize` query, plus `username`, makes the page show an error with status `400` instead of signing in:

```bash
curl -s -X POST http://localhost:8080/admin0/authorize-errors \
  -H 'Content-Type: application/json' \
  -d '{"match":{"username":"blocked@example.com"},"error":"access_denied","error_description":"Account blocked"}'
```

The page shows the rule's `error_description`, or "Wrong email or password." if the rule has none.

A rule must match on `username` to fail on the page. A rule that matches only `/authorize` query params fires at `/authorize` and returns the OAuth error to the `redirect_uri` before the page is shown.

A rule on `username` also works on the [sign-up page](#sign-up), and one that also matches `screen_hint: signup` only fires for logins started with it.

### Sign up

To open a sign-up form, send `screen_hint=signup` to `/authorize`. With `LOGIN_PAGE=true`, a request that would show the login page then goes to `u/signup?state=<id>`. Other `screen_hint` values are ignored. A social or company `connection` wins over `screen_hint=signup`: the request goes to the [stand-in page](#social-login).

With auth0-spa-js:

```js
await auth0.loginWithRedirect({ authorizationParams: { screen_hint: 'signup' } });
```

As with the login page, a browser with a live session usually does not see the form. It goes straight back to your app. Send `prompt=login` to show the form. The exceptions are the same as in [Test the login page](#test-the-login-page).

**Behaviour change:** from release 0.236.0, with `LOGIN_PAGE=true`, an app that sends `screen_hint=signup` lands on `/u/signup`. The email field there is `#email`, not `#username`. To log in instead, click "Log in" on the page or leave `screen_hint` out.

The form fields to drive:

| Field | Selector |
|---|---|
| Email | `#email` (`name=email`) |
| Password | `#password` (`name=password`) |
| Submit | `button[name=action]` (`value=default`) |

Playwright, for a fresh browser context:

```js
await page.goto('https://my-app.test/signup'); // your app sends screen_hint=signup
await page.fill('#email', 'jane@example.com');
await page.fill('#password', 'x');
await page.click('button[name=action]');
```

Signing up logs in with the email you typed, then goes on as after the password on the login page, MFA included. Without `MGMT_STORE`, any email address and password work and nothing is remembered. With `MGMT_STORE=true`, it creates a user with that password, see [Signup in Stored data](/auth0-mock/guides/stored-data/#signup). With `MGMT_STORE=true`, use a new email for each run or call `POST /admin0/reset` first, because an email can sign up only once. A user from the [seed file](/auth0-mock/guides/seed-file/) comes back after a reset, so their email can stay taken.

`login_hint` fills in the email. The sign-up page has a "Log in" link and the login page has a "Sign up" link, and both keep the same login.

A refused sign-up shows the form again with status `400`. The email stays filled in:

| Case | The page shows |
|---|---|
| Empty email | `Please enter an email address` |
| Not an email address | `Email is not valid.` |
| Empty password | `Password is required` |
| An [authorize error rule](#fail-a-login) matches | The rule's `error_description`, or `Something went wrong, please try again later` |
| The email is taken (`MGMT_STORE`) | `The user already exists.` |
| The store is full (`MGMT_STORE`) | `Too many users in the mock store` |

### Reset a password

From release 0.236.0, with `LOGIN_PAGE=true`, the login page has a "Forgot password?" link. No email is sent: the mock shows the reset link on the page. The pages come in this order:

1. `u/reset-password/request?state=<id>` asks for an email address.
2. "Check Your Email", with the link "Open the reset link."
3. `u/reset-verify?ticket=<id>`, where the link leads, asks for the new password twice.
4. "Password Changed!", with a "Back to <client_id>" link to the login page while that login is still open (10 minutes).

The form fields to drive:

| Field | Selector |
|---|---|
| Email, on the first page | `#username` (`name=username`) |
| New password | `#password-reset` (`name=password-reset`) |
| Re-enter new password | `#re-enter-password` (`name=re-enter-password`) |
| Submit, on both forms | `button[name=action]` (`value=default`) |

Playwright, for a fresh browser context:

```js
await page.goto('https://my-app.test/login'); // redirects to the mock's login page
await page.click('text=Forgot password?');
await page.fill('#username', 'jane@example.com');
await page.click('button[name=action]');
await page.click('text=Open the reset link.');
await page.fill('#password-reset', 'N3w-secret!');
await page.fill('#re-enter-password', 'N3w-secret!');
await page.click('button[name=action]');
await page.click('text=Back to my-app'); // your client_id
```

With `MGMT_STORE=true`, a reset for a stored user on `Username-Password-Authentication` changes that user's password, see [Password reset in Stored data](/auth0-mock/guides/stored-data/#password-reset). For any other email address, and without `MGMT_STORE`, the pages work and nothing is remembered.

A link works once, and a newer link for the same user cancels the older one. It lasts 5 days on the mock's [clock](/auth0-mock/guides/tokens-and-claims/#test-token-expiry-without-sleeps).

A refused step shows a page with status `400`:

| Case | The page shows |
|---|---|
| Empty email | `Please enter an email address` |
| Empty new password | `Enter a new password.` |
| Empty second password | `New password confirmation is missing` |
| The two passwords differ | `Passwords don't match` |
| The link was used, cancelled or is unknown | `Invalid Link` |
| The link has expired | `Link Expired` |

### Social login

An app with a "Continue with Google" button sends `connection=google-oauth2` to `/authorize`. With `LOGIN_PAGE=true`, a request that would show the login page then goes to `u/social?state=<id>&connection=google-oauth2`, from release 0.236.0. The page stands in for the provider. It calls no real provider, and any email address works. With the login page off, `connection` is ignored.

The page says "Continue with google-oauth2" and has one email field, which `login_hint` fills in:

| Field | Selector |
|---|---|
| Email | `#email` (`name=email`) |
| Continue | `button[name=action][value=default]` |
| Cancel | `button[name=action][value=cancel]` |

Playwright, for a fresh browser context:

```js
await page.goto('https://my-app.test/login'); // your app sends connection=google-oauth2
await page.fill('#email', 'jane@example.com');
await page.getByRole('button', { name: 'Continue', exact: true }).click();
```

The same flow with `curl`:

```bash
# 1. /authorize redirects to the stand-in page
PAGE=$(curl -s -o /dev/null -w '%{redirect_url}' 'http://localhost:8080/authorize?client_id=my-app&redirect_uri=https://app/cb&response_type=code&scope=openid+profile+email&state=s1&connection=google-oauth2')

# 2. Send the email, as the Continue button does, and take the code from the redirect
CODE=$(curl -s -o /dev/null -w '%{redirect_url}' "$PAGE" \
  --data-urlencode 'email=jane@example.com' -d action=default \
  | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

# 3. Exchange the code, then ask who logged in
TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -d "grant_type=authorization_code&client_id=my-app&code=${CODE}&redirect_uri=https://app/cb" \
  | jq -r .access_token)
curl -s http://localhost:8080/userinfo -H "Authorization: Bearer ${TOKEN}" | jq .
```

#### Who logs in

The `sub` is the connection's strategy, a `|` and 21 digits. For the connection `google-oauth2` with nothing stored, it starts with `google-oauth2|`. The digits come from the connection name and the email, ignoring case and surrounding space. So the same email on the same connection is always the same user, on every run. The tokens and `/userinfo` carry the email you typed, `email_verified: true`, and a `name`, `nickname` and `picture` made from the email. With `MGMT_STORE=true` they carry the stored user's profile instead, so a user you created yourself keeps its own `user_id` and profile.

[MFA](/auth0-mock/guides/mfa/#mfa-on-the-login-page) and [organizations](#organizations) apply as on the login page. With `MGMT_STORE=true`, the login also creates or finds a stored user, see [Social logins in Stored data](/auth0-mock/guides/stored-data/#social-logins).

#### Which connections

- A stored connection with that name (`MGMT_STORE`): its `strategy` decides. No strategy, `auth0`, `sms` or `email` means the login form.
- No stored connection with that name: the name must be one of Auth0's social or company strategies, such as `google-oauth2`, `github`, `facebook`, `apple`, `windowslive`, `waad`, `samlp` or `oidc`.
- Any other value, unknown names included: the login form, as without `connection`.

Names are compared exactly.

#### Buttons on the login page

With `MGMT_STORE=true`, the login page has a "Continue with `<name>`" button for each stored social or company connection, and the button opens the stand-in page. With none stored, the page has no such buttons. The sign-up page and `/activate` have none.

A selector for the name `Continue` also matches these buttons, so match it exactly, for example `getByRole('button', { name: 'Continue', exact: true })`.

#### With a live session

For a request with a social or company `connection`, a session is reused only if it came from a login through that same connection. Otherwise the stand-in page opens, and `prompt=none` gets `login_required`. So "Continue with Google" does not silently return the database user who logged in before. A request without such a `connection` reuses any live session. `prompt=login`, `max_age` and `login_hint` work as in [Test the login page](#test-the-login-page), where `login_hint` is compared with the `sub`, so a `login_hint` with an email opens the page again.

#### Cancel and failures

Cancel sends your app `error=access_denied` with `error_description=User did not authorize the request`. A live session stays.

A refused email shows the form again with status `400`:

| Case | The page shows |
|---|---|
| Empty email | `Please enter an email address` |
| Not an email address | `Email is not valid.` |
| An [authorize error rule](#fail-a-login) on `username` or `connection` matches | The rule's `error_description`, or `Something went wrong, please try again later` |
| A user of another connection already has the generated `user_id` (`MGMT_STORE`) | `The user already exists.` |
| The store is full (`MGMT_STORE`) | `Too many users in the mock store` |

To test a provider failure, add a [login error](#test-login-errors) rule on `connection`. When your app sends that `connection`, `/authorize` returns the error to your app and no page is shown. A login that starts with a button on the login page sends no `connection` to `/authorize`, so the stand-in page shows the rule's `error_description` after Continue, with status `400`:

```bash
curl -s -X POST http://localhost:8080/admin0/authorize-errors \
  -H 'Content-Type: application/json' \
  -d '{"match":{"connection":"google-oauth2"},"error":"access_denied","error_description":"The provider refused the login"}'
```

### Namespaces

Browsers can't send the namespace header on a page navigation, so use the path prefix: point your app at `/ns/<id>/` (for example `http://localhost:8080/ns/test-42/`). The login page then stays inside that namespace. See [Parallel tests](/auth0-mock/guides/parallel-tests/). Playwright is the exception: it can add the header to every request. See [Run tests in parallel](/auth0-mock/guides/playwright/#run-tests-in-parallel).

## Test silent login

The mock keeps a real login session. A successful `/authorize` sets an `auth0` cookie, and a later `prompt=none` request answers from it. With no session the answer is `login_required`. This is the flow `getTokenSilently` in auth0-spa-js uses:

```js
const auth0 = await createAuth0Client({
  domain: 'localhost:8443',
  clientId: 'my-app',
  authorizationParams: { redirect_uri: window.location.origin },
});

await auth0.loginWithPopup(); // sets the session cookie
const token = await auth0.getTokenSilently({ cacheMode: 'off' }); // prompt=none in a hidden iframe
```

Sign in as a specific user with `login_hint`. `/v2/logout`, `/oidc/logout` and `/admin0/reset` end the session, so the next silent request gets `login_required`. `auth_time` stays at the original login instant, so you can freeze and advance the [clock](/auth0-mock/guides/tokens-and-claims/#test-token-expiry-without-sleeps) to test re-authentication windows, for example with [`max_age`](#ask-for-a-new-login-with-max_age).

The hidden iframe is cross-site when your app and the mock are on different sites, and browsers only send the cookie there if it is `SameSite=None; Secure`. The mock sets that only over HTTPS, so run it on HTTPS for cross-site iframes (see [Run against HTTPS with a trusted cert](/auth0-mock/guides/https-tls/#run-against-https-with-a-trusted-cert)). Over plain HTTP the cookie is `SameSite=Lax`, which works for same-site setups and for HTTP clients with a cookie jar.

Two more caveats. First, auth0-spa-js always uses `https://<domain>`, so an `http://localhost` app is cross-site with the mock by scheme, and even `SameSite=None; Secure` only works where third-party cookies are allowed. Safari, Firefox with Total Cookie Protection and Chrome with third-party cookies blocked do not send it, so they get `login_required`, as with real Auth0 without a custom domain. Serve the app on `https://localhost` to be same-site with the mock. Second, behind a TLS-terminating proxy the mock sees plain HTTP, so the cookie is `SameSite=Lax`.

### How silent login works

A successful `/authorize` sets an `auth0` session cookie (`HttpOnly`,
`Path=/`; `SameSite=Lax` over HTTP, `SameSite=None; Secure` over HTTPS).
`prompt=none` then answers from that session, or returns `login_required`
when there is none, and `response_mode=web_message` delivers the result with
`postMessage`, so `getTokenSilently` works against the mock. `/v2/logout`,
`/oidc/logout` and `/admin0/reset` end the session.

Behaviour change for clients that keep cookies (browsers, cookie jars): a
second `/authorize` without `login_hint` now returns the earlier user, not
`auth0|mock-user`. Use `prompt=login` or a `login_hint` to pick a user.

Also, `prompt=none` without a live session now returns `login_required`.
Before, `/authorize` ignored `prompt`, so `prompt=none` always succeeded as
`auth0|mock-user` (or the `login_hint` user). Log in first in the same cookie
jar, or drop `prompt=none`, to get tokens.

## Ask for a new login with max_age

An app sends `max_age` to `/authorize` to get a new login when the last one is older than that many seconds. The mock does this from release 0.236.0, and ignored `max_age` before. It compares the value with the `auth_time` of the session:

| Request that would reuse a session older than `max_age` | Result |
|---|---|
| `prompt=none` | `login_required` |
| Any other, with `LOGIN_PAGE=true` | The login page, as with `prompt=login` |
| Any other, with the login page off | The same user is signed in again at once, with a new `auth_time` |

`max_age=0` asks for a new login every time. A value that is not a whole number of 0 or more is ignored.

The session's age is measured on the mock's [clock](/auth0-mock/guides/tokens-and-claims/#test-token-expiry-without-sleeps), so a test can move time forward instead of waiting. From the real clock, this makes every session an hour older:

```bash
curl -s -X PUT http://localhost:8080/admin0/clock \
  -H 'Content-Type: application/json' \
  -d '{"offset":"1h"}'
```

Send `max_age` only on the request that needs it. If it is in your app's default parameters, silent renewals send it too and get `login_required` once the session is older.

## Test an expired login

By default a login session and a refresh token never expire. From release 0.237.0, two settings give them a lifetime, so you can test that your app sends a user who was away for weeks back to the login:

```bash
SESSION_TTL=72h REFRESH_TOKEN_TTL=720h auth0-mock
```

Log in to your app, then move the mock's [clock](/auth0-mock/guides/tokens-and-claims/#test-token-expiry-without-sleeps) past both limits:

```bash
curl -s -X PUT http://localhost:8080/admin0/clock \
  -H 'Content-Type: application/json' \
  -d '{"offset":"721h"}'
```

| Request after the limit | Result |
|---|---|
| `/authorize` with `prompt=none` | `login_required` |
| Any other `/authorize`, with `LOGIN_PAGE=true` | The login page |
| Any other `/authorize`, with the login page off | A new login as `login_hint`, or as `auth0\|mock-user` without one |
| `/oauth/token` with the refresh token | `403` `invalid_grant`, `Unknown or invalid refresh token.` |

Both limits are fixed: using the session, or refreshing the token, does not extend them. The access token has its own lifetime, `ACCESS_TOKEN_TTL`, so the same clock change expires it too. `DELETE /admin0/clock` goes back to the real time, and the login works again.

## Also see

- [MFA challenges](/auth0-mock/guides/mfa/): turn MFA on, answer it, per-user MFA and authenticators.
- [Device login, token exchange and other grants](/auth0-mock/guides/other-grants/): device login, token exchange, the password-realm grant and strict token handling.
