---
title: "Troubleshooting"
description: "Fixes for the errors people hit most often: refused connections, issuer and audience mismatches, 401 and 403 answers, stubs that do not match, and certificate errors."
sidebar:
  order: 3
---

Each section starts with what you see, then the cause and the fix.

To see why a request failed, open the [Web UI](/auth0-mock/guides/web-ui/) at `http://localhost:8080/`. Its "why it failed" box explains an error in plain words.

## The container exits at start: "can be reached from other machines"

The image listens on `0.0.0.0` so that Docker's port mapping can reach it. The mock refuses to start on a non-loopback address unless you accept that `/admin0` has no authentication. The log says:

```
HTTP_ADDR=0.0.0.0:8080 and HTTPS_ADDR=0.0.0.0:8443 can be reached from other machines, but /admin0 is unauthenticated and can mint tokens; bind to 127.0.0.1, or set ADMIN_ALLOW_REMOTE=true to accept the risk (Docker needs this)
```

Set `ADMIN_ALLOW_REMOTE=true`, and publish the port on loopback only:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest
```

See [`ADMIN_ALLOW_REMOTE`](/auth0-mock/reference/configuration/) in the configuration reference.

## Connection refused from a container to a mock running on the host

Outside Docker the mock listens on `127.0.0.1:8080`. A container cannot reach the host's loopback, so it gets "connection refused". Bind to all interfaces and allow it:

```bash
HTTP_ADDR=0.0.0.0:8080 ADMIN_ALLOW_REMOTE=true auth0-mock
```

Then point the container at the host's address. Anyone who can reach the port can use `/admin0`, so keep it off shared networks.

## My API rejects the token: invalid issuer

The `iss` claim is the `ISSUER_URL` string, exactly as you set it. The default is `https://localhost:8443/`. Your API compares that string to the issuer it expects, character for character, so a missing trailing slash fails. The mock does not add or remove the slash.

Set `ISSUER_URL` to the exact value your API expects. If the address changes (a random container port, mapping `8443` to another host port with Docker, or `localhost` from the host and a service name from another container), use `auto`:

```bash
ISSUER_URL=auto
```

With `auto` the issuer is built from each request, for example `http://localhost:18111/` or `http://127.0.0.1:18111/`. A token verifies only at the address that minted it, so the mock itself answers `401 invalid bearer token` when you mint at `localhost` and call at `127.0.0.1`. Mint and call through the same address.

If you use a `/ns/<id>/` prefix, the issuer includes the prefix too. See [Issuer](/auth0-mock/guides/parallel-tests/#issuer).

## My access token is not a JWT

By default every token request gets an audience, because `DEFAULT_AUDIENCE` is `https://localhost:8443/api/v2/`. If you set `DEFAULT_AUDIENCE` to an empty value and the request has no `audience`, the access token is a random opaque string with no dots, and only `/userinfo` accepts it. Your API cannot verify it.

Send an `audience`, or set `DEFAULT_AUDIENCE` to your API's identifier:

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -d 'grant_type=client_credentials&client_id=a&client_secret=b&audience=https://api.example.com/'
```

With the default left blank, a `client_credentials` request without an audience fails:

```json
{"error":"access_denied","error_description":"No audience parameter was provided, and no default audience has been configured"}
```

See [Configuration](/auth0-mock/reference/configuration/).

## The Management API answers 403: Insufficient scope

The token does not carry any scope the operation accepts. The body is:

```json
{"statusCode":403,"error":"Forbidden","message":"Insufficient scope, expected any of: create:users","errorCode":"insufficient_scope"}
```

Only the token's `scope` claim counts. What lands there depends on the grant:

- **`client_credentials`:** if you ask for no scope, the token gets the permissions registered for the audience. With nothing registered, a Management API audience (`https://<host>/api/v2/`) gets every Management scope. Registering permissions for that audience replaces this all-scopes default, so a short list can cause the 403.
- **Password, authorization code and the other login grants:** the token carries only the scope you request. Registered permissions go into the `permissions` claim, which this check ignores. A refresh keeps the scope of the original login unless you ask for a new one.

So, put the scope in the token request:

```bash
curl -s -X POST http://localhost:8080/oauth/token \
  -d 'grant_type=client_credentials&client_id=a&client_secret=b&audience=https://localhost:8443/api/v2/&scope=create:users'
```

For a login grant, add it to the `scope` parameter of `/authorize` or the password request.

Set `BEARER_REQUIRE_SCOPES=false` to turn the check off. See [Tokens and claims](/auth0-mock/guides/tokens-and-claims/) and [Configuration](/auth0-mock/reference/configuration/).

## My stub stopped answering after I turned on MGMT_STORE

With `MGMT_STORE=true`, the store answers stored paths before your normal stubs, so a stub on a path like `/api/v2/roles` is no longer reached. Add `"override": true` to the stub (or call `.Override()` in the Go SDK) and it answers first again. From release 0.237.0, the mock logs `MGMT_STORE answered instead of a matching stub` when this happens. See [Stored data](/auth0-mock/guides/stored-data/#which-answer-wins).

## Tokens expire in tests that move the clock

After you move `/admin0/clock` past a token's lifetime, the token is rejected at once with `401 invalid_bearer`. Tokens expire exactly on time unless you set a leeway. Mint a new token after moving the clock, or give the check some room:

```bash
TOKEN_LEEWAY=60s
```

With the default `0s`, a token that is 30 seconds past its `exp` gets a 401. With `60s` it is still accepted. Put the clock back with `DELETE /admin0/clock`. See [Test token expiry without sleeps](/auth0-mock/guides/tokens-and-claims/#test-token-expiry-without-sleeps).

## curl or my client rejects the HTTPS certificate

The mock serves HTTPS with a self-signed certificate. curl reports `SSL certificate OpenSSL verify result: self-signed certificate (18)`. Trust the certificate, use `mkcert`, or skip verification in throwaway tests (`curl -k`).

If your client reaches the mock by another name, such as a service name in Docker Compose, the name must be on the certificate. How you add it depends on where the certificate comes from:

- **Generated by the mock:** add the name to `TLS_HOSTNAMES`.

  ```bash
  TLS_HOSTNAMES=localhost,127.0.0.1,::1,auth0-mock
  ```

- **Cached with `TLS_CACHE_DIR`:** the mock reuses the cached certificate and ignores `TLS_HOSTNAMES`. Delete `tls.crt` and `tls.key` from that directory (or the volume), restart with the new `TLS_HOSTNAMES`, then trust the new certificate again.
- **Your own (`TLS_CERT_FILE` and `TLS_KEY_FILE`, for example from `mkcert`):** reissue it with the extra name, such as `mkcert localhost 127.0.0.1 auth0-mock`.

A browser that cannot trust the certificate shows "Failed to fetch", which looks like a CORS error. See [Trusting the self-signed cert](/auth0-mock/guides/https-tls/#trusting-the-self-signed-cert).

## Stubs from one test show up in another

Stubs, claims, permissions and the clock live in one shared state. Wipe it between tests:

```bash
curl -X POST http://localhost:8080/admin0/reset
```

That also wipes what any parallel test registered. For parallel tests, give each test its own namespace instead, with the `X-Auth0-Mock-Namespace` header or a `/ns/<id>/` path prefix, and reset only that one with `POST /ns/<id>/admin0/reset`. See [Parallel tests](/auth0-mock/guides/parallel-tests/) and [Reset state between tests](/auth0-mock/guides/stubbing/#reset-state-between-tests).

## My stub never matches: 404 no_match

The request did not match any stub. If a stub exists for the operation, the error names the field that differed:

```json
{"statusCode":404,"error":"Not Found","message":"no registered match for GET /api/v2/users/auth0|x; closest stub differed on query.fields","errorCode":"no_match"}
```

With no stub for the operation, it says `no stubs registered for GET /api/v2/users/{id}`. For the full difference, read the calls no stub matched:

```bash
curl -s http://localhost:8080/admin0/journal/unmatched | jq '.entries[].nearMisses'
```

Each near miss lists the `field`, what the stub wanted (`want`) and what the request had (`got`). Namespaces keep separate journals, so ask the namespace the test uses. The journal holds `REQUEST_JOURNAL_SIZE` entries (default 1000). See [Different responses for different requests](/auth0-mock/guides/stubbing/#different-responses-for-different-requests).

## Code or refresh token rejected: invalid_grant

With `TOKEN_ENDPOINT_STRICT=true` the mock behaves like Auth0. A code works once, and a refresh token works once because every refresh rotates it. Reusing either gives a 403:

```json
{"error":"invalid_grant","error_description":"Invalid authorization code"}
{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}
```

Using an old refresh token again also revokes the newest one. Always keep the `refresh_token` from the latest response.

No refresh token in the response at all? In strict mode one is issued only when the scope includes `offline_access`. Add it to the `/authorize` scope. Without strict mode, any code works and a refresh token is always issued. See [Test strict token handling](/auth0-mock/guides/other-grants/#test-strict-token-handling).

## The ID token has no email in strict mode

With `TOKEN_ENDPOINT_STRICT=true`, from release 0.237.0, the ID token and `/userinfo` follow the scope. `email` comes only with the `email` scope, the name only with `profile`, and the phone number only with `phone`. Without `openid` there is no `id_token`, and `/userinfo` answers `{}`.

Ask for `openid profile email`, as the Auth0 SDKs do by default, and add `phone` if you need the phone number. In a code login, set it on `/authorize`, because the scope in the token request is ignored. See [Scopes in strict mode](/auth0-mock/guides/other-grants/#scopes-in-strict-mode).

## /u/login or /activate returns 404

`/u/login`, `/u/signup`, `/u/social`, `/u/reset-password/request`, `/u/reset-verify` and `/activate` exist only when `LOGIN_PAGE=true`. By default `/authorize` signs in at once and the response is `404 page not found`.

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true -e LOGIN_PAGE=true ghcr.io/sergiught/auth0-mock:latest
```

See [Test the login page](/auth0-mock/guides/login-flows/#test-the-login-page).

## My app lands on a sign-up page

Your app sends `screen_hint=signup`, so the mock shows `/u/signup` and not `/u/login`, from release 0.236.0. The email field there is `#email`, not `#username`, so a test that fills `#username` times out.

To log in instead, click "Log in" on the page or leave `screen_hint` out. To test the sign-up, see [Sign up](/auth0-mock/guides/login-flows/#sign-up).

## Password login returns 403 mfa_required

The answer is:

```json
{"error":"mfa_required","error_description":"Multifactor authentication required","mfa_token":"..."}
```

MFA is switched on, either globally or for that user. The global switch stays on until you turn it off or call `/admin0/reset`. A seed file with `mfa_required: true` or an `mfa_users` entry turns it on again after each reset. Check and turn it off:

```bash
curl http://localhost:8080/admin0/mfa-required
curl -X PUT http://localhost:8080/admin0/mfa-required -d '{"required":false}'
```

A per-user setting beats the global switch, so also check `GET /admin0/mfa/users/{user}`. To finish the challenge instead, trade the `mfa_token` with one of the `mfa-*` grants. See [Test an MFA challenge flow](/auth0-mock/guides/mfa/#test-an-mfa-challenge-flow).

## The login page asks for a code

After the password, or after a social login, the browser is on a `/u/mfa-...` page and your test does not continue.

MFA is on, either globally or for that user, and the login page asks for it. Releases before 0.236.0 let such a login straight through. An app that sends the multi-factor `acr_values` gets this page even with MFA off, see [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa).

The code is `123456`. The recovery code page takes `ABCDEFGHIJKLMNOP` instead, and the push page has no code: click "I've responded on my device". See [MFA on the login page](/auth0-mock/guides/mfa/#mfa-on-the-login-page) for the other pages.

To switch MFA off instead, turn off the global switch. A per-user setting beats it, so also check the user and delete a setting that you do not need:

```bash
curl -X PUT http://localhost:8080/admin0/mfa-required -d '{"required":false}'
curl http://localhost:8080/admin0/mfa/users/jane@example.com
curl -X DELETE http://localhost:8080/admin0/mfa/users/jane@example.com
```

A seed file with `mfa_required: true` or an `mfa_users` entry turns MFA on again after each reset.

## The login page asks the user to set up MFA

MFA is on for this user, and the user has MFA settings with no active authenticator. For example, the settings only have `"required":true`, or an enrollment with `/mfa/associate` was never confirmed.

To set up a method, [go through the setup pages](/auth0-mock/guides/mfa/#set-up-mfa-on-the-login-page). To skip them, give the user an active authenticator, or delete the settings with `DELETE /admin0/mfa/users/{user}` so that the user follows the global switch. To skip MFA for this user, send `{"required":false}` with `PUT /admin0/mfa/users/{user}`. That does not skip MFA for a request with the multi-factor `acr_values`, see [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa). See [Per-user MFA](/auth0-mock/guides/mfa/#per-user-mfa).

## A browser app gets a CORS error

By default the mock echoes the caller's `Origin`, so a CORS error usually has another cause: an untrusted HTTPS certificate (see above), or a wrong address. If `CORS_ALLOWED_ORIGINS` is set and your app's origin is not on the list, the preflight gets a `403` and no CORS headers. Add the origin, or unset the variable:

```bash
CORS_ALLOWED_ORIGINS=http://localhost:3000
```

See [Call the mock from a browser app](/auth0-mock/guides/browser-apps/).

## Creating a user returns 409 "The user already exists."

With `MGMT_STORE=true`, an email or username is unique within one connection. An earlier test, or the seed file, already created it. Reset with `POST /admin0/reset`, use a new email, or create the user in another connection.

## Assigning a role returns 404

The role must be stored first. Linking a user, organization member or permission to a role that was never created gets `The role does not exist.`. A missing user gets `The user does not exist.` the same way. Create the object, or put it in the [seed file](/auth0-mock/guides/seed-file/), then assign it. See [Stored data](/auth0-mock/guides/stored-data/#relations).

## My token's sub changed after turning on MGMT_STORE

With `MGMT_STORE=true`, a login whose email or username matches a stored user gets that user's stored `user_id` as `sub`, such as `auth0|65f0c1d2e3a4b5c6d7e8f901`. Before, `sub` was the name you typed. Read the `user_id` from the Management API (or the seed file) instead of hard-coding the email. A name that matches no stored user still gives the typed name. See [Logins](/auth0-mock/guides/stored-data/#logins).

## /oauth/token suddenly returns 401 access_denied "Unauthorized"

With `MGMT_STORE=true`, the secret of a stored client is checked on every grant. A wrong or missing `client_secret` gets `401` `access_denied` `Unauthorized`. A client from a seed file is stored too, and it gets a random secret when you gave none. Send the `client_secret` the client was stored with, give seeded clients a `client_secret` you know, or set `token_endpoint_auth_method: none` for SPA, native and PKCE apps. See [Clients](/auth0-mock/guides/stored-data/#clients).

## A login returns "Wrong email or password." after I deleted the user

With `MGMT_STORE=true`, once a stored user is deleted through the Management API, its email and username are refused until a user with that name is stored again. The login page and `/activate` show `Wrong email or password.`, and the token grants answer `403` `invalid_grant`. Create the user again, or reset the store. See [Integrity](/auth0-mock/guides/stored-data/#integrity).

## A login returns "Wrong email or password."

A stored user that has a `password` needs that exact password, on the password grants (`403 invalid_grant`) and on the login page. Send the password you created the user with, or create the user without one to accept any password. A user is found by email or username on one connection: the `realm` for `password-realm`, and `Username-Password-Authentication` for the other password logins. A [social login](/auth0-mock/guides/login-flows/#social-login) finds its user by email on its own `connection`. A user on another connection is not found, so the login goes on as for an unknown name.

## Searching users returns 400 "query syntax not supported by auth0-mock"

With `MGMT_STORE=true`, `GET /api/v2/users?q=...` supports a subset of Auth0's Lucene syntax. The rest of the message names what the mock rejected, for example `fuzzy match (~)`, `regular expression`, `boost (^)`, `single-character wildcard (?)` or `wildcard inside a term`. Rewrite the query with an exact value, a leading or trailing `*`, a `[a TO b]` range, `_exists_`, or `AND`, `OR` and `NOT`. See the [list of supported and unsupported syntax](/auth0-mock/guides/stored-data/#search).
