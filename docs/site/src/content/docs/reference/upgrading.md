---
title: "Upgrade notes"
description: "Changes that can break a working auth0-mock setup when you move to a newer release, and what to do about each one."
sidebar:
  order: 6
---

Read this when something behaves differently after you pull a newer image. Only changes that can break a working setup are listed here, starting at release 0.235.0. Everything else is in the [changelog](https://github.com/sergiught/auth0-mock/blob/main/CHANGELOG.md).

## From release 0.237.0

### Strict mode follows the scopes

- **Who:** you run with `TOKEN_ENDPOINT_STRICT=true`, and the scope your app asks for lacks at least one of `openid`, `profile` and `email`, or lacks `phone` in an SMS login. An example is `openid offline_access`. This also applies if you replace the `scope` claim of the access token with a claim you set, or if your app sends `scope` or `audience` with a refresh.
- **What you see:** the ID token and `/userinfo` do not have the name, the email or the phone number whose scope is missing. Without `openid` there is no `id_token`, and `/userinfo` answers `{}`, also for a `client_credentials` token. Before, the scope made no difference. A password login with no scope, or with only `openid`, still gets everything, and its `scope` now lists every standard scope. A refresh can no longer add a scope the login did not get, API scopes included. A refresh for another `audience` can still ask for API scopes, but no longer gets the login's when it asks for none. Its `scope` and `audience` count for that refresh only: the next one without them gets the login's again. Before, it kept the last ones used.
- **What to do:** ask for `openid profile email`, as the Auth0 SDKs do by default, and add `phone` if you need the phone number. A `scope` claim you set needs them too, as one string. Ask for every API scope of the login's `audience` at login. Send `scope` and `audience` with every refresh that needs another `audience`. See [Scopes in strict mode](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). ([#220](https://github.com/sergiught/auth0-mock/pull/220))

### Text after the JSON in the other admin calls is rejected

- **Who:** you set claims, claim mappings, permissions, MFA or the clock through `/admin0`, and the body does not end where its JSON ends. An example is a misplaced brace, as in `{"plan": "pro"}, "role": "admin"}`. Or you send `PUT /admin0/mfa-required` with a field other than `required`.
- **What you see:** a `400` with a message such as `decode body: unexpected data after the JSON value`. Before, the mock ignored the rest of the body, or the unknown field.
- **What to do:** fix the body so that it is one JSON value, with only the known fields. ([#217](https://github.com/sergiught/auth0-mock/pull/217))

### Unknown query parameters on the traffic list are rejected

- **Who:** you call `GET /admin0/traffic` with a query parameter the mock does not know, or give one more than once. An example is `?granttype=refresh_token`.
- **What you see:** a `400` with `errorCode: "invalid_query"`, and a message such as `unknown query parameter "granttype"` followed by the known names. Before, the mock ignored the parameter and returned the whole list.
- **What to do:** fix the name, or remove the parameter. The known ones are `method`, `path`, `grantType`, `clientId`, `status`, `namespace`, `since` and `limit`. `/admin0/traffic/stream` has not changed. ([#210](https://github.com/sergiught/auth0-mock/pull/210))

### Text after the JSON in a stub is rejected

- **Who:** you register a stub with `POST /admin0/expectations`, or an error with `POST /admin0/authorize-errors`, and the body does not end where its JSON object ends. An example is a misplaced brace, as in `{"path": "/api/v2/clients", ...}, "request": {...}}`.
- **What you see:** a `400` with `errorCode: "invalid_body"`, and a message that starts with `decode body: unexpected data after the JSON`. Before, the mock ignored the rest, so the stub in the example answered every call, not only those that match `request`.
- **What to do:** move the brace, or remove the text after the object. To register several stubs, send one request for each. ([#212](https://github.com/sergiught/auth0-mock/pull/212))

### Unknown fields in a stub are rejected

- **Who:** you register stubs with `POST /admin0/expectations`, and one has a field the mock does not know. An example is `"overide": true`, or `querry` inside `request`.
- **What you see:** a `400` with `errorCode: "invalid_body"`, and a message such as `decode body: json: unknown field "overide"`. Before, the mock stored the stub without that field, so a stub with a misspelled condition matched every call.
- **What to do:** fix the name in the message, or remove the field. See [Stubbing the Management API](/auth0-mock/guides/stubbing/) for the fields a stub can have. You can still post back a stub that you listed or exported: its `id` and `hits` are accepted and ignored. ([#208](https://github.com/sergiught/auth0-mock/pull/208))

### Escaped characters in a stub's path are unescaped

- **Who:** a stub's `path` has a `%` followed by two hex digits, in a seed file or in `POST /admin0/expectations`. An example is `/api/v2/users/auth0%7C1`.
- **What you see:** the stub answers for the user `auth0|1`. Before, it was read as an ID that contains the text `%7C`, so it did not answer for that user. Two stubs that have the same method and request matcher, and differ only in how the path is spelled, are now duplicates. In a seed file, they stop the mock from starting. The error says that the two expectations `have the same method, path and request matcher`. With `POST /admin0/expectations`, the second one replaces the first without an error.
- **What to do:** keep only one stub of each such pair. Stubs that differ in their method or request matcher are not duplicates, so keep those. If an ID really contains a `%`, write it as `%25`. ([#213](https://github.com/sergiught/auth0-mock/pull/213))

### Permissions for an escaped audience reach the token

- **Who:** you set permissions for an audience that is a URL, with the Go client or with the slashes escaped. An example is `PUT /admin0/permissions/https:%2F%2Fapi.example.com%2F`.
- **What you see:** a token for `https://api.example.com/` now has those permissions. Before, the mock stored them under the escaped name, so the token had none.
- **What to do:** nothing in most cases. If you use a seed file that you exported from an older release, look for escaped names under `permissions` and write them without escapes. ([#216](https://github.com/sergiught/auth0-mock/pull/216))

## From release 0.236.0

### `ISSUER_URL` is checked at startup

- **Who:** you set `ISSUER_URL` to something other than `auto` or a full `http://` or `https://` address, or to an address with `?` or `#`. An example is `localhost:8080`.
- **What you see:** the mock does not start. The error says `ISSUER_URL must be "auto" or a full http:// or https:// address without "?" or "#"` and shows your value. Before, such a value was accepted.
- **What to do:** set a full address, such as `http://localhost:8080/`, or `auto`. The `iss` claim is this string exactly, so use the one your API expects. See [Issuer and tokens](/auth0-mock/reference/configuration/#issuer-and-tokens). ([#179](https://github.com/sergiught/auth0-mock/pull/179))

### Unknown arguments stop the mock

- **Who:** you start the mock with a word after its name, for example `command: serve` in a compose file.
- **What you see:** the mock does not start. The error says `unknown argument "serve" (run auth0-mock -h for help)`. Before, the word was ignored.
- **What to do:** remove the word. All settings are [environment variables](/auth0-mock/reference/configuration/). ([#202](https://github.com/sergiught/auth0-mock/pull/202))

### The login page asks for a second factor

- **Who:** you run with `LOGIN_PAGE=true` and MFA is on, for everyone or for the user.
- **What you see:** after the password, the login page and `/activate` show a `/u/mfa-...` page. Your test stops there. A user who has MFA settings but no active method is asked to set one up.
- **What to do:** type `123456` on a code page. The [MFA on the login page](/auth0-mock/guides/mfa/#mfa-on-the-login-page) guide covers the recovery code, push and setup pages. Or [turn MFA off](/auth0-mock/reference/troubleshooting/#the-login-page-asks-for-a-code) for that run. ([#176](https://github.com/sergiught/auth0-mock/pull/176), [#177](https://github.com/sergiught/auth0-mock/pull/177))

### `screen_hint=signup` opens the sign-up page

- **Who:** you run with `LOGIN_PAGE=true` and your app sends `screen_hint=signup`.
- **What you see:** `/u/signup` instead of `/u/login`. The email field there is `#email`, not `#username`, so a test that fills `#username` times out.
- **What to do:** fill `#email` to test the sign-up. With `MGMT_STORE=true`, an email can sign up only once, so use a new one or reset first. To log in instead, click "Log in" on the page or leave `screen_hint` out. See [Sign up](/auth0-mock/guides/login-flows/#sign-up). ([#182](https://github.com/sergiught/auth0-mock/pull/182))

### `max_age` on `/authorize` is honoured

- **Who:** your app sends `max_age`.
- **What you see:** a session older than `max_age` is not reused. With `LOGIN_PAGE=true` the login page shows again. With the login page off, the same user is signed in again with a new `auth_time`. With `prompt=none` the answer is `login_required`.
- **What to do:** send `max_age` only on the request that needs a new login. See [Ask for a new login with `max_age`](/auth0-mock/guides/login-flows/#ask-for-a-new-login-with-max_age). ([#181](https://github.com/sergiught/auth0-mock/pull/181))

### `acr_values` can ask for MFA

- **Who:** your app sends `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor` to `/authorize`.
- **What you see:** with `LOGIN_PAGE=true`, the user gets an MFA page, even when MFA is off. With the login page off, the login is approved at once and counts as MFA passed. With `prompt=none` the answer is `login_required`.
- **What to do:** send `acr_values` only on the step-up request, not in your app's default parameters. See [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa). ([#180](https://github.com/sergiught/auth0-mock/pull/180))

### The login page has a "Forgot password?" link

- **Who:** you run with `LOGIN_PAGE=true` and your test finds the password field by the text "password". Or you run with `MGMT_STORE=true` too and your app calls `POST /api/v2/tickets/password-change` without a stub.
- **What you see:** a loose text selector for "password" matches two elements. The ticket endpoint answers `201` with a working link for a stored user; it answered `404` before.
- **What to do:** use the field's own selector, `#password`. To keep an answer of your own on the ticket endpoint, register a stub: a stub still wins. See [Reset a password](/auth0-mock/guides/login-flows/#reset-a-password). ([#185](https://github.com/sergiught/auth0-mock/pull/185))

### A social `connection` opens a stand-in page

- **Who:** you run with `LOGIN_PAGE=true` and your app sends a social or company `connection`, such as `google-oauth2`. Or you run with `MGMT_STORE=true` too, have social or company connections stored, and your test clicks a button by the name `Continue`.
- **What you see:** `/u/social` instead of the password form, so a test that fills `#username` times out. The user's `sub` is `<strategy>|<21 digits>`, not the typed email. On the login page, a loose `Continue` selector matches more than one button. A session from another login is not reused for a request with a social or company `connection`, and `prompt=none` answers `login_required`.
- **What to do:** fill `#email` and click `Continue`, or leave `connection` out to log in with a password. Match the button exactly: `getByRole('button', { name: 'Continue', exact: true })`. If a silent login fails, log in through that connection first, or leave `connection` out of the silent request to keep the user of the session you have. See [Social login](/auth0-mock/guides/login-flows/#social-login). ([#186](https://github.com/sergiught/auth0-mock/pull/186))

## From release 0.235.0

### Management API calls need the right scope

- **Who:** you call `/api/v2` with a token whose `scope` has none of the scopes the endpoint lists. This can happen with:
  - a `client_credentials` token for your own audience, for example when `DEFAULT_AUDIENCE` is your API. A Management API audience is any `http` or `https` address ending in `<host>/api/v2/`;
  - a token from a password, authorization code, implicit or refresh grant that did not request the scope;
  - a `client_credentials` token that requests scopes, but not one the endpoint lists;
  - permissions registered for the Management API audience, through `/admin0/permissions` or `SEED_FILE`, that do not include the scope.
- **What you see:** `403` with `insufficient_scope`, instead of your stub's answer.
- **What to do:** request the scopes you need, with a token for `https://<host>/api/v2/`. A `client_credentials` token for that audience gets every Management scope by default, if you request no scope and register no permissions for it. Or set `BEARER_REQUIRE_SCOPES=false` to turn the check off. See [The Management API answers 403](/auth0-mock/reference/troubleshooting/#the-management-api-answers-403-insufficient-scope). ([#115](https://github.com/sergiught/auth0-mock/pull/115))
