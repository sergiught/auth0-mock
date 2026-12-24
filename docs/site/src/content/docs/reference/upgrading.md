---
title: "Upgrade notes"
description: "Changes that can break a working auth0-mock setup when you move to a newer release, and what to do about each one."
sidebar:
  order: 6
---

Read this when something behaves differently after you pull a newer image. Only changes that can break a working setup are listed here, starting at release 0.235.0. Everything else is in the [changelog](https://github.com/sergiught/auth0-mock/blob/main/CHANGELOG.md).

## From release 0.236.0

### `ISSUER_URL` is checked at startup

- **Who:** you set `ISSUER_URL` to something other than `auto` or a full `http://` or `https://` address, or to an address with `?` or `#`. An example is `localhost:8080`.
- **What you see:** the mock does not start. The error says `ISSUER_URL must be "auto" or a full http:// or https:// address without "?" or "#"` and shows your value. Before, such a value was accepted.
- **What to do:** set a full address, such as `http://localhost:8080/`, or `auto`. The `iss` claim is this string exactly, so use the one your API expects. See [Issuer and tokens](/auth0-mock/reference/configuration/#issuer-and-tokens). ([#179](https://github.com/sergiught/auth0-mock/pull/179))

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

## From release 0.235.0

### Management API calls need the right scope

- **Who:** you call `/api/v2` with a token whose `scope` has none of the scopes the endpoint lists. This can happen with:
  - a `client_credentials` token for your own audience, for example when `DEFAULT_AUDIENCE` is your API. A Management API audience is any `http` or `https` address ending in `<host>/api/v2/`;
  - a token from a password, authorization code, implicit or refresh grant that did not request the scope;
  - a `client_credentials` token that requests scopes, but not one the endpoint lists;
  - permissions registered for the Management API audience, through `/admin0/permissions` or `SEED_FILE`, that do not include the scope.
- **What you see:** `403` with `insufficient_scope`, instead of your stub's answer.
- **What to do:** request the scopes you need, with a token for `https://<host>/api/v2/`. A `client_credentials` token for that audience gets every Management scope by default, if you request no scope and register no permissions for it. Or set `BEARER_REQUIRE_SCOPES=false` to turn the check off. See [The Management API answers 403](/auth0-mock/reference/troubleshooting/#the-management-api-answers-403-insufficient-scope). ([#115](https://github.com/sergiught/auth0-mock/pull/115))
