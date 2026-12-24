---
title: MFA challenges
description: "Test Auth0 MFA challenges without a tenant: turn MFA on, answer it with OTP, OOB or recovery codes, and enroll authenticators."
sidebar:
  order: 6
---

This guide covers MFA in the mock: how a password grant returns an `mfa_token`, how to answer it with the `mfa-*` grants, per-user MFA settings, how to enroll and manage authenticators, how the login page asks for MFA, and how an app asks for step-up MFA. The other login flows are in [Login flows](/auth0-mock/guides/login-flows/).

## Test an MFA challenge flow

Two steps: enable MFA, then perform the full dance.

```bash
# 1. Turn MFA on
curl -X PUT http://localhost:8080/admin0/mfa-required \
  -H 'Content-Type: application/json' \
  -d '{"required":true}'

# 2. Initial password grant returns 403 with an mfa_token
MFA_TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=password&client_id=demo&username=alice@x&password=ignored&audience=http://api/' \
  | jq -r .mfa_token)

# 3. Exchange the mfa_token with one of three MFA grants:

# OTP (TOTP / HOTP)
curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=http://auth0.com/oauth/grant-type/mfa-otp&mfa_token=${MFA_TOKEN}&otp=123456&client_id=demo" \
  | jq .access_token

# OOB (push / SMS)
curl -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=http://auth0.com/oauth/grant-type/mfa-oob&mfa_token=${MFA_TOKEN}&oob_code=push-abc&binding_code=123456&client_id=demo"

# Recovery code
curl -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=http://auth0.com/oauth/grant-type/mfa-recovery-code&mfa_token=${MFA_TOKEN}&recovery_code=ABCDEFGHIJKLMNOP&client_id=demo"
```

The accepted factor values are constants:

| Factor | Accepted value |
|---|---|
| `otp` | `123456` |
| `binding_code` (paired with any `oob_code`) | `123456` |
| `recovery_code` | `ABCDEFGHIJKLMNOP` |

Wrong factors return `403 invalid_grant`. The minted token carries `gty=mfa-otp` (or `mfa-oob` / `mfa-recovery-code`) so downstream services can identify stepped-up sessions.

## Per-user MFA

Set MFA for one user, no matter what the global switch says. The key is the `username` the password grant receives (or the subject of the user).

```bash
curl -X PUT http://localhost:8080/admin0/mfa/users/alice@example.com \
  -H 'Content-Type: application/json' \
  -d '{"required":true,"authenticators":[{"type":"otp"},{"type":"oob","oob_channel":"sms"}]}'
```

The response is the stored config. `GET /admin0/mfa/users/{user}` returns `404 unknown_user` when there is none. Authenticators are active unless you send `"active":false`. An inactive authenticator is confirmed by the matching mfa grant (see "Enroll and manage authenticators").

A per-user `required` beats the global `/admin0/mfa-required` switch in both directions. `"required":true` forces MFA for that user while the global switch is off. `"required":false` exempts that user while it is on. Users with no config follow the global switch. The user key is case-sensitive, so `Alice@example.com` and `alice@example.com` are different users.

A user with any per-user config is a strict user, even if the config only sets `required`. A user with no config follows the global switch and is a legacy user, which keeps the old behaviour:

| Grant | Legacy user | Strict user |
|---|---|---|
| `mfa-otp` | `otp=123456` | Needs an `otp` authenticator. An inactive one is confirmed (activated together with its group) by a correct `otp`. Otherwise `403 invalid_grant` "User does not have an active otp authenticator" |
| `mfa-oob` | Any `oob_code` plus `binding_code=123456` | The `oob_code` must come from `/mfa/challenge` or `/mfa/associate` for the same `mfa_token` |
| `mfa-recovery-code` | `ABCDEFGHIJKLMNOP` | Needs an active recovery code |

`POST /mfa/challenge` takes the `mfa_token` and returns the challenge for the user:

```bash
curl -s -X POST http://localhost:8080/mfa/challenge \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "mfa_token=${MFA_TOKEN}&client_id=demo&challenge_type=oob"
# {"challenge_type":"oob","oob_code":"...","binding_method":"prompt"}
```

A strict user with no active otp or oob authenticator gets `400 association_required`.

### Enroll and manage authenticators

A client holding an `mfa_token` can enroll a factor with `POST /mfa/associate`. Send `Authorization: Bearer <mfa_token>` and a JSON or form body with `authenticator_types` (`otp` or `oob`), plus `oob_channels` (`sms`, `voice`, `email`, `auth0`) for oob, `phone_number` (E.164, such as `+15551234567`) for sms and voice, and `email` for the email channel.

```bash
curl -s -X POST http://localhost:8080/mfa/associate \
  -H "Authorization: Bearer ${MFA_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"authenticator_types":["otp"]}'
# {"authenticator_type":"otp","secret":"JBSWY3DPEHPK3PXP","barcode_uri":"otpauth://totp/<tenant>:<user>?secret=JBSWY3DPEHPK3PXP&issuer=<tenant>&algorithm=SHA1&digits=6&period=30","recovery_codes":["ABCDEFGHIJKLMNOP"]}
```

`<tenant>` is the request host without the port, and `<user>` is the login. An oob enrollment returns an `oob_code`:

```bash
curl -s -X POST http://localhost:8080/mfa/associate \
  -H "Authorization: Bearer ${MFA_TOKEN}" \
  -H 'Content-Type: application/json' \
  -d '{"authenticator_types":["oob"],"oob_channels":["sms"],"phone_number":"+15555550100"}'
# {"authenticator_type":"oob","oob_channel":"sms","oob_code":"...","binding_method":"prompt","recovery_codes":["ABCDEFGHIJKLMNOP"]}
```

The email channel needs `email`. Push (`auth0`) has no `binding_method`, adds a `barcode_uri`, and creates a push and an otp authenticator together. `recovery_codes` appear only when the user had no recovery code yet, which is the first enrollment.

A user who already has an active authenticator gets `403 access_denied` "User is already enrolled.". A bad token gets `401 invalid_token`, and a bad type, channel, phone number or email gets `400 invalid_request`. Enrolling gives a legacy user a config, so later logins are checked strictly.

New authenticators stay inactive until confirmed. Send `mfa-otp` with `otp=123456`, or `mfa-oob` with the returned `oob_code` and `binding_code=123456` (none for push). That activates every authenticator enrolled together, and the user's recovery code.

`GET /mfa/authenticators` lists the user's authenticators as `{id, authenticator_type, active, oob_channel?, name?}`, including inactive ones. Authenticate with an `mfa_token`, or with an access token whose audience is `<issuer>mfa/` and whose scope includes `read:authenticators`. `DELETE /mfa/authenticators/{id}` needs such an access token with `remove:authenticators`. It returns `204`, or `404 not_found` "Authenticator not found" for an unknown id. Deleting a push authenticator also deletes its otp. An `mfa_token` on DELETE gets `401 invalid_token`, and a token without the scope gets `403 insufficient_scope`.

The access-token routes look the user up by the token's `sub`, and a [stored user](/auth0-mock/guides/stored-data/) also by `email` and `username`. For users who are not stored, key the config by subject: passwordless users (`email|...`), and social users without `MGMT_STORE` (`google-oauth2|...`).

Not supported: `/mfa/associate` accepts only an `mfa_token`, so enrolling a second factor with an access token fails. Add it with the admin API instead. Push enrollment polling is not supported either.

From Go, use the SDK client:

```go
on := true
_, err := c.MFA.SetUser(ctx, "alice@example.com", auth0mock.MFAUser{
	Required:       &on,
	Authenticators: []auth0mock.MFAAuthenticator{{Type: "otp"}},
})
```

Seed the same config at startup with the `mfa_users` key. See the [seed file guide](/auth0-mock/guides/seed-file/).

## MFA on the login page

With `LOGIN_PAGE=true`, the [login page](/auth0-mock/guides/login-flows/#test-the-login-page), the [sign-up page](/auth0-mock/guides/login-flows/#sign-up), the [social login](/auth0-mock/guides/login-flows/#social-login) page and `/activate` ask for a second factor once the user has logged in there, from release 0.236.0. They do this whenever MFA is on for the user, by the global switch or by a per-user setting. There is no other setting to turn on. The session cookie and the authorization code come only after the second factor.

No message is sent and no device is asked. The code is always `123456`, and the recovery code is always `ABCDEFGHIJKLMNOP`.

The MFA pages share the login's 10-minute limit. It counts from `/authorize`, or on `/activate` from the password. After that, the pages show "Invalid or expired login".

### Which page comes first

| User | First page |
|---|---|
| Has MFA settings | The first of their active methods, in the order of their `authenticators` list. A recovery code always counts as last. |
| Has no MFA settings, and MFA is on for everyone | The one-time code page. Every method is offered. |
| Has MFA settings with no active method | The first setup page. See [Set up MFA on the login page](#set-up-mfa-on-the-login-page). |

A setting with only `"required":true` and no `authenticators` is in the last row.

To choose the first page, put that method first in the user's list. This user starts on the SMS page:

```bash
curl -X PUT http://localhost:8080/admin0/mfa/users/bob@example.com \
  -H 'Content-Type: application/json' \
  -d '{"required":true,"authenticators":[{"type":"oob","oob_channel":"sms"},{"type":"otp"}]}'
```

### The pages

All buttons are named `action`.

| Page | Fill in | Buttons (`value`) |
|---|---|---|
| `/u/mfa-otp-challenge` | `#code`: `123456` | Continue (`default`) |
| `/u/mfa-sms-challenge` | `#code`: `123456` | Continue (`default`), Resend (`resend-code`) |
| `/u/mfa-voice-challenge` | `#code`: `123456` | Continue (`default`), Call again (`resend-code`) |
| `/u/mfa-email-challenge` | `#code`: `123456` | Continue (`default`), Resend (`resend-code`) |
| `/u/mfa-push-challenge-push` | Nothing | I've responded on my device (`continue`), Resend (`resend`), Manually Enter Code (`enter-otp-code`) |
| `/u/mfa-recovery-code-challenge` | `#code`: `ABCDEFGHIJKLMNOP` | Continue (`default`) |
| `/u/mfa-recovery-code-challenge-new-code` | The `#saved` checkbox | Continue (`default`) |
| `/u/mfa-login-options` | Nothing | One per method: `otp`, `sms`, `voice`, `email`, `push-notification`, `recovery-code`. Go back (`back-action`) |

On the challenge pages, a user with more than one method also has a "Try another method" button (`pick-authenticator`). "Manually Enter Code" shows only when the user has an `otp` method.

A wrong or empty code shows an error with status `400`, and you can try again. After a right recovery code, the new-code page shows the code to save. It is the same code, and the login finishes when you continue from that page.

### Set up MFA on the login page

A user who has MFA settings but no active method sets one up after logging in. To put a user there, require MFA and give an empty `authenticators` list:

```bash
curl -X PUT http://localhost:8080/admin0/mfa/users/carol@example.com \
  -H 'Content-Type: application/json' \
  -d '{"required":true,"authenticators":[]}'
```

The first setup page asks which method to set up. The pages after it depend on the choice:

| Page | Fill in | Buttons (`value`) |
|---|---|---|
| `/u/mfa-begin-enroll-options` | Nothing | One per method: `otp`, `sms`, `voice`, `push-notification` |
| `/u/mfa-otp-enrollment-qr` | `#code`: `123456` | Continue (`default`), Try another method (`pick-authenticator`) |
| `/u/mfa-sms-enrollment` | `#phone`: a phone number | Continue (`default`), Try another method (`pick-authenticator`) |
| `/u/mfa-sms-enrollment-verify` | `#code`: `123456` | Continue (`default`), Resend (`resend-code`), Try another method (`pick-authenticator`) |
| `/u/mfa-voice-enrollment` | `#phone`: a phone number | Continue (`default`), Try another method (`pick-authenticator`) |
| `/u/mfa-voice-enrollment-verify` | `#code`: `123456` | Continue (`default`), Call again (`resend-code`), Try another method (`pick-authenticator`) |
| `/u/mfa-push-enrollment-qr` | Nothing | Continue (`continue`), Try another method (`pick-authenticator`) |
| `/u/mfa-recovery-code-enrollment` | The `#saved` checkbox | Continue (`continue`) |

The recovery code page comes last, and only when the user had no recovery code. It shows `ABCDEFGHIJKLMNOP`.

A phone number can have spaces, dashes, dots and brackets, which are removed. What is left must be 6 to 15 digits, with an optional `+` in front. This is looser than `/mfa/associate`, which wants a number such as `+15551234567`.

Nothing is saved until you confirm the code, or continue on the push page. Then the method is saved as active, with a recovery code if the user had none. Push saves a push and an `otp` authenticator together. `GET /admin0/mfa/users/{user}` and `GET /mfa/authenticators` show what was saved, and the next login asks for it. For a social user without `MGMT_STORE` whose settings are keyed by email, `GET /mfa/authenticators` answers an empty list. Key those settings by `sub` instead.

There is no setup page for email. To go through setup again, send the empty list again, then log in from a browser with no session or with `prompt=login`.

### Playwright

For a fresh browser context, with MFA on for everyone and a user with no MFA settings:

```js
await page.goto('https://my-app.test/login'); // redirects to the mock's login page
await page.fill('#username', 'jane@example.com');
await page.fill('#password', 'x');
await page.click('button[name=action]');

await page.waitForURL('**/u/mfa-otp-challenge**');
await page.fill('#code', '123456');
await page.getByRole('button', { name: 'Continue', exact: true }).click();
```

To use another method, click "Try another method", then pick it. Use these lines instead of the last two lines above:

```js
await page.getByRole('button', { name: 'Try another method' }).click();
await page.getByRole('button', { name: 'SMS' }).click();
await page.fill('#code', '123456');
await page.getByRole('button', { name: 'Continue', exact: true }).click();
```

### Not covered

- Without `acr_values`, `prompt=none` does not ask for MFA.
- Without `acr_values`, a browser that already has a session is not asked again, even if you turned MFA on after that login. With `prompt=login`, a session older than `max_age`, or a `login_hint` that is not the session user's `sub`, the login page shows again and asks for MFA. To ask a browser that keeps its session, see [Step-up MFA](#step-up-mfa).
- Step-up by scope is not covered.

## Step-up MFA

An app can protect a sensitive action by sending the user back to `/authorize` with `acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor`. The user passes MFA, and the ID token says so. The mock does this from release 0.236.0.

`acr_values` is a space-separated list. The request asks for MFA when this value is in it. Other values change nothing.

```text
http://localhost:8080/authorize?client_id=demo&redirect_uri=http%3A%2F%2Flocalhost%3A3000&response_type=code&scope=openid&acr_values=http%3A%2F%2Fschemas.openid.net%2Fpape%2Fpolicies%2F2007%2F06%2Fmulti-factor
```

With the Auth0 SPA SDK:

```js
await auth0.loginWithRedirect({
  authorizationParams: {
    acr_values: 'http://schemas.openid.net/pape/policies/2007/06/multi-factor',
  },
});
```

Send `acr_values` only on the step-up request. If it is in your app's default parameters, silent renewals send it too and get `login_required`.

### What the user sees

With `LOGIN_PAGE=true`:

| Request | Result |
|---|---|
| With a live session that would be reused | Straight to the MFA page, without logging in again. This happens on every request that has the value. |
| With no session, `prompt=login`, a session older than [`max_age`](/auth0-mock/guides/login-flows/#ask-for-a-new-login-with-max_age), or a `login_hint` that is not the session user's `sub` | The login page (or, with `screen_hint=signup`, the [sign-up page](/auth0-mock/guides/login-flows/#sign-up); with a social or company `connection`, the [stand-in page](/auth0-mock/guides/login-flows/#social-login)), then the MFA page. |
| `prompt=none` with a live session not older than `max_age` | `login_required`, description `Multifactor authentication required` |
| `prompt=none` with no session, or one older than `max_age` | `login_required`, description `Login required` |

The `sub` of a [stored user](/auth0-mock/guides/stored-data/) is their `user_id`, so a `login_hint` with their email shows the login page too.

MFA is asked for even when it is off, or when the user has `"required":false`. The pages and codes are those of [MFA on the login page](#mfa-on-the-login-page). A user with no MFA settings gets the one-time code page. A user who has MFA settings but no active method, such as an empty `authenticators` list, [sets one up](#set-up-mfa-on-the-login-page) first.

With the login page off, a request that would log in is approved at once and counts as MFA passed. `prompt=none` gets `login_required`, as in the last two rows above.

A passed step-up is a new login: `auth_time` is the moment MFA was passed.

If the session ends while the MFA page is open, through a logout or another login in that browser, the user is asked for the password again. A request with a social or company `connection` goes back to the [stand-in page](/auth0-mock/guides/login-flows/#social-login) instead.

### What the ID token has

```json
{
  "amr": ["mfa"],
  "acr": "http://schemas.openid.net/pape/policies/2007/06/multi-factor"
}
```

Check that `amr` contains `mfa` before you allow the action. A login page login that passed MFA without `acr_values` has these claims too. From release 0.236.0, device logins that passed MFA on `/activate` have them as well.

They are not in:

- refreshed ID tokens
- logins that reuse the session
- tokens from the `/mfa` API (the `mfa-*` grants)
- access tokens
- `/userinfo`

### On a real tenant

On a real tenant, `acr_values` does nothing until a post-login Action reacts to it. The mock behaves as if that Action exists. To write one, see [Auth0's step-up guide](https://auth0.com/docs/secure/multi-factor-authentication/step-up-authentication/configure-step-up-authentication-for-web-apps).
