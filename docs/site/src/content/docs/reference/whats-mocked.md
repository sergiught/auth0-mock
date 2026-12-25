---
title: "What's mocked"
description: "What the mock implements: the Authentication API, supported OAuth grants, the Management API, event streams, the admin surface and operations endpoints."
sidebar:
  order: 2
---

## Authentication API (hand-coded, fully functional)

Every route answers CORS preflights and echoes the caller's `Origin` (see `CORS_ALLOWED_ORIGINS`).

| Endpoint | Method | Notes |
|---|---|---|
| `/oauth/token` | POST | All Auth0 grants (see table below) |
| `/oauth/revoke` | POST | By default, a 200 no-op: revoked refresh tokens keep working. With `TOKEN_ENDPOINT_STRICT`, it ends the whole refresh token chain and always answers 200 with an empty body |
| `/authorize` | GET | 302 to `redirect_uri` (or 200 auto-submitting form for `response_mode=form_post`) with `code`, implicit tokens (`access_token`, `id_token`) or both for any `response_type` combination of `code` / `token` / `id_token` (fragment unless plain `code`), or an OAuth `error` (bad `code_challenge`, `unsupported_response_type`, `invalid_request` for a missing `client_id` on token types or a missing `nonce` with `id_token`, or an `/admin0/authorize-errors` rule); `prompt=none` answers from the `auth0` session cookie (or `login_required`), `response_mode=web_message` returns a 200 postMessage page; `max_age` asks for a new login when the session is older (see [Ask for a new login with max_age](/auth0-mock/guides/login-flows/#ask-for-a-new-login-with-max_age)); `acr_values` with `http://schemas.openid.net/pape/policies/2007/06/multi-factor` asks for MFA (see [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa)); with `LOGIN_PAGE=true`, `screen_hint=signup` shows the sign-up page instead of the login page, and a social or company `connection` shows the stand-in page (see [Social login](/auth0-mock/guides/login-flows/#social-login)); sets the session cookie on success; in strict mode, from release 0.237.0, the profile claims of the `id_token` [follow the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode); stashes PKCE challenge if present; `organization` adds `org_id` / `org_name` to the tokens, `invitation` is ignored; the tokens' `org_id` / `org_name` come from this parameter alone. With `MGMT_STORE` off the `/api/v2/organizations` routes are stubs; with it on they are stored (see [Stored data](/auth0-mock/guides/stored-data/) and [Organizations](/auth0-mock/guides/login-flows/#organizations)) |
| `/u/login` | GET / POST | Opt-in login page (`LOGIN_PAGE=true`): `/authorize` redirects a logged-out browser to it; any email and password logs in as that email (with `MGMT_STORE=true`, a [stored user](/auth0-mock/guides/stored-data/#logins) logs in as their `user_id` and needs their password if they have one), then the flow finishes as `/authorize` does; a matching `/admin0/authorize-errors` rule on `username` (or empty fields) shows an error with `400` (see [Test the login page](/auth0-mock/guides/login-flows/#test-the-login-page)) |
| `/u/signup` | GET / POST | Opt-in sign-up page (`LOGIN_PAGE=true`), shown instead of the login page for `screen_hint=signup`: an email and a password log in as that email; with `MGMT_STORE=true` it creates a stored user; a refused sign-up shows an error with `400` (see [Sign up](/auth0-mock/guides/login-flows/#sign-up)) |
| `/u/social` | GET / POST | Opt-in stand-in page for a social or company `connection` (`LOGIN_PAGE=true`): an email logs in as `<strategy>\|<21 digits>`, Cancel sends `access_denied`; no real provider is called; with `MGMT_STORE=true` it creates or finds a stored user (see [Social login](/auth0-mock/guides/login-flows/#social-login)) |
| `/u/reset-password/request` | GET / POST | Password reset, behind the "Forgot password?" link of the login page (`LOGIN_PAGE=true`): takes an email address and shows the reset link; no email is sent (see [Reset a password](/auth0-mock/guides/login-flows/#reset-a-password)) |
| `/u/reset-verify` | GET / POST | Where a reset link leads (`LOGIN_PAGE=true`): sets a new password, which is remembered for a stored user (`MGMT_STORE=true`). Left out: password strength rules, MFA during a reset, authorize error rules, an inbox endpoint and a link on `/activate` |
| `/u/mfa-*` | GET / POST | MFA pages of the login page (`LOGIN_PAGE=true`), shown after the login page, the sign-up page, the social login page or `/activate` when MFA is on for the user, and for [Step-up MFA](/auth0-mock/guides/mfa/#step-up-mfa): one-time code, SMS, voice, email, push, recovery code, a method picker, and first-time setup for a user with no active method. No message is sent and no device is asked (see [MFA on the login page](/auth0-mock/guides/mfa/#mfa-on-the-login-page)) |
| `/oauth/device/code` | POST | Device login start (RFC 8628): needs `client_id`; returns `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` `900` and `interval` `5`; with the page off the code is already approved for `auth0\|mock-user` (see [Test a device login](/auth0-mock/guides/other-grants/#test-a-device-login)) |
| `/activate` | GET / POST | Opt-in device activation page (`LOGIN_PAGE=true`): type the user code, log in as on `/u/login`, pass MFA when it is on for the user, then confirm or cancel |
| `/userinfo` | GET, POST | Returns claims from the bearer (a JWT, or an opaque access token until it expires or `/admin0/reset`), plus the logged-in user's profile (from their last login; token claims win). From release 0.237.0, [ID token claims](/auth0-mock/guides/tokens-and-claims/#put-a-claim-in-the-id-token), the user's own included, win over both, except the fields about the token itself; a `client_credentials` token gets none. In strict mode, from release 0.237.0, the answer is `{}` for an access token without `openid`, and the [profile follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). POST also accepts the token as a form-encoded `access_token` field instead of the header; sending both, or repeating `access_token`, is a 400 |
| `/v2/logout` | GET | 302 to `returnTo`; ends the login session and expires the `auth0` cookie |
| `/oidc/logout` | GET, POST | OIDC logout (also ends the login session and expires the `auth0` cookie): checks `id_token_hint` (expired is fine; access tokens and other clients' tokens get 400), 302 to `post_logout_redirect_uri` with `state` (needs `client_id` or `id_token_hint`), or a 200 "logged out" page; discovery's `end_session_endpoint`; tokens from before a restart fail the signature check unless `SIGNING_KEY_FILE` is set |
| `/.well-known/jwks.json` | GET | Real JWKS for the in-process signing key. After a [rotation](/auth0-mock/guides/tokens-and-claims/#test-a-signing-key-rotation) it also lists the earlier keys, newest first |
| `/.well-known/openid-configuration` | GET | OIDC discovery rooted at the configured issuer; lists only the grants, claims and auth methods the mock serves. In strict mode, from release 0.237.0, `scopes_supported` lists `phone` too |
| `/mfa/challenge` | POST | Issues an MFA challenge for the `mfa_token` (an `oob_code` for oob users). See [per-user MFA](/auth0-mock/guides/mfa/#per-user-mfa) |
| `/mfa/associate` | POST | Enrolls a user's first authenticator (otp, sms, voice, email or push); it stays pending until confirmed by the matching mfa grant. See [enroll and manage authenticators](/auth0-mock/guides/mfa/#enroll-and-manage-authenticators) |
| `/mfa/authenticators` | GET | Lists the user's authenticators; needs an access token with `read:authenticators` |
| `/mfa/authenticators/{id}` | DELETE | Removes one authenticator; needs `remove:authenticators` |
| `/dbconnections/signup` | POST | Returns the canned `201` `{_id, email, email_verified:false}`. With `MGMT_STORE=true`, on a database connection the store holds or `Username-Password-Authentication`, it creates a stored user instead: `200` `{_id, email, email_verified, ...}`, or `400` `invalid_signup` for a duplicate (see [Logins](/auth0-mock/guides/stored-data/#logins)) |
| `/dbconnections/change_password` | POST | Returns the canned reset-email message; no reset link is made (see [Reset a password](/auth0-mock/guides/login-flows/#reset-a-password)) |
| `/passwordless/start` | POST | Returns `{_id, email, phone_number}` |
| `/passwordless/verify` | POST | Same as the passwordless grant on `/oauth/token` |

## OAuth grants supported

| `grant_type` | Notes |
|---|---|
| `client_credentials` | M2M flow, returns `access_token` only; an `organization` adds `org_id` / `org_name` ([Organizations](/auth0-mock/guides/login-flows/#organizations)); `scope` is the requested one, else the audience's `/admin0/permissions` joined by spaces (omitted when none); for a Management API audience (any `https://<host>/api/v2/`, whatever the scheme, host or port) with nothing registered, every Management scope (an empty registration grants none); 403 `access_denied` when there is no `audience` and `DEFAULT_AUDIENCE` is blank |
| `password` | Returns access + id + refresh; gates on the MFA flag. In strict mode (`TOKEN_ENDPOINT_STRICT`) the refresh token is returned only when the scope includes `offline_access`, and, from release 0.237.0, the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode): no scope, or `openid` alone, gets every standard scope. |
| `urn:ietf:params:oauth:grant-type:token-exchange` | Needs `subject_token` and `subject_token_type`; the subject (a JWT's `sub`, signature not checked, or any string) is the user. Returns access + id (+ refresh) with `issued_token_type`; `organization` adds org claims. See [Token exchange](/auth0-mock/guides/other-grants/#token-exchange). From release 0.237.0, in strict mode the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). |
| `refresh_token` | A refresh token the mock issued returns the same user: new `access_token` and `id_token` (same profile and `auth_time`) plus a new `refresh_token`. `audience`/`scope` default to the login's. By default the old token keeps working, and unknown tokens get just a new `access_token` (subject `<client_id>@refresh`) carrying the requested `scope`. With `TOKEN_ENDPOINT_STRICT`, every refresh rotates, reusing a used token revokes the chain, and unknown tokens or a different `client_id` get `403 invalid_grant` (a different `client_id` doesn't use up the token). From release 0.237.0, in strict mode the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode), and the `audience` and `scope` of a refresh do not change those of the next one. Also from release 0.237.0, with `REFRESH_TOKEN_TTL` set, an [expired](/auth0-mock/guides/login-flows/#test-an-expired-login) token gets the same `403`, in both modes |
| `authorization_code` | Returns access + id; **enforces PKCE** if challenge was set at `/authorize`; the `audience` and `scope` sent to `/authorize` win over the token request's; the `nonce` sent to `/authorize` is echoed in the id_token, and id_tokens carry `auth_time` and `azp`; the user is the `login_hint` from `/authorize` or `auth0\|mock-user`, and id_tokens carry a profile derived from it (`email`, `name`, `nickname`, `picture`). From release 0.237.0, in strict mode the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). |
| `urn:ietf:params:oauth:grant-type:device_code` | Poll with `device_code` and `client_id`; `authorization_pending`, `access_denied`, `expired_token` and `invalid_grant` come as `403`; an approved code returns access + id + refresh once; `slow_down` is not mocked. From release 0.237.0, in strict mode the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). |
| `http://auth0.com/oauth/grant-type/password-realm` | Auth0 Native SDKs; same as password + `realm` field threaded into claims |
| `http://auth0.com/oauth/grant-type/passwordless/otp` | Needs `client_id`, `username`, `otp=000000` and `realm` (`email` or `sms`); returns access + id + refresh for an Auth0-style user (`email\|…` / `sms\|…`, stable per username) with an email or phone profile; gates on the MFA flag. In strict mode (`TOKEN_ENDPOINT_STRICT`) the refresh token is returned only when the scope includes `offline_access`, and, from release 0.237.0, the `id_token` [follows the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). |
| `http://auth0.com/oauth/grant-type/mfa-otp` | Step 2 of MFA dance; accepts `otp=123456` |
| `http://auth0.com/oauth/grant-type/mfa-oob` | Push/SMS step-up; accepts `binding_code=123456` |
| `http://auth0.com/oauth/grant-type/mfa-recovery-code` | Recovery flow; accepts `recovery_code=ABCDEFGHIJKLMNOP` |

Client credentials may also be sent via HTTP Basic (`client_secret_basic`); if both are sent, body values win. With `MGMT_STORE=true`, the secret of a [stored client](/auth0-mock/guides/stored-data/#clients) is checked.

:::caution
**Audience is echoed, not enforced.** The mock mints tokens with whatever `audience` you ask for (falling back to `DEFAULT_AUDIENCE`) and the bearer middleware verifies signature + expiry + issuer but *not* that the audience matches anything client-side. This is deliberate — tests need to swap audiences freely. Real Auth0 does enforce audience against the client's registered APIs; if your downstream service relies on `aud` checks, you'll need to add your own assertion in test fixtures.

**Management API scopes are enforced.** Each operation lists the scopes it accepts in the spec. A token carrying none of them gets `403 insufficient_scope` (`Insufficient scope, expected any of: ...`), before any stub is consulted. `client_credentials` tokens for the Management API audience get every Management scope by default, so a plain token works; request a narrower `scope` or register `/admin0/permissions` to test the 403. Tokens from other grants (password, authorization code, refresh) get no default scope, so request the scopes they need. A `client_credentials` token minted for a non-Management audience (for example `DEFAULT_AUDIENCE` set to your own API) gets no default scope and now returns 403 on `/api/v2`; mint a separate token for `https://<host>/api/v2/`. Set `BEARER_REQUIRE_SCOPES=false` to turn the check off.
:::

## Management API (spec-driven, ~480 endpoints)

Every operation in the embedded Auth0 Management API skeleton is mounted. Default response is `404 no_match`. Tests register stubs:

```bash
# Concrete-id stub
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/auth0|123","response":{"status":200,"body":{"user_id":"auth0|123","email":"alice@x"}}}'

# Template stub (catch-all for any user id)
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/{id}","response":{"status":200,"body":{"user_id":"auth0|*","email":"any@x"}}}'
```

:::note
Concrete-path stubs win over template stubs at request time. The optional `request` matcher (subset-matched `query` + `body`; a repeated query key can match any value or a list of values; an `absent` list names fields the request must not carry; `"arrays": "contains"` lets body arrays match in any order with extra items) lets you register multiple responses per operation; resolution is 4-tier (exact-path beats template-path; within a path, a request-matched expectation beats a catch-all; newest wins within a tier). `response.body` is validated against the operation's response schema at registration time. Invalid bodies are rejected with `400 invalid_match`, unknown operations with `400 unknown_operation`, unparseable or incomplete requests with `400 invalid_body`, and invalid `request` matcher fields (unknown fields, mistyped values, unknown query parameters) with `400 invalid_request_match`.
:::

**Stored data (opt-in).** With `MGMT_STORE=true`, most collections and settings paths keep what you create instead of needing a stub. A stub with `"override": true` wins over it. The main types (users, roles, organizations, clients, connections, resource servers, client grants, invitations) and the links between them (user roles, role permissions, organization members, member roles, connections and clients) follow Auth0's ids, defaults and error wording. `GET /api/v2/users` also takes the `q` search language, and lists take `fields`, `sort` and a few filters; `/users-by-email` and `/organizations/name/{name}` look objects up. Some paths stay stub-only. See [Stored data](/auth0-mock/guides/stored-data/).

**Password change tickets.** With `LOGIN_PAGE=true` and `MGMT_STORE=true`, `POST /api/v2/tickets/password-change` answers with a working reset link for a stored user when no stub matches. `result_url` is ignored. See [Password reset](/auth0-mock/guides/stored-data/#password-reset).

## Event streams

`GET /api/v2/events` is a real Server-Sent Events endpoint. Tests push events through `POST /admin0/events`; every connected subscriber sees them in real time. The mock keeps a bounded replay buffer (default 100 events, configurable via `EVENTS_REPLAY_BUFFER`) so reconnecting subscribers can resume via `Last-Event-ID`, `?from=<offset>`, or `?from_timestamp=<rfc3339>`, and the buffer fills in what they missed.

```bash
# In one terminal: subscribe (bearer required).
TOKEN=$(curl -sX POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=t&client_secret=t&audience=https://localhost:8443/api/v2/' \
  | jq -r .access_token)
curl -N -H "Authorization: Bearer $TOKEN" \
     'http://localhost:8080/api/v2/events?event_type=user.created'

# In another: push.
curl -X POST http://localhost:8080/admin0/events \
  -H 'Content-Type: application/json' \
  -d '{
    "type":"user.created","offset":"0",
    "event":{
      "specversion":"1.0","type":"user.created","source":"https://auth0.local/",
      "id":"evt_aaaaaaaaaaaaaaaa000000","time":"2026-05-19T00:00:00Z",
      "a0tenant":"my-tenant","a0stream":"est_aaaaaaaaaaaaaaaa000000",
      "data":{"object":{"user_id":"u-1","created_at":"2026-05-19T00:00:00Z","updated_at":"2026-05-19T00:00:00Z","identities":[]}}
    }
  }'
```

On connect the stream opens with a `:connected` readiness comment and a `retry:` reconnect hint (`3000` ms by default, configurable via `EVENTS_RECONNECT_HINT`) — matching Auth0's Events API. The subscriber then receives `id: 0 / event: user.created / data: {...}` — the SSE `id:` is the event's `offset` (the resume cursor you echo back via `Last-Event-ID` / `?from`), matching Auth0's Events API, not the CloudEvent `event.id`. Comment frames (`:keep-alive`) arrive every 15s so reverse-proxy idle timeouts don't drop the connection. Events published after the `:connected` frame are guaranteed to reach the subscriber, so clients can wait for it before triggering events.

Push an **error frame** (`{"type":"error","error":{"code":"cursor_expired",...}}`) to simulate an in-band stream error — useful for testing a consumer's reconnect / cursor-fallback paths. Matching Auth0, error frames are control signals: delivered to **every** subscriber regardless of `event_type` filter, never stored in the replay buffer (they carry no offset id, so they're never replayed), and the stream **closes** right after, which triggers the consumer's reconnect.

Push an **offset-only marker** (`{"type":"offset-only","offset":"42"}`) to advance the cursor during idle without delivering an event. Also a control frame (reaches every subscriber regardless of filter), but unlike an error it carries an offset, so it **is** buffered and `from=42` is a valid resume point.

Errors are deliberately specific: schema violations → `400 invalid_event` with a one-line `"/json/pointer": reason` list; unknown `?from_timestamp` → `400 invalid_from_timestamp`; a query string that won't unescape → `400 invalid_query` rather than a `200` that quietly dropped the parameter it choked on; an empty `?from` / `?event_type` / `Last-Event-ID` → `400 invalid_from` / `400 invalid_event_type` / `400 invalid_last_event_id` rather than a `200` that silently joins live or subscribes to nothing; aged-out `Last-Event-ID` → `410 event_aged_out` (matches the `410` in Auth0's OpenAPI), which is also the answer when replay is disabled entirely, since there is no buffer that could hold the cursor.

To test how a consumer handles **unrecoverable cursor loss**, `POST /admin0/events/expire` ages out the replay buffer on demand, so the next reconnect presenting an expired cursor gets that `410 event_aged_out` — no need to push past `EVENTS_REPLAY_BUFFER` to force natural eviction. Pass `?before=<offset>` to expire only what is older than that cursor, leaving it and everything after it replayable, which models partial loss. It replies `{"expired":N}` with the number of cursors dropped; repeating a `?before` call is safe, since the boundary cursor survives its own expiry and the second call drops `0`. A cursor the buffer doesn't hold is `404 cursor_not_found` rather than a `200` that expired nothing, so a mistyped offset fails at the expire call instead of at the reconnect that then came back `200` where you asserted `410`. Unlike `/admin0/reset` it is scoped to the replay buffer: subscribers that are already streaming keep receiving events, and no other mock state is touched.

```bash
# Everything buffered so far is now unresumable.
curl -X POST http://localhost:8080/admin0/events/expire
# Or: keep offset 42 and newer, age out the rest.
curl -X POST "http://localhost:8080/admin0/events/expire?before=42"
```

To set expectations and verify connection lifecycle, `GET /admin0/events/subscribers` reports `{"active":N,"total":M}` — `active` is how many subscribers are connected right now, `total` how many have connected since the last `/admin0/reset` (handy for asserting reconnection behaviour). `active` is eventually-consistent: the mock removes a subscriber only when it observes the connection close, which can lag a client's disconnect by a few milliseconds. So to assert "my stream closed cleanly", poll until `active` settles rather than reading it immediately:

```bash
# After closing the consumer, wait for the count to drain to 0.
until [ "$(curl -s http://localhost:8080/admin0/events/subscribers | jq .active)" = 0 ]; do sleep 0.05; done
```

From Go tests, skip the hand-rolled loop: `c.Events.Subscribers(ctx)` returns the typed `{Active, Total}` counts, and `auth0mocktest.WaitForActiveSubscribers(t, c, want, timeout)` polls until `active` settles (or fatals on timeout).

:::note
The mock's `WRITE_TIMEOUT` (default 30s) is automatically bypassed for `/api/v2/events` — long-lived subscribers won't be torn down by the server-side deadline. If a reverse proxy fronts the mock (nginx, Envoy, …), disable response buffering for this endpoint (`proxy_buffering off;` for nginx) so frames reach the client live rather than queuing in the proxy until the connection closes. `/api/v2/events` sends CORS headers like every other route, but the browser's native `EventSource` cannot send an `Authorization` header and the stream needs a bearer, so use a fetch-based SSE client from a browser.
:::

See [Event streams guide → Drive an event-stream consumer from a test](/auth0-mock/guides/event-streams/#drive-an-event-stream-consumer-from-a-test) for the SDK-driven workflow.

## Admin surface (no auth, JSON-driven)

| Endpoint | Method | Purpose |
|---|---|---|
| `/admin0/reset` | POST | Wipe everything: expectations, claims (from release 0.237.0 also ID token and user claims), claim mappings, authorize error rules, failure rules, permissions, MFA flag, remembered users and refresh tokens, clock, SSE events hub, request journal. From release 0.237.0, it also restores the first signing key. In the default namespace, so does a change to the `SEED_FILE` while the mock runs |
| `/admin0/reset?keep_seed=false` | POST | From release 0.234.0. Also drop the [seed file](/auth0-mock/guides/seed-file/) state; a plain reset re-applies the seed. Other values get a 400 |
| `/admin0/export` | GET | From release 0.234.0. Dump expectations, claims, claim mappings, permissions and the MFA flag as a seed file, from release 0.237.0 with ID token and user claims. `?format=yaml` returns YAML; `?detail=true` adds `id` and `hits`. See [Seed file](/auth0-mock/guides/seed-file/) |
| `/admin0/expectations` | POST / GET / DELETE | Register, list, and clear canned Management API responses; an optional `then` list answers successive calls in sequence ([cookbook](/auth0-mock/guides/stubbing/#test-retries-429-then-200)). `/admin0/expectations/{id}` takes GET / DELETE for one expectation, using the `id` that registering it returned |
| `/admin0/journal` | GET / DELETE | List (`?method=`, `?path=`; a `{template}` path matches by operation) or clear the journal of `/api/v2/*` calls the mock received: method, path, redacted headers, body, status, `matched` / `stored` / `no_match` / `rejected` / `fault` outcome (`fault`: a [failure rule](/auth0-mock/guides/failures/) took the call; status 0 means no answer was sent). Independent store: `DELETE /admin0/expectations` doesn't touch it; `/admin0/reset` clears it |
| `/admin0/journal/unmatched` | GET | Only the calls no stub matched, each with up to 3 `nearMisses` showing which fields differed |
| `/admin0/traffic` | GET / DELETE | List (`?since=`, `?limit=`) or clear the record of every request the mock received, shown in the [Web UI](/auth0-mock/guides/web-ui/). From release 0.237.0, the list also filters by `method`, `path`, `grantType`, `clientId`, `status` and `namespace`: see [Check that your app refreshed the token once](/auth0-mock/guides/tokens-and-claims/#check-that-your-app-refreshed-the-token-once). Management API calls have the outcomes of the journal. Other calls have `fault` or none. Status 0 means no answer was sent |
| `/admin0/traffic/stream` | GET | The same record as server-sent events; `Last-Event-ID` (or `?since=`) replays what was buffered first |
| `/admin0/claims` | GET / PUT / DELETE | Custom claims merged into every minted access token (not ID tokens) |
| `/admin0/claims/id-token` | GET / PUT / DELETE | From release 0.237.0. Custom claims of every ID token, also returned by `/userinfo`. See [Put a claim in the ID token](/auth0-mock/guides/tokens-and-claims/#put-a-claim-in-the-id-token) |
| `/admin0/claims/users/{user}` | GET / PUT / DELETE | From release 0.237.0. One user's `id_token` and `access_token` claims; `GET /admin0/claims/users` lists them all. See [Give one user their own claims](/auth0-mock/guides/tokens-and-claims/#give-one-user-their-own-claims) |
| `/admin0/claims/mappings` | GET / PUT / DELETE | Request-parameter → claim projection: map a token-request body parameter (form or JSON) to a claim name and `/oauth/token` stamps that parameter's value into the minted access token — per request, overriding `/admin0/claims` for that key. Allowlist semantics; empty map (default) = off. Independent store: `DELETE /admin0/claims` doesn't touch it |
| `/admin0/authorize-errors` | POST / GET / DELETE | Make /authorize fail on purpose: rules with an optional match on /authorize query params return an OAuth error to redirect_uri; newest match wins; DELETE /admin0/authorize-errors/{id} removes one |
| `/admin0/faults` | POST / GET / DELETE | From release 0.237.0. Make any endpoint the mock serves, outside `/admin0`, answer with an error, wait, or close the connection; newest match wins; DELETE /admin0/faults/{id} removes one. See [Make a call fail, hang or drop](/auth0-mock/guides/failures/) |
| `/admin0/permissions` | GET / DELETE | All audiences and their permissions |
| `/admin0/permissions/{audience}` | GET / PUT / DELETE | Per-audience RBAC injection (audience may be a URL, chi wildcard) |
| `/admin0/mfa-required` | GET / PUT | Toggle MFA enforcement at runtime |
| `/admin0/mfa/users` | GET | List the users with a per-user MFA setting. `/admin0/mfa/users/{user}` takes GET / PUT / DELETE for one user |
| `/admin0/signing-key/rotate` | POST | From release 0.237.0. Make a new key sign tokens; earlier keys stay in the JWKS. `{"revokePrevious":true}` removes them, so their tokens are refused. Answers `{"kid","published"}`. See [Test a signing key rotation](/auth0-mock/guides/tokens-and-claims/#test-a-signing-key-rotation) |
| `/admin0/clock` | GET / PUT / DELETE | Freeze the clock at an instant (`{"now":"..."}`), set an offset (`{"offset":"25h"}`), or restore real time. Drives JWT `iat`/`exp` and bearer validation. |
| `/admin0/clock/advance` | POST | Step the held clock by a Go duration (`{"by":"25h"}`). Negative durations allowed. |
| `/admin0/events` | POST | Push an Auth0 event-stream envelope onto `GET /api/v2/events` so consumer SDKs see it live. Body is the full envelope `{type, offset, event:{...CloudEvent}}` — validated against the OpenAPI `text/event-stream` schema before fan-out. See [Event streams](#event-streams). |
| `/admin0/events/subscribers` | GET | Observe the SSE endpoint: `{"active":N,"total":M}` — subscribers connected right now, and total connected since the last `/admin0/reset`. See [Event streams](#event-streams). |
| `/admin0/events/expire` | POST | Age out replay cursors so a reconnect gets `410 event_aged_out`. `?before=<offset>` expires only what is older than that cursor. Leaves live subscribers and every other store alone. See [Event streams](#event-streams). |
| `/admin0/namespaces` | GET / DELETE | List the live [namespaces](/auth0-mock/guides/parallel-tests/) (`id`, `created_at`, `last_used_at`), or delete all of them. `DELETE /admin0/namespaces/{id}` deletes one (404 `namespace_not_found` if it doesn't exist). Never creates a namespace. |

:::caution
**`/admin0/*` is unauthenticated by design** so test setup needs zero token plumbing. Never expose it to an untrusted network. Bind the mock to `127.0.0.1` (the default), keep it inside your CI runner / dev container, or front it with your own auth if you must reach it across a network boundary. The mock won't start on an address other machines can reach unless `ADMIN_ALLOW_REMOTE=true`, and logs a warning when it does.
:::

## Operations

| Endpoint | Notes |
|---|---|
| `/healthz` | Kubernetes-style liveness probe — `200 {"status":"ok"}` if the process is up. No auth. |
| `/readyz`  | Kubernetes-style readiness probe — `200 {"status":"ready"}` once the JWKS signing key is materialised. The mock's only init dependency (RSA keygen) is synchronous and runs before the listener accepts, so today this is functionally equivalent to `/healthz`; the endpoint is exposed for orchestrator-convention parity (liveness vs readiness probe separation) and to leave room if future init grows. No auth. |
| `/ui/` | The [Web UI](/auth0-mock/guides/web-ui/). `/` redirects to it with a 302 |
| `/docs` | Redirects (302) to the API reference inside the Web UI |
| `/openapi.json`, `/openapi.yaml` | The mock's own OpenAPI document, in JSON and YAML |
