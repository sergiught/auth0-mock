---
title: Tokens and claims
description: Test code that reads permissions or custom claims, count token calls, and test token expiry without sleeping.
sidebar:
  order: 4
---

## Test a code path that reads a specific `permissions` claim

Use `/admin0/permissions/{audience}` to register the permissions the test needs, then mint a token for that audience. The mock injects the permissions as the JWT's `permissions` claim. For `client_credentials` tokens that don't request a `scope`, the same permissions also become the default `scope` claim (space-separated, in registered order) and the response's `scope` field, as Auth0 does for the scopes granted to a client. A `scope` in the request is echoed instead. For a Management API audience (any `https://<host>/api/v2/`, whatever the scheme, host or port) with nothing registered, the default scope is every Management API scope, so a plain token can call any endpoint (registering an empty list grants none); request a narrower `scope` to test `403 insufficient_scope`. A default Management token carries every scope and is about 8 KB; request a narrower `scope` if a proxy limits header size.

```bash
curl -X PUT 'http://localhost:8080/admin0/permissions/https://api.example.com/' \
  -H 'Content-Type: application/json' \
  -d '["read:users","write:users"]'

TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x&audience=https://api.example.com/' \
  | jq -r .access_token)

# Decode the JWT payload to verify
echo "$TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq .permissions
# => ["read:users","write:users"]
```

Different audiences get different permission sets. Tokens minted for unregistered audiences omit the `permissions` claim entirely.

<a id="inject-a-custom-claim-into-every-minted-token"></a>

## Inject a custom claim into every minted access token

Tests that exercise claim-gated behaviour (e.g. "if `claim.role == admin` then ...") can set a process-wide claim map. The claims go into access tokens only; ID tokens never carry them.

```bash
curl -X PUT http://localhost:8080/admin0/claims \
  -H 'Content-Type: application/json' \
  -d '{"role":"admin","org_id":"o-42"}'

TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x&audience=http://api/' \
  | jq -r .access_token)

echo "$TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | jq '.role, .org_id'
# => "admin"
# => "o-42"
```

**Organization claims.** A login, `client_credentials` or token-exchange request with `organization` adds `org_id` (and `org_name` when a name was given) to the access token (and the ID token, when the flow returns one); see [Organizations](/auth0-mock/guides/login-flows/#organizations). Global claims and claim mappings can override them on access tokens only; ID-token org claims stay as minted.

**Custom claims overwrite reserved claims** (`gty`, `azp`, `permissions`, etc.) on purpose, so tests can override anything they need.

## Mint per-request claims from token-request parameters

The global claims map stamps **one** value into every access token. When the system
under test fetches several tokens with **different** values for the same claim
— and the test has no safe point to swap the global claim in between — map the
request parameter to a claim name instead. `/oauth/token` then copies whatever
value the client sends (form or JSON body, any grant) into the minted token,
overriding the global map for that key.

```bash
curl -X PUT http://localhost:8080/admin0/claims/mappings \
  -H 'Content-Type: application/json' \
  -d '{"resource":"https://example.com/resource"}'

mint() {
  curl -s -X POST http://localhost:8080/oauth/token \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -d "grant_type=client_credentials&client_id=demo&client_secret=x&audience=http://api/&resource=$1" \
    | jq -r .access_token | cut -d. -f2 | base64 -d 2>/dev/null \
    | jq '."https://example.com/resource"'
}

mint urn:api:orders   # => "urn:api:orders"
mint urn:api:billing  # => "urn:api:billing" — no /admin0/claims race in between
```

Only mapped parameters are projected (the map is an allowlist); requests that
omit the parameter, and mocks with no mapping configured, behave exactly as
before. Works for the `private_key_jwt` client-credentials variant too — its
JSON body is captured the same way. With `MGMT_STORE=true`, a stored client that sends a `client_assertion` instead of a secret is refused, unless its `token_endpoint_auth_method` is `none`.

## Check that your app refreshed the token once

From release 0.237.0. The mock keeps a log of the calls your app makes to the Auth and Management APIs, and `GET /admin0/traffic` can filter that log. Count the refresh calls after your test has run:

```bash
# Empty the log first.
curl -X DELETE http://localhost:8080/admin0/traffic

# These two calls stand in for your app: a login, then one refresh.
REFRESH=$(curl -s -X POST http://localhost:8080/oauth/token \
  -d 'grant_type=password&client_id=my-app&username=jane@example.com&password=x&scope=openid offline_access' \
  | jq -r .refresh_token)
curl -s -o /dev/null -X POST http://localhost:8080/oauth/token \
  -d "grant_type=refresh_token&client_id=my-app&refresh_token=$REFRESH"

curl -fsS 'http://localhost:8080/admin0/traffic?grantType=refresh_token&clientId=my-app' \
  | jq '.entries | length'
# => 1
```

From Go tests, the [Go SDK](/auth0-mock/guides/go-sdk/#go-sdk) does the same:

```go
calls, err := c.Traffic.List(ctx, auth0mock.TrafficFilter{GrantType: "refresh_token", ClientID: "my-app"})
// len(calls) == 1
```

The filters are `method`, `path`, `grantType`, `clientId`, `status` and `namespace`, and a call must match all the ones you give. `method` ignores case and the others are exact. `path` is a real path such as `/oauth/token`, without any `/ns/<id>` prefix. An unknown parameter gets a `400`. Keep the `-f` in the counting command: with it, curl then prints the error and you get no number. Without it, a misspelled parameter name reads as a count of `0`. Even with `-f`, a misspelled value counts as `0`, so check once that the query finds a call you know was made.

What to know before you count:

- `POST /admin0/reset` does not clear this log. Use a [namespace](/auth0-mock/guides/parallel-tests/) that no earlier test used, or ask only for new entries with `since`, or empty the log with `DELETE /admin0/traffic`. The delete empties it for every namespace, so do not use it while other tests run on the same mock.
- For `since`, note the newest `seq` before the test: `curl -s 'http://localhost:8080/admin0/traffic?limit=1' | jq '.entries[-1].seq // 0'`. Then add `since=<that number>` to the query.
- With curl, leaving `namespace` out lists the calls of every namespace, and an empty `namespace=` lists those outside any. The Go client lists only the calls of its own namespace, or those outside any namespace if it has none.
- A call is in the log by the time your app has the whole response, so you do not need to wait. This holds for response bodies up to 16 KiB.
- The log keeps the newest `TRAFFIC_LOG_SIZE` requests (default `1000`, see [configuration](/auth0-mock/reference/configuration/)), from all namespaces together. Older ones are dropped, and `0` turns the log off.

## Test token expiry without sleeps

Freeze the clock, mint a token, advance past its `exp`, then watch the
bearer middleware reject the same token. Instant and deterministic —
no `sleep`, no flaky CI on slow runners.

```bash
# 1. Freeze the mock's clock at a memorable instant.
curl -X PUT http://localhost:8080/admin0/clock \
  -H 'Content-Type: application/json' \
  -d '{"now":"2030-01-01T00:00:00Z"}'

# 2. Mint a token (defaults to ACCESS_TOKEN_TTL = 24h).
TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x&audience=http://localhost:8080/api/v2/' \
  | jq -r .access_token)

# 3. Stub something on /api/v2 so a 200 is possible.
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/x","response":{"status":200,"body":{"user_id":"x"}}}'

# 4. The token works right now.
curl -i http://localhost:8080/api/v2/users/x \
  -H "Authorization: Bearer ${TOKEN}"
# HTTP/1.1 200 OK

# 5. Advance the clock 25h — past the token's exp.
curl -X POST http://localhost:8080/admin0/clock/advance \
  -H 'Content-Type: application/json' \
  -d '{"by":"25h"}'

# 6. Same token, now rejected as expired.
curl -i http://localhost:8080/api/v2/users/x \
  -H "Authorization: Bearer ${TOKEN}"
# HTTP/1.1 401 Unauthorized
# {"errorCode":"invalid_bearer","message":"invalid bearer token", ...}

# 7. Back to wall clock when you're done.
curl -X DELETE http://localhost:8080/admin0/clock
```

The same clock drives the minter (`iat`/`exp` on `/oauth/token`) and
the bearer middleware (`exp`/`nbf` check on `/api/v2/*`), so the round
trip is internally consistent — you can freeze at any point in time and
mint tokens that look exactly like Auth0 would have issued at that
moment.

From Go tests, use `c.Clock.Freeze(ctx, t)` and `c.Clock.Advance(ctx, d)`
instead of `curl`. `auth0mocktest.Bracket(t, c)` automatically resets
the clock on cleanup along with every other admin store.

## Test a signing key rotation

From release 0.237.0. Auth0 lets you [rotate the key that signs tokens](https://auth0.com/docs/get-started/tenant-settings/signing-keys/rotate-signing-keys), and an app has to keep working when you do. `POST /admin0/signing-key/rotate` makes a new key sign tokens. The earlier keys stay in the JWKS, newest first, so their tokens are still accepted.

```bash
# 1. Mint a token with the first key.
TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x&audience=http://api/' \
  | jq -r .access_token)

# 2. Rotate. Your kids will differ.
curl -X POST http://localhost:8080/admin0/signing-key/rotate
# {"kid":"WZqDyVx03mw","published":["WZqDyVx03mw","p50Iw0uW8Jw"]}

# 3. The token from step 1 still works.
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/userinfo \
  -H "Authorization: Bearer ${TOKEN}"
# 200
```

Tokens minted from now on carry the new `kid`. When your app meets a `kid` it does not know, it should fetch `/.well-known/jwks.json` again instead of refusing the token. To test that, let the app verify one token, rotate, and send it a new one.

JWT libraries cache the JWKS, so at their default settings the app can refuse the new token for a while. Set a short cache time in the test, or wait for it to pass:

- Go, `go-jwt-middleware`: pass `jwks.WithCacheTTL(time.Second)` to `jwks.NewCachingProvider` and wait a second after the rotation. The default is 15 minutes.
- Node, `express-oauth2-jwt-bearer`: pass `cooldownDuration: 0` to `auth()`. By default it does not fetch the keys again within 30 seconds of the last fetch.

Auth0 [publishes the next key before it uses it](https://auth0.com/docs/get-started/tenant-settings/signing-keys/rotate-signing-keys), but the mock publishes a new key only when it starts to sign with it. So the mock tests the harder case, a `kid` the app has not seen.

Send `revokePrevious` to remove every earlier key, as after a leaked key:

```bash
curl -X POST http://localhost:8080/admin0/signing-key/rotate \
  -H 'Content-Type: application/json' \
  -d '{"revokePrevious":true}'
# {"kid":"SF1ZEzgfUFk","published":["SF1ZEzgfUFk"]}

curl -i http://localhost:8080/userinfo \
  -H "Authorization: Bearer ${TOKEN}"
# HTTP/1.1 401 Unauthorized
# {"error":"invalid_token","error_description":"parse token: token signature is invalid: crypto/rsa: verification error"}
```

The mock now refuses tokens signed with an earlier key. An app that caches the JWKS goes on accepting them until it fetches the keys again.

From Go tests:

```go
kid, err := c.SigningKey.Rotate(ctx)          // earlier keys stay published
kid, err = c.SigningKey.RotateAndRevoke(ctx)  // earlier keys are removed
```

`POST /admin0/reset` restores the first key, and `auth0mocktest.Bracket(t, c)` does that for you. In the default namespace, a change to the `SEED_FILE` while the mock runs restores it too. A rotation never changes the `SIGNING_KEY_FILE`. Each [namespace](/auth0-mock/guides/parallel-tests/) rotates its own keys.
