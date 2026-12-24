---
title: AI coding agents
description: What an AI coding agent needs to start auth0-mock, get tokens, stub calls, find out why a call failed and clean up.
sidebar:
  order: 3
---

This page is written for AI coding agents, such as Claude Code, Codex or Cursor. To point yours at it, add this to your project's `AGENTS.md` or `CLAUDE.md`:

```text
Our tests use auth0-mock instead of a real Auth0 tenant.
Before you change them, read https://sergiu.dev/auth0-mock/llms.txt
```

## The basics

- auth0-mock is an HTTP server. It has no commands: you start it, it runs until you stop it, and you do everything else over HTTP.
- It answers on Auth0's own paths (`/oauth/token`, `/authorize`, `/userinfo`, `/api/v2/...`). You control it on `/admin0/...`, which needs no token.
- Every client ID, client secret, username and password works, unless a setting or a test says otherwise.
- Settings are environment variables: see [Configuration](/auth0-mock/reference/configuration/). From release 0.236.0, `auth0-mock -h` lists them.
- State lives in memory. A restart clears it.
- These docs can be ahead of the version you run. Where a page says "from release X", check yours with `auth0-mock -version`.

## Start it and wait until it is ready

```bash
MOCK=$(docker run -d --rm -p 127.0.0.1:8080:8080 \
  -e ADMIN_ALLOW_REMOTE=true \
  -e ISSUER_URL=http://localhost:8080/ \
  ghcr.io/sergiught/auth0-mock:latest)

curl -fsS --retry 30 --retry-delay 1 --retry-all-errors http://localhost:8080/readyz
```

`ADMIN_ALLOW_REMOTE=true` is required in Docker. `ISSUER_URL` is the `iss` claim of every token, so set it to the address your app expects.

Point the app at the mock with its own Auth0 settings, for example `AUTH0_DOMAIN=localhost:8080`. Check that the shell does not already hold the domain and secret of a real tenant. SDKs that only speak HTTPS need port 8443: see [HTTPS / TLS](/auth0-mock/guides/https-tls/).

When you are done, stop the container you started: `docker stop "$MOCK"`.

## Get a token

```bash
# For the Management API: an audience that ends in /api/v2/ gets every scope
MGMT=$(curl -s http://localhost:8080/oauth/token \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x' \
  -d 'audience=http://localhost:8080/api/v2/' | jq -r .access_token)

# For your own API, with permissions
curl -X PUT http://localhost:8080/admin0/permissions/https://my-api/ \
  -H 'Content-Type: application/json' -d '["read:items"]'
TOKEN=$(curl -s http://localhost:8080/oauth/token \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x' \
  -d 'audience=https://my-api/' | jq -r .access_token)

# For a user, without a browser: also returns an id_token
curl -s http://localhost:8080/oauth/token \
  -d 'grant_type=password&client_id=demo&username=alice@example.com&password=x' \
  -d 'audience=https://my-api/' -d 'scope=openid profile email'
```

`/authorize` needs no browser either. It logs the user in at once and redirects with a code:

```bash
curl -s -o /dev/null -w '%{redirect_url}\n' \
  'http://localhost:8080/authorize?response_type=code&client_id=demo&redirect_uri=http://localhost:3000/callback&scope=openid%20email&state=s1&login_hint=alice@example.com'
# => http://localhost:3000/callback?code=...&state=s1
```

## Stub a Management API call

A Management API call answers `404 no_match` until you stub it. Use a path template to match any ID:

```bash
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/{id}","response":{"status":200,"body":{"user_id":"auth0|123","email":"alice@example.com"}}}'

curl -H "Authorization: Bearer $MGMT" 'http://localhost:8080/api/v2/users/auth0%7C123'
# => {"user_id":"auth0|123","email":"alice@example.com"}
```

If the code under test creates something and reads it back, start the mock with `MGMT_STORE=true` instead of writing stubs. See [Stored data](/auth0-mock/guides/stored-data/).

## Find out why a call failed

Read the `message` and `errorCode` in the answer first:

| `errorCode` | Status | What to do |
|---|---|---|
| `no_match` | 404 | No stub fits this call. Register one, or compare the call with the stubs in `GET /admin0/expectations`. |
| `missing_bearer` | 401 | Send `Authorization: Bearer <token>`. |
| `insufficient_scope` | 403 | Request one of the scopes named in the message, for example `scope=read:users`. Only a `client_credentials` token for an audience that ends in `/api/v2/` gets every scope without asking, and only while no permissions are registered for that audience. |
| `invalid_match` | 400 or 500 | The stubbed answer does not match Auth0's API. The message says what is wrong. You get 400 when you register the stub, or 500 on the call itself when a placeholder in the stub filled in a wrong value. |

Then ask the mock what it received:

```bash
# Management API calls that no stub answered
curl -s http://localhost:8080/admin0/journal/unmatched \
  | jq -c '.entries[] | {method, path, status, outcome}'

# Every request. Drop the jq part to see headers and bodies.
curl -s http://localhost:8080/admin0/traffic \
  | jq -c '.entries[] | {method, path, status}'
```

[Troubleshooting](/auth0-mock/reference/troubleshooting/) lists more errors by their message.

## Reset between tests

```bash
curl -X POST http://localhost:8080/admin0/reset
```

This clears stubs, claims, permissions, stored data and the clock. Every test that shares the mock is affected, so tests that run at the same time each need their own namespace: see [Parallel tests](/auth0-mock/guides/parallel-tests/).

If the mock runs with a [seed file](/auth0-mock/guides/seed-file/), the reset then loads it again. Use `/admin0/reset?keep_seed=false` to clear that too.

## Look up an endpoint

`/openapi.json` describes every endpoint, but it is over 3 MB. Do not read it whole. Ask for the part you need:

```bash
# Which paths mention roles?
curl -s http://localhost:8080/openapi.json | jq -r '.paths | keys[] | select(contains("/roles"))'

# Which methods, parameters and statuses does one path have?
curl -s http://localhost:8080/openapi.json | jq '.paths["/api/v2/users/{id}"].get | {parameters, statuses: (.responses | keys)}'
```

## Read only the docs you need

[llms.txt](https://sergiu.dev/auth0-mock/llms.txt) links to these docs as plain text, split by topic. Pick the one that fits your task instead of the full set.
