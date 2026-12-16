---
title: First request
description: Mint a token, stub a Management API response and call it, using only curl.
sidebar:
  order: 2
---

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest
```

Then, in another terminal:

```bash
# 1. Mint a real signed access token
TOKEN=$(curl -s -X POST http://localhost:8080/oauth/token \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'grant_type=client_credentials&client_id=demo&client_secret=x&audience=http://localhost:8080/api/v2/' \
  | jq -r .access_token)

# 2. Stub a Management API response
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/users/auth0|123","response":{"status":200,"body":{"user_id":"auth0|123","email":"alice@example.com"}}}'

# 3. Call the stubbed endpoint with your bearer
curl http://localhost:8080/api/v2/users/auth0%7C123 \
  -H "Authorization: Bearer ${TOKEN}"
# => {"user_id":"auth0|123","email":"alice@example.com"}
```

:::note
Management calls are scope-checked. Mint the token for an audience that ends in `/api/v2/`: a `client_credentials` token for any other audience carries no scope (unless you request one or register `/admin0/permissions` for it), so the call gets `403 insufficient_scope`. See [the Management API answers 403](/auth0-mock/reference/troubleshooting/#the-management-api-answers-403-insufficient-scope).
:::

Your code calls auth0-mock the same way it calls Auth0. No SDK shims, no monkey-patching.

Open `http://localhost:8080/` to watch these requests arrive in the [Web UI](/auth0-mock/guides/web-ui/).

## Next

- Your language's quickstart: [Node.js](/auth0-mock/quickstarts/node/), [Python](/auth0-mock/quickstarts/python/) or [Go](/auth0-mock/quickstarts/go/)
- [Stored data](/auth0-mock/guides/stored-data/): let the mock remember what you create
