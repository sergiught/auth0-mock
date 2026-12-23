---
title: Browser apps
description: 'Test SPAs against a local Auth0 mock: CORS, HTTPS trust and issuer setup.'
sidebar:
  order: 9
---

## Call the mock from a browser app

Point the SPA SDK's `domain` at the mock (for example `localhost:8443`). Every route answers CORS preflights and echoes the caller's `Origin`, so there is nothing to configure by default.

The browser must trust the mock's HTTPS cert first (see [Run against HTTPS with a trusted cert](/auth0-mock/guides/https-tls/#run-against-https-with-a-trusted-cert) and [Trusting the self-signed cert](/auth0-mock/guides/https-tls/#trusting-the-self-signed-cert)); otherwise the SPA sees a "Failed to fetch" that looks like a CORS error. If the SPA points at the plain-HTTP listener instead, set `ISSUER_URL` to match, or id_token `iss` validation fails.

To test how your app behaves when its origin is blocked, restrict the allow-list:

```bash
CORS_ALLOWED_ORIGINS=http://localhost:3000,https://*.example.com auth0-mock
```

Requests from any other origin get no CORS headers, and their preflights get a 403.

To drive an SPA login from a browser test, see the [Playwright](/auth0-mock/guides/playwright/) and [Cypress](/auth0-mock/guides/cypress/) guides.

For a server-rendered app, see the [Next.js](/auth0-mock/guides/nextjs/) guide.
