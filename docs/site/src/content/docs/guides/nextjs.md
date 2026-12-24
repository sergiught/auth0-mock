---
title: Next.js
description: 'Run a Next.js app that uses @auth0/nextjs-auth0 against a local Auth0 mock: setup, permissions and Playwright tests.'
sidebar:
  order: 9
---

A Next.js app that uses `@auth0/nextjs-auth0` can log in against the mock instead of a tenant. The browser is redirected to the mock and back, and the Next.js server swaps the code for tokens itself. These snippets ran against the mock with Next.js 16.5.3 and `@auth0/nextjs-auth0` 4.35.0. You need SDK 4.26.0 or later, because versions 4.17.0 to 4.25.0 drop the port from the domain.

## Start the mock

```bash
docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true -e ISSUER_URL=http://localhost:8080/ ghcr.io/sergiught/auth0-mock:latest
```

This uses the plain-HTTP listener, so you need no certificate. `ISSUER_URL` must match the URL the app uses, port included, because the default issuer is the HTTPS one.

The image binds `0.0.0.0`, and the mock's `/admin0` API is unauthenticated, so Docker needs `ADMIN_ALLOW_REMOTE=true`. The `127.0.0.1` in `-p` keeps the port on your machine.

## Point the app at the mock

Run the app on your machine, not with Docker Compose: inside a container `localhost` is that container, and a service name doesn't resolve in the browser. Put these in `.env.local`, where the client ID and secret can be any values. If the file already has your tenant's values, keep a copy and replace them:

```bash
AUTH0_DOMAIN=http://localhost:8080
AUTH0_CLIENT_ID=demo
AUTH0_CLIENT_SECRET=x
AUTH0_SECRET=
APP_BASE_URL=http://localhost:3000
```

Set `AUTH0_SECRET` to the output of `openssl rand -hex 32`.

Create the client. If you already have one, add only `allowInsecureRequests` and remove any `domain` set there, because it beats `AUTH0_DOMAIN`, in the Playwright test too:

```ts
// lib/auth0.ts
import { Auth0Client } from '@auth0/nextjs-auth0/server';

export const auth0 = new Auth0Client({
  allowInsecureRequests: process.env.NODE_ENV !== 'production',
  authorizationParameters: {
    audience: 'https://api.example.test/',
    scope: 'openid profile email offline_access',
  },
});
```

`AUTH0_DOMAIN` must be a full URL, because the SDK rejects `localhost:8080` with `Domain cannot contain ports`. `allowInsecureRequests` is what lets the SDK keep `http`, `localhost` and the port.

This snippet only works with `next dev`. Under `next build` and `next start`, `NODE_ENV` is `production`, so `allowInsecureRequests` is off and the SDK fails with `DomainValidationError: localhost domains are not supported.` So run your tests against `next dev`, on CI too.

The rest of the app is the SDK's normal setup. See the [SDK's README](https://github.com/auth0/nextjs-auth0#readme) for `proxy.ts` (`middleware.ts` before Next.js 16).

:::caution
Before you start the app, `unset` your `AUTH0_*` variables and `APP_BASE_URL` in your shell, and remove them from `.env.development.local`. Both beat `.env.local` under `next dev`, so a real `AUTH0_DOMAIN` there sends the app to the real tenant.
:::

Then run `npm run dev`, and check where the login goes before you open it:

```bash
curl -s -o /dev/null -w '%{redirect_url}\n' http://localhost:3000/auth/login
```

The URL must start with `http://localhost:8080/`. If it doesn't, fix the values and restart the app. Then open `http://localhost:3000/auth/login`. The mock signs you in at once and sends you back to the app. `/auth/logout` logs you out.

## Set permissions

Register the permissions an audience's tokens carry with the admin API:

```bash
curl -X PUT http://localhost:8080/admin0/permissions/https://api.example.test/ \
  -H 'Content-Type: application/json' \
  -d '["read:orders"]'
```

The token from `auth0.getAccessToken()` has them after the next login, and a token the app already has doesn't change. If you use your own audience, put it in the URL. The path after `/admin0/permissions/` is the audience, URL slashes included.

## Test it with Playwright

This test needs `LOGIN_PAGE=true`. Playwright starts the mock and the app, so stop both first. A mock that is already running is reused as it is, without the login page.

```ts
// playwright.config.ts
import { defineConfig } from '@playwright/test';

export default defineConfig({
  retries: 1,
  use: {
    baseURL: 'http://localhost:3000',
  },
  webServer: [
    {
      command:
        'docker run --rm -p 127.0.0.1:8080:8080 -e ADMIN_ALLOW_REMOTE=true -e ISSUER_URL=http://localhost:8080/ -e LOGIN_PAGE=true ghcr.io/sergiught/auth0-mock:latest',
      url: 'http://localhost:8080/healthz',
      reuseExistingServer: !process.env.CI,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 5000 },
    },
    {
      command: 'npm run dev',
      url: 'http://localhost:3000',
      reuseExistingServer: false,
      env: {
        AUTH0_DOMAIN: 'http://localhost:8080',
        AUTH0_CLIENT_ID: 'demo',
        AUTH0_CLIENT_SECRET: 'x',
        // For tests only. Never use this value anywhere else.
        AUTH0_SECRET: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        APP_BASE_URL: 'http://localhost:3000',
      },
    },
  ],
});
```

The values in `webServer.env` beat your shell and your `.env` files, so with no `domain` set in the client, a real tenant's variables with these names can't leak into the tests. `reuseExistingServer: false` on the app makes sure Playwright never tests a server you started yourself, with other values. Keep `gracefulShutdown` too. Without it, Playwright kills the `docker` command and the container keeps running. Playwright ignores it on Windows, so there you stop the container with `docker stop`. `retries: 1` covers [a failure just after the container starts](/auth0-mock/guides/playwright/#start-the-mock). Everything is plain HTTP, so you need no `ignoreHTTPSErrors`.

The test expects a home page with a `Log in` link to `/auth/login` and, once logged in, a `Welcome, {session.user.name}!` heading. Swap in your own selectors. The labels on the mock's login page are fixed:

```ts
// tests/login.spec.ts
import { test, expect } from '@playwright/test';

test('logs in through the login page', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('link', { name: 'Log in' }).click();
  await page.getByLabel('Email address').fill('jane@example.com');
  await page.getByLabel('Password').fill('x');
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Welcome, jane@example.com!' })).toBeVisible();
});
```

See the [Playwright guide](/auth0-mock/guides/playwright/) for login errors and reusing a login. When MFA is on for the user, the page [asks for a second factor](/auth0-mock/guides/mfa/#mfa-on-the-login-page) after the password.

## Parallel tests

Don't use the `X-Auth0-Mock-Namespace` header here. The Next.js server calls the mock itself to swap the code and does not pass the header on, so the login fails at `/auth/callback`. Put the [namespace](/auth0-mock/guides/parallel-tests/) in the domain instead:

```bash
AUTH0_DOMAIN=http://localhost:8080/ns/<id>/
```

This works with the login page on or off. The final slash is required. Keep the mock's `ISSUER_URL` as it is. Set permissions under the same prefix, at `http://localhost:8080/ns/<id>/admin0/permissions/https://api.example.test/`.

For Playwright, set this domain in the app's `webServer.env`, which beats `.env.local`. The app reads `AUTH0_DOMAIN` when the server starts, so you get one namespace per running app, not per test. Tests that share an app share its permissions, so run the ones that change them one at a time.

## Use HTTPS instead

Stop the first mock, which holds port `8080`. Start one with the HTTPS port and no `ISSUER_URL`, because the default issuer is `https://localhost:8443/`:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest
```

In `.env.local`, change the domain:

```bash
AUTH0_DOMAIN=https://localhost:8443
```

Keep `allowInsecureRequests`, which the SDK still needs for `localhost` and the port. Node must also trust the mock's self-signed certificate. Save it, then start the app with it:

```bash
openssl s_client -connect localhost:8443 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -outform pem > auth0-mock.crt

NODE_EXTRA_CA_CERTS=./auth0-mock.crt npm run dev
```

Node reads `NODE_EXTRA_CA_CERTS` at startup, so it does nothing in `.env.local`. Your browser warns about the certificate too, unless you [trust it](/auth0-mock/guides/https-tls/#trusting-the-self-signed-cert). The mock makes a new certificate each time it starts. See [HTTPS / TLS](/auth0-mock/guides/https-tls/) for one that survives restarts.

## Related

- [Playwright](/auth0-mock/guides/playwright/): more browser tests.
- [Parallel tests](/auth0-mock/guides/parallel-tests/): namespaces in detail.
- [HTTPS / TLS](/auth0-mock/guides/https-tls/): certificates the mock can keep.
- [Tokens and claims](/auth0-mock/guides/tokens-and-claims/): permissions, custom claims and expiry.
