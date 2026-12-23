---
title: Playwright
description: 'Test Auth0 login in Playwright without a tenant: real redirects, a login form, per-test permissions and parallel tests.'
sidebar:
  order: 8
---

Playwright can drive a real Auth0 SPA login against the mock: the app redirects to `/authorize`, the mock sends the browser back with a code, and the SDK swaps it for tokens. There is no tenant, no stubbed SDK and no test user to keep alive. These snippets ran against the mock with `@auth0/auth0-spa-js` and Playwright 1.66.1 in Chromium, Firefox and WebKit.

In the snippets, `#login` and `#out` are the login button and a status element of your own app. Swap in your own selectors. The labels on the mock's login page (`Email address`, `Password`, `Continue`) are fixed.

## Start the mock

Playwright can start the mock and the app for you:

```js
// playwright.config.js
import { defineConfig } from '@playwright/test';

export default defineConfig({
  use: {
    baseURL: 'http://localhost:5173',
    ignoreHTTPSErrors: true,
  },
  webServer: [
    {
      command:
        'docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest',
      url: 'http://localhost:8080/healthz',
      reuseExistingServer: !process.env.CI,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 5000 },
    },
    {
      command: 'npm run dev',
      url: 'http://localhost:5173',
      reuseExistingServer: !process.env.CI,
    },
  ],
});
```

The mock's HTTPS certificate is self-signed, so set `ignoreHTTPSErrors`. Keep `gracefulShutdown` too. Without it, Playwright kills the `docker` command and the container keeps running.

Port `8443` is the HTTPS listener the SPA SDK talks to, and `8080` is the plain-HTTP listener, used here for the health check and the admin API. The mock refuses to start when a listener can be reached from other machines, because `/admin0` is unauthenticated and can mint tokens. The image binds `0.0.0.0`, so Docker needs `ADMIN_ALLOW_REMOTE=true`. The `127.0.0.1` in `-p` keeps the ports on your machine.

Point the SDK's `domain` at the mock:

```js
createAuth0Client({
  domain: 'localhost:8443',
  clientId: 'demo',
  authorizationParams: {
    redirect_uri: location.origin + '/',
    audience: 'https://api.example.test/',
  },
  cacheLocation: 'localstorage',
});
```

`cacheLocation: 'localstorage'` keeps the tokens in the browser's local storage, so they survive `page.reload()`. If you map `8443` to another host port, set `ISSUER_URL` to match (for example `-e ISSUER_URL=https://localhost:9443/`), or the SDK rejects the id_token's `iss`. See [Call the mock from a browser app](/auth0-mock/guides/browser-apps/#call-the-mock-from-a-browser-app).

## Log in with the login page off

By default `/authorize` signs in at once and redirects back with a code. This test runs against the mock from [Start the mock](#start-the-mock):

```js
import { test, expect } from '@playwright/test';

test('logs in through the SDK redirect', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#out')).toHaveText('LOGGED OUT');
  await page.click('#login');
  await expect(page.locator('#out')).toHaveText(/^USER /);
});
```

## Log in through the login page

To fill in a form, add `-e LOGIN_PAGE=true` to the `docker run` command in the config:

```js
command:
  'docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -e ADMIN_ALLOW_REMOTE=true -e LOGIN_PAGE=true ghcr.io/sergiught/auth0-mock:latest',
```

The login page is on the mock's origin. Playwright follows the redirect there, so fill in the form as on any other page:

```js
import { test, expect } from '@playwright/test';

test('fills the login form', async ({ page }) => {
  await page.goto('/');
  await page.click('#login');
  await page.getByLabel('Email address').fill('jane@example.com');
  await page.getByLabel('Password').fill('x');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.locator('#out')).toHaveText('USER jane@example.com');
});
```

The email you type becomes the token's `sub`, and any password works. With `MGMT_STORE=true`, a stored user needs their real password. An email the store does not know still logs in. See [Stored data](/auth0-mock/guides/stored-data/#logins) for the details.

To see how your login handles a blocked user, add a failure rule first. This test also needs `LOGIN_PAGE=true`:

```js
import { test, expect } from '@playwright/test';

test('shows an error for a blocked user', async ({ page, request }) => {
  await request.post('http://localhost:8080/admin0/authorize-errors', {
    data: {
      match: { username: 'blocked@example.com' },
      error: 'access_denied',
      error_description: 'Account blocked',
    },
  });

  await page.goto('/');
  await page.click('#login');
  await page.getByLabel('Email address').fill('blocked@example.com');
  await page.getByLabel('Password').fill('x');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('alert')).toHaveText('Account blocked');
});
```

## Set permissions per test

Register the permissions an audience's tokens carry with the admin API. The `request` fixture can do this from the test itself. This test logs in with the login page off, so run it against the mock from [Start the mock](#start-the-mock); with `LOGIN_PAGE=true`, add the form steps from the previous section after the click:

```js
import { test, expect } from '@playwright/test';

test.describe('permissions', () => {
  const url = 'http://localhost:8080/admin0/permissions/https://api.example.test/';

  test.afterEach(async ({ request }) => {
    await request.delete(url);
  });

  test('gets the permissions set for this test', async ({ page, request }) => {
    await request.put(url, { data: ['read:orders'] });

    await page.goto('/');
    await page.click('#login');
    await expect(page.locator('#out')).toHaveText(/^USER /);
    // The access token for https://api.example.test/ now has permissions: ['read:orders'].
  });
});
```

The `afterEach` removes the permissions even when an assertion fails, so the next test starts clean. The path after `/admin0/permissions/` is the audience, URL slashes included. Tests that run at the same time share these permissions. To give each test its own, see the next section.

## Run tests in parallel

Give each test its own [namespace](/auth0-mock/guides/parallel-tests/), a private copy of the mock's state. A fixture can set it:

```js
// tests/fixtures.js
import { randomUUID } from 'node:crypto';
import { test as base, expect } from '@playwright/test';

export { expect };

export const test = base.extend({
  extraHTTPHeaders: async ({}, use) => {
    const id = randomUUID();
    await use({ 'X-Auth0-Mock-Namespace': id });
    await fetch(`http://localhost:8080/admin0/namespaces/${id}`, { method: 'DELETE' });
  },
});
```

Import `test` from that file. This test also logs in with the login page off:

```js
// tests/orders.spec.js
import { test, expect } from './fixtures.js';

test('gets its own permissions', async ({ page, request }) => {
  await request.put('http://localhost:8080/admin0/permissions/https://api.example.test/', {
    data: ['read:orders'],
  });

  await page.goto('/');
  await page.click('#login');
  await expect(page.locator('#out')).toHaveText(/^USER /);
});
```

- `page` and `request` both send the header, so the permissions and the login land in the same namespace. Your app needs no change.
- Deleting the namespace is the cleanup. The mock allows 256 namespaces at once (`NAMESPACE_MAX`).
- The header goes on every request the page makes. Chromium blocks calls to another origin that doesn't list `X-Auth0-Mock-Namespace` in `Access-Control-Allow-Headers`.
- A server that calls the mock itself does not pass the header on. Use the [path prefix](/auth0-mock/guides/parallel-tests/#header-or-prefix) there.

## Reuse a login

Log in once, save the browser state and start the other tests from it. The saved state holds the mock's session cookie, and also the tokens if your app uses `cacheLocation: 'localstorage'`. Either way, the login is restored. Log in with the login page off in a setup file:

```js
// tests/auth.setup.js
import { test as setup, expect } from '@playwright/test';

setup('log in', async ({ page }) => {
  await page.goto('/');
  await page.click('#login');
  await expect(page.locator('#out')).toHaveText(/^USER /);
  await page.context().storageState({ path: 'playwright/.auth/user.json' });
});
```

Then add these projects to the config, and import `devices` from `@playwright/test`:

```js
projects: [
  { name: 'setup', testMatch: /.*\.setup\.js/ },
  {
    name: 'chromium',
    use: { ...devices['Desktop Chrome'], storageState: 'playwright/.auth/user.json' },
    dependencies: ['setup'],
  },
],
```

Add `playwright/.auth` to `.gitignore`. In tests that reuse the login, use the plain `test` from `@playwright/test`, not the namespace fixture, because the login was made in the default namespace.

Every test in the `chromium` project now starts logged in. In a file whose tests log in themselves, start from an empty state:

```js
test.use({ storageState: { cookies: [], origins: [] } });
```

## Get tokens for API tests

To test your API with a token and no browser, post a `client_credentials` grant to the mock with the `request` fixture. This test never opens `/authorize`, so it runs with the login page on or off:

```js
import { test, expect } from '@playwright/test';

test('gets a token from the HTTPS port', async ({ request }) => {
  const response = await request.post('https://localhost:8443/oauth/token', {
    form: {
      grant_type: 'client_credentials',
      client_id: 'pw',
      client_secret: 'x',
      audience: 'https://api.example.test/',
    },
  });
  expect((await response.json()).access_token).toMatch(/^eyJ/);
});
```

`form` sends the body form-encoded. The mock also accepts JSON, like Auth0.

## Related

- [Test the login page](/auth0-mock/guides/login-flows/#test-the-login-page): the form, its selectors and what it accepts.
- [Fail a login](/auth0-mock/guides/login-flows/#fail-a-login): make the page show an error.
- [Parallel tests](/auth0-mock/guides/parallel-tests/): namespaces in detail.
- [Browser apps](/auth0-mock/guides/browser-apps/): CORS and HTTPS for SPAs.
- [Web UI](/auth0-mock/guides/web-ui/): watch the requests your test makes.
