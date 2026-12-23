---
title: Cypress
description: 'Test Auth0 login in Cypress without a tenant: real redirects, the mock''s login page, per-test permissions.'
sidebar:
  order: 8
---

Cypress can drive a real Auth0 SPA login against the mock: the app redirects to `/authorize`, the mock sends the browser back with a code, and the SDK swaps it for tokens. There is no tenant, no stubbed SDK and no test user to keep alive. These snippets ran against the mock with `@auth0/auth0-spa-js` and Cypress 16.6.0.

In the snippets, `#login` and `#out` are the login button and a status element of your own app. Swap in your own selectors. The selectors on the mock's login page (`#username`, `#password`, `button[name=action]`) are fixed.

## Start the mock

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -e ADMIN_ALLOW_REMOTE=true ghcr.io/sergiught/auth0-mock:latest
```

Port `8443` is the HTTPS listener the SPA SDK talks to, and `8080` is the plain-HTTP listener, used here for the admin API. The mock refuses to start when a listener can be reached from other machines, because `/admin0` is unauthenticated and can mint tokens. The image binds `0.0.0.0`, so Docker needs `ADMIN_ALLOW_REMOTE=true`. The `127.0.0.1` in `-p` keeps the ports on your machine.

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

`cacheLocation: 'localstorage'` keeps the login across `cy.reload()` and page visits. If you map `8443` to another host port, set `ISSUER_URL` to match (for example `-e ISSUER_URL=https://localhost:9443/`), or the SDK rejects the id_token's `iss`. See [Call the mock from a browser app](/auth0-mock/guides/browser-apps/#call-the-mock-from-a-browser-app).

The mock's HTTPS certificate is self-signed. Cypress accepted it with no setup, so you need nothing like Playwright's `ignoreHTTPSErrors`. For other tools, see [HTTPS and TLS](/auth0-mock/guides/https-tls/).

## Log in with the login page off

By default `/authorize` signs in at once and redirects back with a code, so the test never leaves your app's origin. No `cy.origin` is needed:

```js
it('logs in through the SDK redirect', () => {
  cy.visit('http://localhost:5173/');
  cy.contains('#out', 'LOGGED OUT');
  cy.get('#login').click();
  cy.contains('#out', /^USER /);
});
```

## Log in through the login page

To fill in a form, start the mock with `LOGIN_PAGE=true` added to the `docker run` command:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -e ADMIN_ALLOW_REMOTE=true -e LOGIN_PAGE=true ghcr.io/sergiught/auth0-mock:latest
```

The login page is on the mock's origin, so wrap the form steps in `cy.origin`:

```js
it('fills the login form', () => {
  cy.visit('http://localhost:5173/');
  cy.get('#login').click();
  cy.origin('https://localhost:8443', () => {
    cy.get('#username').type('jane@example.com');
    cy.get('#password').type('x');
    cy.get('button[name=action]').click();
  });
  cy.contains('#out', 'USER jane@example.com');
});
```

Cypress returns to your app after the form is submitted, and the SDK finishes the login. The email you type becomes the token's `sub`, and any password works. With `MGMT_STORE=true`, a stored user needs their real password. An email the store does not know still logs in. See [Stored data](/auth0-mock/guides/stored-data/#logins) for the details. When MFA is on for the user, the page [asks for a second factor](/auth0-mock/guides/mfa/#mfa-on-the-login-page) after the password.

## Set permissions per test

Register the permissions an audience's tokens carry with the admin API. `cy.request` can do this from the test itself. This test logs in with the login page off, so run it against the mock from [Start the mock](#start-the-mock); with `LOGIN_PAGE=true`, add the form steps from the previous section after the click:

```js
describe('permissions', () => {
  const url = 'http://localhost:8080/admin0/permissions/https://api.example.test/';

  afterEach(() => {
    cy.request('DELETE', url);
  });

  it('gets the permissions set for this test', () => {
    cy.request('PUT', url, ['read:orders']);

    cy.visit('http://localhost:5173/');
    cy.get('#login').click();
    cy.contains('#out', /^USER /);
    // The access token for https://api.example.test/ now has permissions: ['read:orders'].
  });
});
```

The `afterEach` removes the permissions even when an assertion fails, so the next test starts clean. The path after `/admin0/permissions/` is the audience, URL slashes included.

## Get tokens for API tests

To test your API with a token and no browser, post a `client_credentials` grant to the mock with `cy.request`:

```js
it('gets a token from the HTTPS port', () => {
  cy.request({
    method: 'POST',
    url: 'https://localhost:8443/oauth/token',
    form: true,
    body: {
      grant_type: 'client_credentials',
      client_id: 'cy',
      client_secret: 'x',
      audience: 'https://api.example.test/',
    },
  })
    .its('body.access_token')
    .should('match', /^eyJ/);
});
```

`form: true` sends the body form-encoded. The mock also accepts JSON, like Auth0.

## Related

- [Test the login page](/auth0-mock/guides/login-flows/#test-the-login-page): the form, its selectors and what it accepts.
- [Fail a login](/auth0-mock/guides/login-flows/#fail-a-login): make the page show an error.
- [Namespaces](/auth0-mock/guides/login-flows/#namespaces): isolate parallel tests.
- [Browser apps](/auth0-mock/guides/browser-apps/): CORS and HTTPS for SPAs.
- [Web UI](/auth0-mock/guides/web-ui/): watch the requests your test makes.
