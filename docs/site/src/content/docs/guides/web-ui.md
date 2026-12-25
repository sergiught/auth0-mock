---
title: Web UI
description: Watch every request live, try the OAuth flows, tweak mock settings and browse the API reference in your browser.
sidebar:
  order: 12
---

## Open the Web UI

Start the mock and open `http://localhost:8080/` in a browser. It redirects to `/ui/`, where three tabs share one header:

- **Live** shows every request the mock serves, as it happens.
- **Playground** runs the OAuth flows and edits mock settings without curl.
- **API reference** is an interactive reference for every endpoint.

Nothing to install and nothing to build: the UI is part of the mock's binary. Two options make it more useful:

```bash
MGMT_STORE=true LOGIN_PAGE=true go run ./cmd/api
```

`MGMT_STORE` fills the Stored data panel (see [Stored data](/auth0-mock/guides/stored-data/)) and `LOGIN_PAGE` gives the Playground's browser login a real form (see [Test the login page](/auth0-mock/guides/login-flows/#test-the-login-page)).

## Live

The toolbar has two rows. The first is a search box with **Pause** and **Clear**. The second holds the kind chips (Auth, Management, Mock control, Other) and **Errors only**. The list shows the newest 500 rows and says so when more exist.

Select a row to open its detail pane:

- A **why it failed** box explains an error in plain words. For a Management API call with no matching stub it lists how each near-miss stub differs from the call. For a call that stored data answered ahead of a matching stub, it names the stub.
- **Copy curl** copies the request as a curl command.
- **Create stub for this call** opens a stub editor prefilled from the request. It shows on a Management API call that matched no stub or stored object.
- Headers, request and response bodies (a form body is shown as a table), and the decoded claims of any token in the call.

The side rail holds four panels: **Stubs** (with hit counts and Delete all), **Stored data**, **Clock** and **Actions**.

## Playground

Seven sections, in this order. Each request section shows the call as curl, Go and Node, with the bearer token replaced by `$TOKEN`.

- **Get a token**: request a token with a grant and see the decoded result.
- **Log in (browser)**: runs a PKCE login through a popup. It steps through `/authorize`, the login page, the code and the token, and uses `/ui/callback.html` as the redirect. Allow popups for the page.
- **Device login**: starts a device flow and polls until you approve it on `/activate`.
- **MFA**: walks through associate, challenge and the `mfa-otp` grant. The OTP is `123456`.
- **Decode a JWT**: verifies the signature against the mock's JWKS and explains each claim. A token the mock did not sign is reported as such, with the reason.
- **Token exchange**: swaps a subject token for a mock token.
- **Mock settings**: cards for Permissions, MFA, Global claims, ID token claims, Claim mappings, Authorize errors, Failing endpoints, Clock, Signing key and Namespaces. The ID token claims, [Failing endpoints](/auth0-mock/guides/failures/) and Signing key cards are there from release 0.237.0.

The Playground remembers only the last section you opened, never tokens or secrets.

Each result also shows copyable snippets. Only the `Authorization` header is replaced with `$TOKEN`; tokens in request bodies (`subject_token`, `mfa_token`, `refresh_token`) are shown as they were sent.

Browser login and signature checks use WebCrypto, which browsers offer only on a secure context: https or `localhost`. On plain http from another host, browser login shows an error and Decode reports "Signature not checked".

## API reference

The API reference tab loads [Scalar](https://github.com/scalar/scalar) from jsDelivr, so it needs internet access. If it can't load, the tab shows links to `/openapi.json` and `/openapi.yaml` and a **Try again** button. The rest of the UI never calls the internet. `/docs` redirects to this tab (`/ui/#/api`).

## Namespaces

The namespace picker appears in the header only when namespaces are enabled (`NAMESPACE_MAX` above 0). It sets the `X-Auth0-Mock-Namespace` header on the UI's own `fetch` calls, so Live, the side rail and the Playground all work on that namespace's state. A browser navigation can't carry a header, so browser login and the `/activate` link use the `/ns/<id>` path prefix instead. See [Parallel tests](/auth0-mock/guides/parallel-tests/). **All** is offered on Live only, to watch every namespace's traffic at once.

## Privacy and access

`/ui/` and `/admin0` are unauthenticated. By default the mock refuses to listen on anything but loopback, so only your machine can reach them. Setting `ADMIN_ALLOW_REMOTE=true` lifts that check; do it only on a network you trust, such as a container's private network.

The traffic log keeps a recorded copy of each request with sensitive data masked:

- `Authorization`, `Cookie` and `Set-Cookie` header values, and any header value that carries a sensitive field name, show as `[REDACTED]`.
- The values of `client_secret`, `password`, `client_assertion`, `otp`, `binding_code` and `recovery_code` are masked in query strings, form bodies and JSON bodies.
- A body the mock can't parse safely, such as a malformed form that names one of those fields, is withheld whole.
- Request and response bodies are cut at 16 KiB.

Response bodies are otherwise kept as sent, so a token the mock issues shows in full in the log.

## Limits

- `TRAFFIC_LOG_SIZE` (default `1000`) caps the log; the oldest entries are evicted, and `<= 0` turns recording off. Live displays at most the newest 500 rows. See the [configuration reference](/auth0-mock/reference/configuration/).
- Each open Live tab holds a long-lived event stream to the mock. Browsers allow about 6 open connections per origin over HTTP/1.1, so many UI tabs on one mock stall. Use fewer tabs, or open the mock over HTTPS, which uses HTTP/2.
