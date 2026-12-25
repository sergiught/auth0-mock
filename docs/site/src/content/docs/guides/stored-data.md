---
title: Stored data
description: A fake Auth0 Management API that keeps what you create (MGMT_STORE).
sidebar:
  order: 1
---

By default the Management API answers only what you stub. With `MGMT_STORE=true` the mock also remembers what your code creates. A role you POST can be read, listed, updated and deleted, with no stubs registered.

## Turn it on

```yaml
environment:
  MGMT_STORE: "true"
```

It is off by default, and nothing changes until you set it.

## What is stored

Most Management API collections are stored: lists such as `/api/v2/roles` and `/api/v2/users`, single items such as `/api/v2/roles/{id}`, collections under another object such as `/api/v2/organizations/{id}/invitations`, and settings objects such as `/api/v2/tenants/settings`.

Some paths stay stub-only. Examples are branding phone providers, `/api/v2/organizations/{id}/client-grants`, `/api/v2/sessions/{id}` and `/api/v2/refresh-tokens/{id}`. The full list, path by path, is in the [classification file](https://github.com/sergiught/auth0-mock/blob/main/internal/mgmtstore/testdata/classification.golden). A path marked `stub` there behaves as before.

A nested collection needs its parent. Creating an invitation under an organization that does not exist gets a 404, as in Auth0.

## Main types

Users, roles, organizations, clients, connections, resource servers, client grants and organization invitations follow Auth0's own ids, defaults and error wording.

| Type | Path | Id | Defaults |
|---|---|---|---|
| User | `/users` | `<provider>\|` plus 24 hex characters | `email_verified` false, `blocked` false, `logins_count` 0; `name`, `nickname`, `picture` and `identities` built from the email and connection |
| Role | `/roles` | `rol_` plus 16 letters and digits | `description` is `""` |
| Organization | `/organizations` | `org_` plus 16 letters and digits | `display_name` is the `name` |
| Client | `/clients` | 32 letters and digits | random 64-character `client_secret`, `callbacks` `[]`, `is_first_party` true, `token_endpoint_auth_method` `client_secret_post`, the four default `grant_types` |
| Connection | `/connections` | `con_` plus 16 letters and digits | `enabled_clients` `[]`, `options` `{}`, `is_domain_connection` false, `realms` is `[name]` |
| Resource server | `/resource-servers` | 24 hex characters | `signing_alg` `RS256`, `token_lifetime` 86400, `token_lifetime_for_web` 7200, `scopes` `[]`, `allow_offline_access` false, `skip_consent_for_verifiable_first_party_clients` false |
| Client grant | `/client-grants` | `cgr_` plus 16 letters and digits | `scope` `[]` |
| Invitation | `/organizations/{id}/invitations` | `uinv_` plus 16 letters and digits | `ticket_id`, `invitation_url`, `created_at` and `expires_at` (604800 seconds unless you set `ttl_sec`) |

A user's `<provider>` is the `strategy` of the stored connection it was created in, or `auth0` when that connection is not stored. A `user_id` you send without a `|` gets the same prefix. The user's `connection` is required.

### Unique values

A clash gets `409 Conflict`. The `message` is:

| Clash | `message` | `errorCode` |
|---|---|---|
| User `email`, or `username`, in one connection (case and surrounding space ignored) | `The user already exists.` | `auth0_idp_error` |
| Role `name` | `Role name already exists` | none |
| Organization `name` | `An organization with this name already exists.` | none |
| Connection `name` | `A connection with the same name already exists` | none |
| Resource server `identifier` | `A resource server with the same identifier already exists.` | none |
| Client grant `client_id` and `audience` | `A client grant for this client and audience already exists` | none |

The same email in two different connections is fine.

### Not found

A missing object gets `404 Not Found` with these messages (and `errorCode` where one is listed):

| Type | `message` | `errorCode` |
|---|---|---|
| User | `The user does not exist.` | `inexistent_user` |
| Role | `The role does not exist.` | none |
| Organization | `No organization found by that id or name` | none |
| Client | `The client does not exist` | `inexistent_client` |
| Connection | `The connection does not exist` | `inexistent_connection` |
| Resource server | `The resource server does not exist` | `inexistent_resource_server` |
| Client grant | `The grant does not exist.` | `inexistent_client_grant` |
| Invitation | `The invitation does not exist.` | `inexistent_invitation` |

### Passwords

A user's `password` is write-only. The mock keeps it, but no response, export or journal entry ever carries it.

### Metadata

A PATCH to a user merges `user_metadata` and `app_metadata` one level deep, and a PATCH to an organization does the same for `metadata`. A `null` inside removes that entry. Any other field is replaced, and a `null` removes it.

### Resource server routes

The item routes of resource servers take the `identifier` (URL-encoded) as well as the `id`. If one value matches an id and another object's identifier, the id wins.

## Relations

Links between objects are stored too. Each path below lists, adds or removes links.

| Path | Links |
|---|---|
| `/users/{id}/roles`, `/roles/{id}/users` | users and roles |
| `/roles/{id}/permissions` | roles and permissions |
| `/users/{id}/permissions` | users and permissions |
| `/organizations/{id}/members`, `/users/{id}/organizations` | organizations and members |
| `/organizations/{id}/members/{user_id}/roles`, `/organizations/{id}/roles/{role_id}/members` | roles a member holds in one organization |
| `/organizations/{id}/connections`, `/organizations/{id}/enabled_connections` | connections enabled for an organization |
| `/organizations/{id}/clients` | clients of an organization |

- The two organization connection paths are one shared set. A connection added through one shows on the other.
- `GET /users/{id}/permissions` also returns `sources` for each permission: `DIRECT`, or `ROLE` with the role's `source_id` and `source_name`.
- Adding a link that already exists is accepted, and the existing link is kept.
- Adding an organization connection or client that is already linked answers 201 but keeps the stored fields and ignores the new body: the first write's fields stay, so change them with PATCH.
- Member roles belong to one organization, so a user can hold different roles in different organizations. Assigning roles to an organization member does not check that the user is a member.
- A permission is a pair of `resource_server_identifier` and `permission_name`. The API does not have to be stored: a permission naming an unstored API is accepted, unlike in Auth0. When the API is stored, the response also carries its `resource_server_name` and the scope's `description`.

### Integrity

- Adding a link to an object that is not stored gets that type's 404, from the table above. A request that adds several links adds all of them or none.
- Deleting an object drops every link that points at it. Deleting an organization drops its member roles, and removing a member drops that member's roles in the organization.
- Deleting a user also ends that user's logins and tokens in the same namespace: its sessions, codes, refresh tokens, device codes and `mfa_token`s stop working. Creating the user again with the same `user_id` does not bring them back; the user has to log in again. Once a stored user is deleted, its email and username are refused on its connection with `403` `invalid_grant` `Wrong email or password.` on the token grants, and with the same error shown on the login page and `/activate`, until a user with that name is stored again or the store is reset. Names the store never held still log in as before.
- A login into a stored organization (`organization=` as its id or name) gets the stored `org_id` and `org_name`. A stored user who is not a member is refused with `access_denied` (`the user is not a member of the organization`; that wording is the mock's own and has not been checked against Auth0). The same holds for a token-exchange whose subject is a stored user. A refused code, device code or refresh token is left unspent, so it works again once the user is unblocked or re-added. Eligibility is read from the store by user id at the moment of the exchange, so a token or grant issued before the user existed is refused once that user is blocked. A login name that is not a stored user is not membership-checked.

## Logins

With the store on, a login that names a stored user uses that user. A login that names nobody stored behaves as it does with the store off: any password works, `sub` is the name you typed, and nothing is checked. The exception is a deleted user: its name is refused until a user with that name is stored again (see [Integrity](#integrity)). A [social login](#social-logins) differs too: it creates the user.

### Finding the user

The login name matches a stored user's `email` or `username`, ignoring case and surrounding space, on one connection.

| Login | Connection |
|---|---|
| `password-realm` grant | the `realm` |
| `password` grant, the login page, the sign-up page and the device `/activate` step | `Username-Password-Authentication` |
| [Social login](/auth0-mock/guides/login-flows/#social-login) page, by `email` only | the `connection` |

A user created through the API or the seed file needs that `connection` (the Management API sets it for you).

### What a stored user changes

- **Password.** If the user has a `password`, the login must send exactly that. If not, any password works.
- **`sub`.** The tokens carry the stored `user_id`, even when the user has no password. The MFA lookup tries the `user_id` first, then the login name as sent, then the user's `email` and `username` ignoring case and surrounding space. So a per-user MFA setting applies whichever of those names the user logs in with.
- **Profile.** The ID token and `/userinfo` take `email`, `email_verified`, `name`, `nickname`, `picture` and `updated_at` from the stored user. From release 0.237.0, in strict mode they [follow the scope](/auth0-mock/guides/other-grants/#scopes-in-strict-mode). Claims you set still apply on top. [Global claims and claim mappings](/auth0-mock/guides/login-flows/) change the access token, and so what `/userinfo` returns for it. From release 0.237.0, [ID token claims](/auth0-mock/guides/tokens-and-claims/#put-a-claim-in-the-id-token) change the ID token and `/userinfo`, and [one user's claims](/auth0-mock/guides/tokens-and-claims/#give-one-user-their-own-claims) can change all three.
- **Counters.** Each successful login adds one to `logins_count` and sets `last_login` to the mock's clock and `last_ip` to the caller's address.
- **`permissions`.** The claim replaces the list you set with [`/admin0/permissions`](/auth0-mock/reference/whats-mocked/) for that audience. It holds the user's direct permissions plus the permissions of the user's roles for that audience. When the login names a stored organization, it also holds the permissions of the user's roles in that organization. An empty list leaves the claim out. Roles themselves never go in a token.
- **Where it applies.** Only the login page, the sign-up page, the [social login](#social-logins) page, `/activate` and the password grants log in a stored user. An `/authorize` request that skips the page (`login_hint` or the default subject) never resolves one, and a `login_hint` or typed name that merely equals a `user_id` is not a stored login.
- **Refresh.** A refreshed token is built the same way, so it follows later changes to the user's roles. Deleting the user or blocking them ends refreshing, and also silent re-login (`prompt=none` or a live login session on `/authorize` and `/activate`), the code exchange and the device-code poll.

### Refusals

| Case | Password grants | Login page and `/activate` |
|---|---|---|
| Wrong password | `403` `invalid_grant`, `Wrong email or password.` | `200`, the form again with `Wrong email or password.` |
| Blocked user | `401` `unauthorized`, `user is blocked` | `200`, the form again with `user is blocked` |

A stored password never appears in a token, a log, the journal or the page.

### Signup

`POST /dbconnections/signup` on a database connection the store holds, or on `Username-Password-Authentication`, creates a stored user and answers `200` with `{_id, email, email_verified}` (plus `username`, `given_name`, `family_name`, `name`, `nickname` and `picture` when you send them). `_id` is the `user_id` without its `auth0|` prefix. The user can log in straight away. An email or username that is already taken, an empty `password` or `email`, a body that is not valid JSON, a body with a wrongly typed field or data after the JSON value, or a user the store rejects for any other reason gets `400` `invalid_signup` with `Invalid sign up` (the same body each time, so signup does not reveal which emails exist). A full store gets `429` `too_many_requests`, in the same `{name, code, description, statusCode}` shape. On any other connection, and with the store off, signup answers the canned `201`.

With `LOGIN_PAGE=true`, the [sign-up page](/auth0-mock/guides/login-flows/#sign-up) creates a user too, on `Username-Password-Authentication`, with `email_verified` false, and logs it in. If that connection already has the email, the page shows "The user already exists." A new user is not a member of any organization. So a sign-up with a stored `organization` creates the user, then returns `access_denied` to your app (see [Integrity](#integrity)).

### Password reset

With `LOGIN_PAGE=true`, the [password reset pages](/auth0-mock/guides/login-flows/#reset-a-password) change a stored user's password, from release 0.236.0. The user is found by email or username on `Username-Password-Authentication`. A user without a password gets one. The user must exist when the link is requested.

- The next login needs the new password.
- The user's login sessions end. Refresh tokens and access tokens keep working.
- A blocked user stays blocked.
- Deleting the user cancels their reset link.

A test can also ask the Management API for a link. This needs both `LOGIN_PAGE=true` and `MGMT_STORE=true`. `$TOKEN` is a Management API token with `create:user_tickets` (a plain `client_credentials` token has it):

```bash
curl -s -X POST http://localhost:8080/api/v2/tickets/password-change \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"user_id":"auth0|alice","mark_email_as_verified":true}'
```

The answer is `201`:

```json
{"ticket":"https://localhost:8443/u/reset-verify?ticket=<id>"}
```

The link starts with `ISSUER_URL`, by default `https://localhost:8443/`. If your browser reaches the mock at another address, set `ISSUER_URL` to that address. With `ISSUER_URL=auto`, the link starts with the address the ticket request was sent to, so it opens in a browser that uses the same address. Opening the link shows the "Change Your Password" page.

- Send `user_id`, or `connection_id` with `email` for a stored database connection. Send a JSON body; a form body is refused.
- `ttl_sec` sets how long the link works; the default is 5 days (432000 seconds).
- `mark_email_as_verified` sets the user's `email_verified` to true when the link is used.
- `result_url` is accepted and ignored.
- A stub for this path still wins, with or without `override`.

| Case | Answer |
|---|---|
| No stored user matches | `404` `User not found.` |
| `user_id` sent, and the stored one does not start with `auth0\|` | `400` `The user's main connection does not support this operation.` |
| A well-formed `connection_id` that is not stored | `400` `The connection with id <id> does not exist.` |
| The connection is not a database connection | `400` `The user's main connection does not support this operation.` |
| The user has no email address | `400` `The user does not have an email address.` |
| `user_id` together with `connection_id` or `email` | `400` `Payload validation error: 'user_id' cannot be combined with 'connection_id' or 'email'.` |
| Neither `user_id` nor both `connection_id` and `email` | `400` `Payload validation error: 'user_id', or 'connection_id' and 'email', is required.` |

Without both settings the mock makes no link: the path answers from your stubs, or `404`.

### Social logins

With `LOGIN_PAGE=true`, a login on the [social login](/auth0-mock/guides/login-flows/#social-login) page uses a stored user on that connection, found by email, ignoring case and surrounding space. So a user you created on that connection yourself keeps its `user_id` and profile. A `password` on it is not asked for.

- **First login.** When there is no such user, the login creates one, with `email_verified` true and `<strategy>|<21 digits>` as `user_id`. The entry in `identities` has `isSocial` true for a social strategy, such as `google-oauth2`, and false for a company one, such as `samlp`.
- **Blocked user.** Your app gets `error=unauthorized` with `user is blocked`.
- **Deleted user.** The next social login creates the user again. A deleted database user stays refused.
- **Same email on a database connection.** That is a separate user. MFA settings kept under the email apply to both. Settings kept under a `user_id` apply to that user only.
- **Organizations.** A new user is not a member of any. So a first login with a stored `organization` creates the user, then returns `access_denied` to your app (see [Integrity](#integrity)).

The login page also gets a button for each stored social or company connection, see [Social login](/auth0-mock/guides/login-flows/#social-login).

### Organizations

See the last bullet of [Integrity](#integrity) for a login into a stored organization.

## Clients

Once a client is stored, `/oauth/token` needs its `client_secret` on every grant, sent in the body or as HTTP Basic credentials.

- A wrong or missing secret gets `401` `access_denied` with `Unauthorized`.
- A client with `token_endpoint_auth_method: none` (SPA, native or device-flow logins) needs no secret. New clients default to `client_secret_post`, so set `none` yourself for public clients.
- This includes clients from a [seed file](/auth0-mock/guides/seed-file/). A seeded client without a `client_secret` gets a random one, so give it a `client_secret` you know, or set `token_endpoint_auth_method: none` for SPA, native and PKCE apps.
- A client stored with an empty `client_secret` (for example `"client_secret": ""` in a seed file) is refused on every request, whatever secret is sent, unless its `token_endpoint_auth_method` is `none`.
- A refresh token, `mfa_token` or authorization code belongs to the client it was issued to. Redeeming it checks that client's secret too, even when the request names another client or none, and a refused request leaves the token or code unspent.
- A deleted client is refused until it is stored again or the store is reset.
- `POST /api/v2/clients/{id}/rotate-secret` sets a new 64-character secret and answers `200` with the client; the old secret stops working, and an unknown client gets `404`.
- Client ids the store never held, such as `demo`, still work with any secret.

## Ids, timestamps and paging

- A new object gets a random 24-character hexadecimal id, padded with zeros if the schema needs a longer one.
- `created_at` and `updated_at` are set when the Auth0 schema has them, and `updated_at` moves on every update.
- Lists support `page`, `per_page` and `include_totals`. Lists that Auth0 pages by checkpoint support `from` and `take`; the cursor is a plain number.
- Fields that Auth0 always returns, but that you never wrote, get a minimal placeholder. You may see empty strings or zero values for fields you never set.
- On a settings path, a PATCH that sets a field to `null` removes it.

## Which answer wins

For a call to `/api/v2`, the mock tries these in order:

1. Request validation, as always.
2. A stub registered with `"override": true`.
3. The store.
4. Your normal stubs.

So once the store is on, an ordinary stub on a stored path no longer answers. To force an error or a fixed answer, add `override` to the stub:

```bash
curl -X POST http://localhost:8080/admin0/expectations \
  -H 'Content-Type: application/json' \
  -d '{"method":"GET","path":"/api/v2/roles","override":true,
       "response":{"status":429,"body":{"statusCode":429,"error":"Too Many Requests","message":"slow down"}}}'
```

In the Go SDK, use `.Override()` on the builder. Delete the stub and the store answers again. `override` is ignored when the store is off. The journal marks calls the store answered with the outcome `stored`.

From release 0.237.0, the mock tells you when the store answered a call that one of your stubs also matched. It logs a warning, and the call's [journal](/auth0-mock/reference/whats-mocked/) entry lists the stub under `nearMisses` with `override` as the missing field. The Web UI shows the call as "Stub skipped".

## Terraform

The `auth0` Terraform provider can manage the stored types against the mock. Start the mock with `MGMT_STORE=true`:

```bash
mkdir -p tls
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 \
  -e ADMIN_ALLOW_REMOTE=true -e MGMT_STORE=true \
  -e TLS_CACHE_DIR=/data/tls -v "$PWD/tls:/data/tls" --user "$(id -u):$(id -g)" \
  ghcr.io/sergiught/auth0-mock:latest
```

In another terminal, put this in `main.tf`. The provider block stays empty because its settings come from the environment, the version constraint accepts any later 1.x release, and the role is something for the apply to create:

```hcl
terraform {
  required_providers {
    auth0 = {
      source  = "auth0/auth0"
      version = "~> 1.62"
    }
  }
}

provider "auth0" {}

resource "auth0_role" "editor" {
  name        = "editor"
  description = "Can edit items"
}
```

Then run:

```bash
# Init first: SSL_CERT_FILE replaces the trust store, so the provider download would fail with it set.
env -u SSL_CERT_FILE terraform init

export AUTH0_DOMAIN="localhost:8443"
export AUTH0_CLIENT_ID="mock-client-id"
export AUTH0_CLIENT_SECRET="mock-client-secret"
export SSL_CERT_FILE="$PWD/tls/tls.crt"   # written by the mock on first start

terraform apply
terraform plan
```

The provider talks HTTPS, so it has to trust the mock's certificate: see [HTTPS / TLS](/auth0-mock/guides/https-tls/). The provider is a Go binary, and on macOS Go ignores `SSL_CERT_FILE`; trust the certificate in the keychain instead, as [Trusting the self-signed cert](/auth0-mock/guides/https-tls/#trusting-the-self-signed-cert) describes. The apply creates the role in the store, and the plan that follows comes back empty, because the provider reads back what it wrote. CI checks this on every change to the store. The working example (resource servers, clients, grants, connections, roles, users, organizations and their links) is in [`examples/terraform`](https://github.com/sergiught/auth0-mock/tree/main/examples/terraform).

## Reset, seed and export

- Each [namespace](/auth0-mock/guides/parallel-tests/) has its own store. Two namespaces never see each other's objects.
- `POST /admin0/reset` re-applies the [seed file](/auth0-mock/guides/seed-file/) if there is one, and empties the store otherwise. With `keep_seed=false` the store ends empty.
- `GET /admin0/export` writes the stored data under a `management` key, only when there is some. Keys are sorted, and passwords are never included.

## Limit

Each stored collection holds at most 10000 objects. Past that, a create gets `429` with `mock store limit reached: 10000 objects in <path>`.

## Search

`GET /api/v2/users` takes the `q` search language. The other lists take `fields`, `sort` and a few filters.

### The q language

`q` applies only to `/users`, and it matches against the stored user. `search_engine` other than `v3` is ignored, and so is `connection`, which Auth0 documents for v1 only.

| Construct | Example |
|---|---|
| Exact value, ignoring case | `email:"ann@acme.com"` or `name:ann` |
| Wildcard at the start, the end, or both | `email:*@acme.com`, `name:an*`, `name:*nn*` |
| Range, inclusive `[ ]` or exclusive `{ }`, with `*` for an open end | `logins_count:[5 TO *]`, `created_at:{2024-01-01 TO 2025-01-01}` |
| Field exists | `_exists_:phone_number` |
| Nested and metadata fields, with dots | `app_metadata.plan:gold` |
| `AND`, `OR`, `NOT` and brackets | `(email:*@acme.com OR email:*@other.org) AND NOT blocked:true` |
| `-` in front of a clause is NOT | `-email_verified:false` |
| A bare term matches any top-level string field exactly | `ann@acme.com` |

Rules:

- Matching ignores case. A plain numeric term (`logins_count:10`) matches a stored number by value, so `10`, `10.0` and `1e1` all match; strings and wildcard terms match by text. A wildcard may start a value on any field.
- `NOT` binds first, then `AND` (written, or just a space between clauses), then `OR`.
- An array field matches when any element matches.
- In a range, numbers compare as numbers (a numeric string counts as a number), and `YYYY-MM-DD` or RFC 3339 values compare as dates. A range only matches values of a type its bounds can compare with: a numeric bound skips non-numeric strings and booleans, a date bound skips anything that is not a valid date string, and a string bound skips non-strings. Inside quotes everything is literal (`]`, `}`, `*`, `?`, `TO`, `&&`), and a quote has no escape, so `\"` inside a quoted value returns `unbalanced quote`. Range bounds may be quoted, spaces included (`["2026-01-01" TO "2026-12-31"]`, `["A B" TO "C D"]`). Numeric bounds are exact within 64 characters and an exponent of 400. Bounds follow the same unsupported-syntax rules as other values, so `[1 TO 2~]` is rejected.
- A date-only range bound (`2024-12-31`) stands for the whole day. `[* TO 2024-12-31]` includes anything on that day, `{2024-12-31 TO *}` excludes all of it, `[2024-12-01 TO *]` starts at midnight and `{* TO 2024-12-31}` stops before midnight. A bound with a time (RFC 3339) is exact.
- A bare term must not contain `*`.
- Nesting is capped at 100 levels, counting brackets and `NOT` or `-` chains.
- Auth0 is stricter than the mock in two places. It rejects a leading `*` with fewer than 3 characters after it (`name:*ab`), and it allows neither wildcards nor ranges on `user_metadata`. The mock accepts both, so a test can pass here and fail against Auth0.
- A space between terms means `AND` in the mock. Auth0 does not document this.
- `GET /users-by-email` ignores case in the mock. go-auth0 documents the lookup as case-sensitive, and Auth0 hides the difference by storing emails in lowercase.

### Unsupported syntax

Anything else gets `400 Bad Request` with `errorCode` `invalid_query_string` and this message, where `<what>` is one of the values below:

```json
{"statusCode":400,"error":"Bad Request","message":"query syntax not supported by auth0-mock: fuzzy match (~)","errorCode":"invalid_query_string"}
```

| `<what>` | Cause |
|---|---|
| `regular expression` | a value written `/.../` |
| `fuzzy match (~)` | a value with `~` |
| `boost (^)` | a value with `^` |
| `single-character wildcard (?)` | a value with `?` |
| `wildcard inside a term` | `*` in the middle of a value, as in `name:a*b` |
| `wildcard in a bare term` | `*` in a term with no field |
| `malformed range` | a range that is not `[a TO b]` |
| `field grouping` | a field followed by `(`, as in `name:("a" OR "b")` |
| `symbolic operator (&&, ||, !)` | `&&` or `||` anywhere outside quotes, or a clause starting with `!` (a `!` inside a value is a literal) |
| `required operator (+)` | a clause starting with `+`, as in `+email:jo*` (a `+` inside a value, as in `email:a+b@x.com`, is fine) |
| `escape character (\)` | a `\` in an unquoted value |
| `nesting too deep` | more than 100 levels of brackets or `NOT` and `-` |
| `unbalanced bracket`, `unbalanced quote` | a missing `)`, `]`, `}` or `"`, or one of `( ) [ ] { }` inside a value, as in `name:ann]` |
| `empty field name`, `empty value`, `empty expression` | `:x`, `name:`, a `q` of only spaces, or a query that ends after an operator (`a AND`, `a OR`, a bare `NOT` or `-`) |
| `operator without operand` | `AND` or `OR` where a clause should start, as in `AND a` or `a AND OR b`, or an operator right before `)`, as in `(a OR)` |
| `number out of range` | a number in a term or range bound that is longer than 64 characters or has an exponent beyond 400, as in `logins_count:[1e-100000 TO *]` (a stored number past those limits never matches a numeric bound) |
| `wildcard in a field name` | a `*` in a field name or in an `_exists_` operand, as in `na*me:ann` (field names also get the escape, `?`, `~`, `^` and bracket checks) |

### fields, sort and filters

- `fields` with `include_fields` keeps (or, with `include_fields=false`, drops) the named top-level keys. It runs after the Auth0 schema projection.
- `sort=field:1` or `sort=field:-1` orders a list. Numbers, dates and strings compare by type, and strings ignore case. Objects without the field come last. With no `sort`, lists stay in creation order. A bad value gets `400` with `errorCode` `invalid_query_string` and the message `sort: expected field:1 or field:-1`.
- `include_totals=true` reports `total` as the number of matching objects, not of all stored ones.
- Filters: `name_filter` on `/roles` (a case-insensitive substring of the name), `strategy` and `name` on `/connections`, `app_type` and `is_first_party` on `/clients`. `app_type` takes a comma-separated list, and an object matching any of them is returned.
- A filter or `q` that Auth0 declares on a list but the store does not implement, such as `q` on `/clients`, is ignored, with a debug log line naming the parameter.

### Lookups

- `GET /api/v2/users-by-email?email=ann@acme.com` returns a list of the users with that email, in creation order, and `[]` when none match. Case is ignored.
- `GET /api/v2/organizations/name/{name}` returns the organization with that name, ignoring case. A miss gets the organization `404` from the table above.
