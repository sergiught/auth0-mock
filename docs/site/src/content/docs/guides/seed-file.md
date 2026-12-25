---
title: Seed file
description: Start the mock with the same stubs, claims and permissions every time, and save a running mock's state as a seed file.
sidebar:
  order: 2
---

From release 0.234.0 the mock can load its starting state from a file. Without it, you register the same stubs by hand every time the compose stack starts. With it, the stubs are there when the container is healthy, and `POST /admin0/reset` puts them back after each test.

## Mount a seed file

Put the file in its own folder and mount the folder, not the file:

```yaml
# docker-compose.yaml
services:
  auth0-mock:
    image: ghcr.io/sergiught/auth0-mock:latest
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:8443:8443"
    environment:
      ADMIN_ALLOW_REMOTE: "true"
      SEED_FILE: /seed/seed.yaml
    volumes:
      - ./seed:/seed:ro
```

Mounting the folder matters. On Linux, a single-file bind mount keeps pointing at the original file, and most editors save by writing a new file and renaming it over the old one, so the container never sees the change.

Then write `seed/seed.yaml`:

```yaml
expectations:
  - method: GET
    path: /api/v2/users/auth0|seed
    response:
      status: 200
      body:
        user_id: auth0|seed
        email: seed@example.test
claims:
  tier: gold
id_token_claims:
  "https://app/roles": ["user"]
user_claims:
  admin@example.com:
    id_token:
      "https://app/roles": ["admin"]
    access_token:
      "https://app/tier": gold
permissions:
  "https://api.example.test/":
    - read:things
mfa_required: false
mfa_users:
  alice:
    required: true
    authenticators:
      - type: otp
      - type: oob
        oob_channel: sms
```

Start the stack and list the stubs:

```bash
docker compose up -d
curl -s http://localhost:8080/admin0/expectations
```

## File format

The file is YAML. JSON works too, because JSON is valid YAML. All keys are optional.

| Key | Content |
|---|---|
| `expectations` | A list. Each item is the body you would send to `POST /admin0/expectations` (see [Stubbing](/auth0-mock/guides/stubbing/)) |
| `claims` | Custom claims, as for `PUT /admin0/claims` |
| `id_token_claims` | From release 0.237.0. Claims of every ID token, as for [`PUT /admin0/claims/id-token`](/auth0-mock/guides/tokens-and-claims/#put-a-claim-in-the-id-token) |
| `user_claims` | From release 0.237.0. A map of user to `{id_token, access_token}`. See [Give one user their own claims](/auth0-mock/guides/tokens-and-claims/#give-one-user-their-own-claims). Quote a phone-number key, as for `mfa_users` |
| `claim_mappings` | Request-parameter to claim-name map, as for `PUT /admin0/claims/mappings` |
| `permissions` | Audience mapped to a list of permissions |
| `management` | Data for the [stored Management API](/auth0-mock/guides/stored-data/). A map from a path without `/api/v2/`, such as `roles` or `organizations/org_1/invitations`, to a list of objects (collections) or one object (settings paths such as `tenants/settings`) |
| `mfa_required` | `true` or `false` |
| `mfa_users` | A map of user to `{required, authenticators}`. See [Per-user MFA](/auth0-mock/guides/mfa/#per-user-mfa). Quote a phone-number key, as in `"+15551234567":`, because unquoted YAML reads it as a number and drops the leading `+`. Generated authenticator IDs change on every reset and in every new namespace, so set an explicit `id` on an authenticator when a test needs a stable one. Authenticators sharing a `group` were enrolled together, so activating one activates all of them; exports keep it |

The mock is strict about the file:

- An unknown key is an error, and keys are case-sensitive (`Expectations` is unknown). Inside an expectation, `id` and `hits` are the only extra keys allowed, so an export with `detail=true` still loads.
- An error in an expectation names the item, for example `expectations[2]: ...`.
- Two expectations with the same method, path and request matcher are an error.
- A date or timestamp written without quotes, such as `2026-11-07`, stays exactly as you wrote it.

If the file is bad at startup, the mock refuses to start. It prints `fatal: seed file <path>: ...` and exits with code 1. Check `docker compose logs auth0-mock`.

A stub can use placeholders such as `{{uuid}}` and `{{now}}` when you set `template: true` (from release 0.234.0). See [Dynamic responses](/auth0-mock/guides/stubbing/#dynamic-responses).

```yaml
expectations:
  - method: POST
    path: /api/v2/users
    response:
      status: 201
      template: true
      body:
        user_id: "auth0|{{uuid}}"
        email: "{{body.email}}"
        created_at: "{{now}}"
```

An export keeps the template as written, so it loads back the same way.

## Stored Management data

The `management` key starts the [store](/auth0-mock/guides/stored-data/) with objects:

```yaml
management:
  roles:
    - id: rol_editor
      name: editor
  users:
    - user_id: "auth0|seeded"
      email: seeded@example.com
      connection: Username-Password-Authentication
  tenants/settings:
    friendly_name: Test tenant
  relations:
    users/auth0|seeded/roles:
      - rol_editor
```

- Links between objects go under `management.relations`. Each key is the owning path with the ids filled in, and the value is what that path's POST takes: `users/<id>/roles` a list of role ids, `roles/<id>/permissions` and `users/<id>/permissions` a list of `{resource_server_identifier, permission_name}`, `organizations/<id>/members` a list of user ids, `organizations/<id>/members/<user_id>/roles` a list of role ids, and `organizations/<id>/enabled_connections` and `organizations/<id>/clients` a list of objects holding `connection_id` or `client_id`. Write `%` and `/` inside an id as `%25` and `%2F`. Both ends of a link must be in the seed. The API of a permission need not be. The one older key, `organizations/<id>/connections` at the top level of `management`, still loads, but the connection it names must now be seeded too, or the load fails. Any other relation key at the top level is an error.
- A seeded client is a stored client, so `/oauth/token` checks its secret. Without a `client_secret` it gets a random one: give it a `client_secret` you know, or set `token_endpoint_auth_method: none` for SPA, native and PKCE apps. See [Clients](/auth0-mock/guides/stored-data/#clients).
- Loading is all-or-nothing. One bad entry and nothing from `management` is loaded.
- Seeded objects keep the `id`, `created_at` and `updated_at` you give them.
- A key Auth0 does not declare for that object is an error, as is a path that is not stored. A nested collection needs its parent in the same seed.
- Fields that are required to create an object but never returned when you read it, such as a user's `connection`, may be left out.
- With `MGMT_STORE` off, the mock logs `seed file has management data but MGMT_STORE is off; ignoring it` and carries on.
- `POST /admin0/reset` re-applies the seed. With `keep_seed=false` the store ends empty. Export writes a `management` key only when the store is not empty, and never includes passwords. Links are written under `management.relations`, and keys are sorted.

## Reset

`POST /admin0/reset` wipes the mock and then applies the seed again. Stubs you registered during a test are gone and the seeded ones are back.

To wipe everything, the seed included, add `keep_seed=false`:

```bash
curl -X POST "http://localhost:8080/admin0/reset?keep_seed=false"
```

A value that is not `true` or `false` gets a 400, as does a repeated parameter or a malformed query string. Without `SEED_FILE`, `keep_seed` changes nothing.

## Edits are picked up

The mock checks the file about once a second and reloads once the new content has settled, which takes two checks, so about two seconds. When the content changes, it resets to the new file. Stubs registered at runtime are dropped by that reset.

- If an edit leaves the file broken, the mock keeps its current state and logs one ERROR line.
- If the file is deleted, the mock keeps its current state and logs one WARN line.

Fix the file or put it back and the next check loads it.

## Save the current state as a seed file

Set up the mock by hand or with your tests, then export it:

```bash
curl -s "http://localhost:8080/admin0/export?format=yaml" > seed/seed.yaml.new
mv seed/seed.yaml.new seed/seed.yaml
```

The mock watches `seed/seed.yaml`, and writing it in place can be read half-written, so write a new file and move it over.

| Query | Values | Effect |
|---|---|---|
| `format` | `json` (default), `yaml` | `yaml` returns `application/yaml` |
| `detail` | `true`, `false` (default) | `true` adds `id` and `hits` to each expectation |

Any other value gets a 400, as does a repeated parameter or a malformed query string. Empty sections are left out and keys are sorted. Exporting, loading and exporting again gives the same bytes. Numbers keep the exact text you wrote, as values and as keys, so `1.0` stays `1.0`; a number written in a YAML-only form such as `0x1F` comes back as plain decimal (`31`).

Reading the export does not change the mock, so you can call it at any point.
