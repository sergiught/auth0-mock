---
title: Installation
description: Install and run auth0-mock from a release, from source, with go install, in a live-reload loop or in Docker.
sidebar:
  order: 1
---

## Who is this for?

Anyone whose service talks to Auth0 in tests or local dev:

- **CI pipelines:** deterministic Auth0 responses without burning rate limit on a real tenant.
- **Local dev loops:** you don't want to share an Auth0 tenant or wait on its latency.
- **Integration test suites:** for Auth0 SPA / native / API SDKs (auth0-react, auth0-js, auth0-spa-js, auth0-android, auth0-swift, auth0-react-native, etc.).
- **Resilience tests:** for code paths that hit `/api/v2/users`, `/api/v2/clients`, `/api/v2/roles`, etc.
- **Service-to-service:** flows using `client_credentials`, with realistic scopes and `permissions` claim shapes.

It is not for: production traffic, replacing your IdP, or anything that needs a real RBAC engine.

## From a release (recommended)

[//]: # (x-release-please-start-version)

```bash
# latest stable
curl -fsSL https://raw.githubusercontent.com/sergiught/auth0-mock/main/install.sh | bash

# pinned version
curl -fsSL https://raw.githubusercontent.com/sergiught/auth0-mock/main/install.sh | bash -s v0.237.0

# install to a user-writable dir (no sudo)
BIN_DIR="$HOME/.local/bin" bash <(curl -fsSL https://raw.githubusercontent.com/sergiught/auth0-mock/main/install.sh)
```

[//]: # (x-release-please-end)

The script downloads the goreleaser-built archive, verifies its sha256 against
the release's `checksums.txt`, and installs the binary as `auth0-mock`. Source
is at [`install.sh`](https://github.com/sergiught/auth0-mock/blob/main/install.sh) — review before piping to bash if that bothers you.

## From source

```bash
make build && ./bin/auth0-mock
```

## Via `go install`

```bash
go install github.com/sergiught/auth0-mock/cmd/api@latest
$(go env GOPATH)/bin/api -version    # installs as `api`, not `auth0-mock`
```

`install.sh` and `make build` are still the recommended paths because they
stamp the binary with `version` / `commit` / `date` (visible via
`auth0-mock -version`) and install it as `auth0-mock`. `go install` is here
for Go developers who'd rather rebuild from source every time and don't
mind the cmd-package naming.

## Live-reload dev loop (`air`)

Sub-second rebuild on every save under `cmd/` or `internal/`, no docker, no bind-mounts, no flakiness:

```bash
make watch     # installs air into ./bin on first run
```

## Docker

To start the mock from your tests or CI, see [Testcontainers and CI](/auth0-mock/guides/testcontainers-and-ci/).

```bash
docker compose up -d --build
docker compose logs -f auth0-mock
```

> In Docker the mock listens on `0.0.0.0`, so it needs `ADMIN_ALLOW_REMOTE=true` to start. `.env.example` sets it for the compose stack; add `-e ADMIN_ALLOW_REMOTE=true` to `docker run`, and add it to an existing `.env`.

`docker compose` builds from the local dev `Dockerfile` (Go toolchain + source) for fast `--build` iteration. The release pipeline uses a separate slim `Dockerfile.release` (binary-only, fed by goreleaser) — `ghcr.io/sergiught/auth0-mock:X.Y.Z` and `docker.io/sergiught/auth0-mock:X.Y.Z` are what hits Docker Hub.

Before you move to a newer tag, read the [upgrade notes](/auth0-mock/reference/upgrading/).

Once it runs, open `http://localhost:8080/` to watch requests in the [Web UI](/auth0-mock/guides/web-ui/).

## Next

- [First request](/auth0-mock/getting-started/first-request/): mint a token and call a stub with curl
- Your language's quickstart: [Node.js](/auth0-mock/quickstarts/node/), [Python](/auth0-mock/quickstarts/python/) or [Go](/auth0-mock/quickstarts/go/)
- [Stored data](/auth0-mock/guides/stored-data/): let the mock remember what you create
