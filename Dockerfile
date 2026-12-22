# syntax=docker/dockerfile:1.29
#
# Local-dev Dockerfile for auth0-mock — builds from source with the Go
# toolchain so `docker compose up --build` is fast on every source edit.
# For published images the release pipeline uses the slimmer
# `Dockerfile.release`, which is fed a pre-built binary by goreleaser.

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src

# Cache deps separately from source so a code-only change doesn't re-download.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/auth0-mock ./cmd/api

# --- runtime image -----------------------------------------------------------

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
LABEL org.opencontainers.image.title="auth0-mock"
LABEL org.opencontainers.image.description="Drop-in mock of Auth0's Authentication and Management APIs."
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/sergiught/auth0-mock"

# ca-certificates so outbound HTTPS (e.g. JWKS over TLS) verifies real CAs.
# wget so docker-compose / orchestrator healthchecks can hit /healthz without
# a separate probe binary (~250 KB extra).
RUN apk add --no-cache ca-certificates tini wget

# TLS_CACHE_DIR=/data/tls needs a directory that UID 65534 can write. A named
# volume mounted here copies this owner on first use; without it the volume
# is root-owned and the mock can't save its cert.
RUN mkdir -p /data/tls && chown 65534:65534 /data/tls

COPY --from=build /out/auth0-mock /usr/local/bin/auth0-mock

EXPOSE 8080 8443

# Bind on all interfaces inside the container so `docker run -p 8080:8080`
# can reach the listener. The binary defaults to 127.0.0.1 for local dev safety;
# this override re-enables the container use case without leaking that bind
# choice to bare-metal runs. The mock refuses a non-loopback bind unless
# ADMIN_ALLOW_REMOTE=true, so users must pass -e ADMIN_ALLOW_REMOTE=true.
ENV HTTP_ADDR=0.0.0.0:8080 \
    HTTPS_ADDR=0.0.0.0:8443

# Run as nobody (UID/GID 65534) — both 8080 and 8443 are unprivileged ports.
USER 65534:65534

# tini is PID 1 so SIGTERM is delivered cleanly to the binary, which then
# triggers our graceful shutdown path.
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/auth0-mock"]
