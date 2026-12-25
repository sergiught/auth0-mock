package main

// usage is what -h prints. TestUsage_ListsEverySetting checks the names and
// defaults against config.Specification.
const usage = `auth0-mock is a mock of the Auth0 HTTP API for tests and local development.

Usage:
  auth0-mock             start the mock; it runs until you stop it with Ctrl+C
  auth0-mock -version    print the version
  auth0-mock -h          print this help

There are no other flags or commands. Settings are environment variables:
  LOGIN_PAGE=true HTTP_ADDR=127.0.0.1:9090 auth0-mock

Listeners and TLS:
  HTTP_ADDR                    HTTP address, or "off" (default 127.0.0.1:8080)
  HTTPS_ADDR                   HTTPS address, or "off" (default 127.0.0.1:8443)
  ADMIN_ALLOW_REMOTE           accept an address other machines can reach, such as 0.0.0.0:8080; /admin0 has no login (default false)
  TLS_CERT_FILE                certificate to serve; needs TLS_KEY_FILE too (default: generate one)
  TLS_KEY_FILE                 private key of TLS_CERT_FILE
  TLS_CACHE_DIR                folder that keeps the generated certificate between restarts
  TLS_HOSTNAMES                names in the generated certificate (default localhost,127.0.0.1,::1)

Tokens:
  ISSUER_URL                   the iss claim: a full http:// or https:// address, or "auto" for the address of each request (default https://localhost:8443/)
  DEFAULT_AUDIENCE             audience when a request names none; blank for no default (default https://localhost:8443/api/v2/)
  ACCESS_TOKEN_TTL             lifetime of access tokens (default 24h)
  ID_TOKEN_TTL                 lifetime of ID tokens (default 24h)
  SESSION_TTL                  how long a login session lasts; 0s means it never expires (default 0s)
  REFRESH_TOKEN_TTL            how long a refresh token works; a refresh does not extend it, 0s means it never expires (default 0s)
  TOKEN_LEEWAY                 clock difference allowed when a token is checked (default 0s)
  SIGNING_KEY_FILE             RSA key in PEM format, so tokens survive a restart (default: a new key each start)

Features:
  MGMT_STORE                   remember what is created through the Management API, so it needs no stubs (default false)
  LOGIN_PAGE                   show a login page on /authorize instead of logging in at once (default false)
  SEED_FILE                    YAML or JSON file of stubs, claims, permissions and stored data to load at start

Checks and allow-lists:
  TOKEN_ENDPOINT_STRICT        refuse bad codes and refresh tokens, and follow scopes, as Auth0 does (default false)
  BEARER_REQUIRE_SCOPES        Management API calls need a scope the endpoint lists (default true)
  BEARER_REQUIRE_AUDIENCE      audience that Management API tokens must have (default: any)
  SPEC_VALIDATION_STRICT       fail a Management API answer that does not match the API spec (default true)
  LOGOUT_ALLOWED_URLS          comma-separated addresses that logout may redirect to (default: any)
  AUTHORIZE_ALLOWED_CALLBACKS  comma-separated addresses that /authorize may redirect to (default: any)
  CORS_ALLOWED_ORIGINS         comma-separated browser origins that may call the mock (default: any)

Logs and limits:
  LOG_LEVEL                    trace, debug, info, warn or error (default info)
  DEBUG                        log every request and response in full (default false)
  REQUEST_JOURNAL_SIZE         calls kept for /admin0/journal; 0 turns it off (default 1000)
  TRAFFIC_LOG_SIZE             requests kept for /admin0/traffic; 0 turns it off (default 1000)
  NAMESPACE_MAX                most namespaces at once; 0 turns them off (default 256)
  MAX_REQUEST_BODY_BYTES       largest request body; 0 for no limit (default 1048576)
  EVENTS_REPLAY_BUFFER         events kept so a stream can resume; 0 turns it off (default 100)
  EVENTS_RECONNECT_HINT        delay event stream clients are told to wait before they reconnect (default 3s)
  READ_HEADER_TIMEOUT          time to read the headers of a request (default 5s)
  WRITE_TIMEOUT                time to write an answer (default 30s)
  IDLE_TIMEOUT                 time an unused connection stays open (default 120s)
  SHUTDOWN_TIMEOUT             time open requests get to finish on shutdown (default 5s)

While the mock runs, control it over HTTP:
  GET  /readyz                      200 when the mock is ready
  POST /admin0/expectations         stub a Management API answer
  GET  /admin0/journal/unmatched    Management API calls that no stub matched
  POST /admin0/reset                go back to the state at start

Docs:          https://sergiu.dev/auth0-mock/
For AI agents: https://sergiu.dev/auth0-mock/llms.txt
`
