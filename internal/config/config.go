// Package config loads runtime settings from environment variables.
package config

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/tlscert"
)

// Specification holds all runtime settings.
type Specification struct {
	HTTPAddress     string         `env:"HTTP_ADDR" envDefault:"127.0.0.1:8080"`
	HTTPSAddress    string         `env:"HTTPS_ADDR" envDefault:"127.0.0.1:8443"`
	TLS             tlscert.Config // Nested: env tags live on tlscert.Config itself.
	SigningKeyFile  string         `env:"SIGNING_KEY_FILE"`
	IssuerURL       string         `env:"ISSUER_URL" envDefault:"https://localhost:8443/"`
	DefaultAudience string         `env:"DEFAULT_AUDIENCE" envDefault:"https://localhost:8443/api/v2/"` // Blank: no default audience.
	AccessTokenTTL  time.Duration  `env:"ACCESS_TOKEN_TTL" envDefault:"24h"`
	IDTokenTTL      time.Duration  `env:"ID_TOKEN_TTL" envDefault:"24h"`
	// SessionTTL and RefreshTokenTTL count from the login and from the first
	// refresh token; using either does not extend it. Zero means never.
	SessionTTL      time.Duration `env:"SESSION_TTL" envDefault:"0s"`
	RefreshTokenTTL time.Duration `env:"REFRESH_TOKEN_TTL" envDefault:"0s"`
	// AdminAllowRemote lets the mock listen on an address other machines can
	// reach. Off by default because /admin0 is unauthenticated.
	AdminAllowRemote bool `env:"ADMIN_ALLOW_REMOTE" envDefault:"false"`
	// TokenLeeway is the clock skew tolerated on exp/nbf/iat checks.
	TokenLeeway time.Duration `env:"TOKEN_LEEWAY" envDefault:"0s"`
	LogLevel    string        `env:"LOG_LEVEL" envDefault:"info"`
	// Debug turns on the request/response dump middleware. Off by default;
	// enables full method/path/query/headers/body logging for every
	// request + response at INFO level. Authorization + Cookie headers are
	// redacted; bodies are truncated at 8 KiB. Local-dev only — adds an
	// allocation and a synchronous log write per request.
	Debug                bool          `env:"DEBUG" envDefault:"false"`
	SpecValidationStrict bool          `env:"SPEC_VALIDATION_STRICT" envDefault:"true"`
	ReadHeaderTimeout    time.Duration `env:"READ_HEADER_TIMEOUT" envDefault:"5s"`
	WriteTimeout         time.Duration `env:"WRITE_TIMEOUT" envDefault:"30s"`
	IdleTimeout          time.Duration `env:"IDLE_TIMEOUT" envDefault:"120s"`
	MaxRequestBodyBytes  int64         `env:"MAX_REQUEST_BODY_BYTES" envDefault:"1048576"` // 1 MiB.
	ShutdownTimeout      time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"5s"`

	// EventsReplayBuffer caps the SSE replay ring buffer at GET /events.
	// Reconnecting subscribers can resume from Last-Event-ID, ?from, or
	// ?from_timestamp up to this many events back. <= 0 disables replay
	// (the endpoint still works; resume params become no-ops).
	EventsReplayBuffer int `env:"EVENTS_REPLAY_BUFFER" envDefault:"100"`

	// NamespaceMax caps live namespaces (isolated copies of all state selected
	// by X-Auth0-Mock-Namespace or /ns/<id>/). 0 turns namespaces off.
	NamespaceMax int `env:"NAMESPACE_MAX" envDefault:"256"`

	// RequestJournalSize caps the in-memory journal of /api/v2 calls served
	// at GET /admin0/journal. <= 0 disables recording (the endpoints then
	// return an empty list; the no_match 404 hint is unaffected).
	RequestJournalSize int `env:"REQUEST_JOURNAL_SIZE" envDefault:"1000"`

	// TrafficLogSize caps the in-memory log of every request the mock
	// serves, read at GET /admin0/traffic. <= 0 disables recording and
	// installs no middleware.
	TrafficLogSize int `env:"TRAFFIC_LOG_SIZE" envDefault:"1000"`

	// SeedFile is the path of a YAML or JSON file of expectations, claims,
	// claim mappings, permissions and the MFA flag. It is loaded at startup,
	// re-applied by POST /admin0/reset and reloaded when it changes. Empty
	// disables seeding.
	SeedFile string `env:"SEED_FILE"`

	// EventsReconnectHint is the SSE `retry:` reconnect-delay hint sent to
	// GET /events subscribers on connect (Auth0's Events API sends one
	// too). 0 omits the hint, so clients fall back to their built-in
	// default (EventSource ≈ 3s).
	EventsReconnectHint time.Duration `env:"EVENTS_RECONNECT_HINT" envDefault:"3s"`

	// LogoutAllowedURLs is the comma-separated allow-list of absolute
	// URLs that /v2/logout (returnTo) and /oidc/logout
	// (post_logout_redirect_uri) will redirect to. Relative URLs are
	// always allowed (they can't escape the mock's origin). Mirrors
	// Auth0's "Allowed Logout URLs" tenant setting.
	LogoutAllowedURLs []string `env:"LOGOUT_ALLOWED_URLS" envSeparator:","`

	// AuthorizeAllowedCallbacks is the comma-separated allow-list of
	// absolute redirect_uri values that /authorize will 302 to. Same
	// threat model as LogoutAllowedURLs but on the higher-value endpoint:
	// /authorize carries `code` / `access_token` in the URL, so an
	// unvalidated redirect_uri leaks them to attacker-controlled hosts.
	// Mirrors Auth0's per-application "Allowed Callback URLs" setting.
	// Empty = no enforcement (the test-friendly default — clients can
	// register any callback).
	AuthorizeAllowedCallbacks []string `env:"AUTHORIZE_ALLOWED_CALLBACKS" envSeparator:","`

	// CORSAllowedOrigins is the comma-separated allow-list of browser
	// origins (scheme://host[:port]) that may call the mock cross-origin.
	// `*.` as the first host label (https://*.example.com) matches exactly
	// one subdomain level; `*` alone allows any origin. Mirrors Auth0's
	// per-application "Allowed Web Origins" / "Allowed Origins (CORS)"
	// settings. Empty = any origin is allowed (the test-friendly default).
	CORSAllowedOrigins []string `env:"CORS_ALLOWED_ORIGINS" envSeparator:","`

	// BearerRequireAudience opts the Mgmt-API bearer middleware into Auth0-
	// like strict audience binding. When non-empty, tokens whose `aud`
	// claim doesn't contain this value get a 401. Empty (default) keeps
	// the "echoed, not enforced" behaviour the README documents so test
	// suites can swap audiences freely.
	BearerRequireAudience string `env:"BEARER_REQUIRE_AUDIENCE"`

	// TokenEndpointStrict makes the authorization_code grant at /oauth/token
	// reject, with 403 invalid_grant, a code that is unknown, already used or
	// expired, or whose redirect_uri or client_id differ from the /authorize
	// request, as Auth0 does. It also drops refresh_token from grants whose
	// scope lacks offline_access, rotates refresh tokens on every use, and
	// answers 403 invalid_grant for a reused, revoked or unknown refresh token
	// or a different client_id; /oauth/revoke then ends the token's whole
	// chain. The ID token and /userinfo follow the scope. Off (default) keeps
	// the lenient behaviour where any code is accepted, refresh tokens are
	// always issued, old or unknown refresh tokens keep working and
	// /oauth/revoke is a no-op, so test suites can fabricate codes freely.
	TokenEndpointStrict bool `env:"TOKEN_ENDPOINT_STRICT"`

	// LoginPage makes /authorize send logged-out browsers to an Auth0-style
	// login form at /u/login instead of approving the login on the spot.
	// Submitting the form logs in as the typed email. Off (default) keeps
	// the instant auto-approve. When MFA is on for the user, the form and
	// /activate also ask for a second factor after the password. With
	// screen_hint=signup the form is a sign-up form at /u/signup. With a
	// social or enterprise connection, a page at /u/social stands in for the
	// provider. The login form's "Forgot password?" link leads to the password
	// reset pages.
	LoginPage bool `env:"LOGIN_PAGE"`

	// MgmtStore makes the Management API remember what is written to it:
	// supported operations are answered from an in-memory store instead of
	// stubs (a stub registered with override still wins). Off (default)
	// keeps the stub-only behaviour.
	MgmtStore bool `env:"MGMT_STORE"`

	// BearerRequireScopes makes the Mgmt-API bearer check enforce token
	// scopes as Auth0 does: a token carrying none of the scopes an
	// operation lists gets 403 insufficient_scope. On by default;
	// client_credentials tokens for the Management API audience get every
	// Management scope unless a narrower scope is requested or registered.
	BearerRequireScopes bool `env:"BEARER_REQUIRE_SCOPES" envDefault:"true"`
}

// Load populates a Specification from process environment and validates it.
// Errors out on impossible combinations like "both listeners disabled" so
// callers don't have to repeat the sanity checks (and so the process
// doesn't silently idle forever waiting for a signal that nothing's
// listening for).
func Load() (*Specification, error) {
	var spec Specification
	if err := env.Parse(&spec); err != nil {
		return nil, nameVariables(err)
	}
	// The env library swaps an empty value for envDefault; blank must mean
	// "no default audience", so user logins get opaque access tokens.
	if v, set := os.LookupEnv("DEFAULT_AUDIENCE"); set && strings.TrimSpace(v) == "" {
		spec.DefaultAudience = ""
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return &spec, nil
}

// nameVariables rewrites the env library's parse errors, which name the Go
// field, to name the environment variable, the value and what is accepted.
func nameVariables(err error) error {
	var all env.AggregateError
	if !errors.As(err, &all) {
		return fmt.Errorf("env parse: %w", err)
	}
	named := make([]error, len(all.Errors))
	for i, e := range all.Errors {
		named[i] = e
		var parse env.ParseError
		if !errors.As(e, &parse) {
			continue
		}
		field, ok := reflect.TypeFor[Specification]().FieldByName(parse.Name)
		if !ok {
			continue
		}
		want := "a whole number"
		switch {
		case field.Type == reflect.TypeFor[time.Duration]():
			want = "a duration such as 30s or 5m"
		case field.Type.Kind() == reflect.Bool:
			want = "true or false"
		}
		name := field.Tag.Get("env")
		named[i] = fmt.Errorf("%s must be %s, got %q", name, want, os.Getenv(name))
		// "9999999999999999999" is a whole number, so say why it is refused.
		if errors.Is(parse.Err, strconv.ErrRange) {
			named[i] = fmt.Errorf("%w: %w", named[i], strconv.ErrRange)
		}
	}
	return errors.Join(named...)
}

// Validate checks the loaded Specification for mutually-exclusive or
// nonsensical combinations. Run automatically by Load(); exported so
// callers building a Specification programmatically (tests, embeds)
// get the same sanity net.
func (s *Specification) Validate() error {
	// Both listeners off means the orchestrator launches with zero
	// servers and idles forever. Surface the misconfiguration up-front
	// instead of leaving the operator guessing why nothing's listening.
	if listenerOff(s.HTTPAddress) && listenerOff(s.HTTPSAddress) {
		return fmt.Errorf("HTTP_ADDR and HTTPS_ADDR are both disabled — at least one must be a bind address (use \"off\" on only one to run single-protocol)")
	}
	if err := checkListener("HTTP_ADDR", s.HTTPAddress, "127.0.0.1:8080"); err != nil {
		return err
	}
	if err := checkListener("HTTPS_ADDR", s.HTTPSAddress, "127.0.0.1:8443"); err != nil {
		return err
	}
	if s.IssuerURL != "" && !validIssuer(s.IssuerURL) {
		return fmt.Errorf(`ISSUER_URL must be "auto" or a full http:// or https:// address without "?" or "#", such as http://localhost:8080/, got %q`, s.IssuerURL)
	}
	if s.SessionTTL < 0 {
		return fmt.Errorf("SESSION_TTL must not be negative, got %s", s.SessionTTL)
	}
	if s.RefreshTokenTTL < 0 {
		return fmt.Errorf("REFRESH_TOKEN_TTL must not be negative, got %s", s.RefreshTokenTTL)
	}
	if s.TokenLeeway < 0 {
		return fmt.Errorf("TOKEN_LEEWAY must not be negative, got %s", s.TokenLeeway)
	}
	if s.NamespaceMax < 0 {
		return fmt.Errorf("NAMESPACE_MAX must not be negative, got %d", s.NamespaceMax)
	}
	if remote := s.RemoteListeners(); len(remote) > 0 && !s.AdminAllowRemote {
		return fmt.Errorf("%s can be reached from other machines, but /admin0 is unauthenticated and can mint tokens; bind to 127.0.0.1, or set ADMIN_ALLOW_REMOTE=true to accept the risk (Docker needs this)", strings.Join(remote, " and "))
	}
	return nil
}

// RemoteListeners returns the enabled listeners that other machines can
// reach, as NAME=value entries with HTTP first.
func (s *Specification) RemoteListeners() []string {
	var remote []string
	if !listenerOff(s.HTTPAddress) && isRemoteAddr(s.HTTPAddress) {
		remote = append(remote, "HTTP_ADDR="+s.HTTPAddress)
	}
	if !listenerOff(s.HTTPSAddress) && isRemoteAddr(s.HTTPSAddress) {
		remote = append(remote, "HTTPS_ADDR="+s.HTTPSAddress)
	}
	return remote
}

// isRemoteAddr reports whether a host:port listener address can be reached
// from other machines. No DNS lookup; an address that does not parse is not
// flagged (checkListener reports it).
func isRemoteAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return true
}

// checkListener reports a listener address that cannot be bound because it is
// not host:port or its port does not exist.
func checkListener(name, addr, example string) error {
	if listenerOff(addr) {
		return nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err == nil {
		_, err = net.DefaultResolver.LookupPort(context.Background(), "tcp", port)
	}
	if err != nil {
		return fmt.Errorf(`%s must be "off" or a host:port address such as %s, got %q: %w`, name, example, addr, err)
	}
	return nil
}

// validIssuer reports whether issuer is "auto" or an address the discovery
// document can append its endpoint paths to.
func validIssuer(issuer string) bool {
	if issuer == jwks.AutoIssuer {
		return true
	}
	u, err := url.Parse(issuer)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && !strings.ContainsAny(issuer, "?#")
}

// listenerOff returns true when an HTTP_ADDR / HTTPS_ADDR value means
// "do not bind." Matches the cmd/api/main.go check.
func listenerOff(addr string) bool {
	return addr == "" || addr == "off"
}
