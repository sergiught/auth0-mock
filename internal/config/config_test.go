package config

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_Defaults(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8080", spec.HTTPAddress)
	assert.Equal(t, "127.0.0.1:8443", spec.HTTPSAddress)
	assert.Equal(t, "https://localhost:8443/", spec.IssuerURL)
	assert.Equal(t, "https://localhost:8443/api/v2/", spec.DefaultAudience)
	assert.True(t, spec.SpecValidationStrict)
	assert.True(t, spec.BearerRequireScopes)
	assert.Equal(t, []string{"localhost", "127.0.0.1", "::1"}, spec.TLS.Hostnames)
	assert.Empty(t, spec.CORSAllowedOrigins)
}

func TestLoad_OverridesFromEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTP_ADDR", ":9000")
	t.Setenv("ADMIN_ALLOW_REMOTE", "true")
	t.Setenv("SPEC_VALIDATION_STRICT", "false")
	t.Setenv("TLS_CACHE_DIR", "/tmp/tls")
	t.Setenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,https://*.example.com")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, ":9000", spec.HTTPAddress)
	assert.True(t, spec.AdminAllowRemote)
	assert.False(t, spec.SpecValidationStrict)
	assert.Equal(t, "/tmp/tls", spec.TLS.CacheDir)
	assert.Equal(t, []string{"http://localhost:3000", "https://*.example.com"}, spec.CORSAllowedOrigins)
}

func TestLoad_RejectsBothListenersOff(t *testing.T) {
	clearEnv(t)
	t.Setenv("HTTP_ADDR", "off")
	t.Setenv("HTTPS_ADDR", "off")
	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP_ADDR and HTTPS_ADDR are both disabled")
}

func TestValidate_RejectsBothListenersEmptyProgrammatically(t *testing.T) {
	// Load() can't reach this case because caarlos0/env replaces an empty
	// string with envDefault — but programmatically-constructed specs
	// (tests, embeds) can, so Validate still guards the shape.
	spec := &Specification{HTTPAddress: "", HTTPSAddress: ""}
	err := spec.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "both disabled")
}

func TestValidate_OneListenerOffIsFine(t *testing.T) {
	// HTTPS-only.
	spec := &Specification{HTTPAddress: "off", HTTPSAddress: "127.0.0.1:8443"}
	require.NoError(t, spec.Validate())
	// HTTP-only.
	spec = &Specification{HTTPAddress: "127.0.0.1:8080", HTTPSAddress: "off"}
	require.NoError(t, spec.Validate())
}

func TestLoad_BadValueNamesTheVariable(t *testing.T) {
	tests := []struct{ name, value, want string }{
		{"LOGIN_PAGE", "yes", `LOGIN_PAGE must be true or false, got "yes"`},
		{"TOKEN_LEEWAY", "5", `TOKEN_LEEWAY must be a duration such as 30s or 5m, got "5"`},
		{"NAMESPACE_MAX", "many", `NAMESPACE_MAX must be a whole number, got "many"`},
		{"NAMESPACE_MAX", "3000000000", `NAMESPACE_MAX must be a whole number, got "3000000000": value out of range`},
		{"MAX_REQUEST_BODY_BYTES", "9223372036854775808", `MAX_REQUEST_BODY_BYTES must be a whole number, got "9223372036854775808": value out of range`},
		{"HTTP_ADDR", "8080", `HTTP_ADDR must be "off" or a host:port address such as 127.0.0.1:8080, got "8080": address 8080: missing port in address`},
		{"HTTPS_ADDR", "https://localhost:8443", `HTTPS_ADDR must be "off" or a host:port address such as 127.0.0.1:8443, got "https://localhost:8443": address https://localhost:8443: too many colons in address`},
		{"HTTP_ADDR", "127.0.0.1:99999", `HTTP_ADDR must be "off" or a host:port address such as 127.0.0.1:8080, got "127.0.0.1:99999": address 99999: invalid port`},
	}
	for _, tt := range tests {
		t.Run(tt.name+"="+tt.value, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(tt.name, tt.value)
			_, err := Load()
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestLoad_ReportsEveryBadValue(t *testing.T) {
	clearEnv(t)
	t.Setenv("LOGIN_PAGE", "yes")
	t.Setenv("TOKEN_LEEWAY", "5")
	_, err := Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LOGIN_PAGE must be")
	assert.Contains(t, err.Error(), "TOKEN_LEEWAY must be")
}

func TestNameVariables_KeepsOtherErrors(t *testing.T) {
	boom := errors.New("boom")
	assert.EqualError(t, nameVariables(boom), "env parse: boom")

	unknown := env.ParseError{Name: "NoSuchField", Err: errors.New("bang")}
	err := nameVariables(env.AggregateError{Errors: []error{boom, unknown}})
	assert.EqualError(t, err, "boom\n"+unknown.Error())
}

func TestLoad_IssuerURL(t *testing.T) {
	for _, ok := range []string{"auto", "http://localhost:8080/", "https://tenant.example.com", "https://localhost:8443/tenant/"} {
		t.Run(ok, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("ISSUER_URL", ok)
			spec, err := Load()
			require.NoError(t, err)
			assert.Equal(t, ok, spec.IssuerURL)
		})
	}
	for _, bad := range []string{"localhost:8080", "localhost", "AUTO", "http://", "http:///path", "ftp://localhost/", "http://localhost:8080/?x=1", "http://localhost:8080/#x", " http://localhost:8080/"} {
		t.Run(bad, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("ISSUER_URL", bad)
			_, err := Load()
			assert.EqualError(t, err, `ISSUER_URL must be "auto" or a full http:// or https:// address without "?" or "#", such as http://localhost:8080/, got "`+bad+`"`)
		})
	}
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"HTTP_ADDR", "HTTPS_ADDR", "TLS_CERT_FILE", "TLS_KEY_FILE",
		"TLS_CACHE_DIR", "TLS_HOSTNAMES", "SIGNING_KEY_FILE", "ISSUER_URL",
		"DEFAULT_AUDIENCE", "ACCESS_TOKEN_TTL", "ID_TOKEN_TTL", "SESSION_TTL", "REFRESH_TOKEN_TTL", "TOKEN_LEEWAY", "ADMIN_ALLOW_REMOTE", "LOG_LEVEL",
		"SPEC_VALIDATION_STRICT", "READ_HEADER_TIMEOUT", "SHUTDOWN_TIMEOUT",
		"EVENTS_REPLAY_BUFFER", "EVENTS_RECONNECT_HINT", "REQUEST_JOURNAL_SIZE",
		"CORS_ALLOWED_ORIGINS", "SEED_FILE", "NAMESPACE_MAX", "LOGIN_PAGE",
	} {
		_ = os.Unsetenv(k)
	}
}

func TestLoad_EventsReplayBuffer_DefaultsTo100(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 100, spec.EventsReplayBuffer)
}

func TestLoad_EventsReplayBuffer_HonoursOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("EVENTS_REPLAY_BUFFER", "500")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 500, spec.EventsReplayBuffer)
}

func TestLoad_EventsReconnectHint_DefaultsTo3s(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 3*time.Second, spec.EventsReconnectHint)
}

func TestLoad_EventsReconnectHint_HonoursOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("EVENTS_RECONNECT_HINT", "10s")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 10*time.Second, spec.EventsReconnectHint)
}

func TestLoad_RequestJournalSize_DefaultsTo1000(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 1000, spec.RequestJournalSize)
}

func TestLoad_RequestJournalSize_HonoursOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("REQUEST_JOURNAL_SIZE", "25")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 25, spec.RequestJournalSize)
}

func TestLoad_SeedFile(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Empty(t, spec.SeedFile)

	t.Setenv("SEED_FILE", "/x.yaml")
	spec, err = Load()
	require.NoError(t, err)
	assert.Equal(t, "/x.yaml", spec.SeedFile)
}

func TestLoad_BlankDefaultAudience(t *testing.T) {
	clearEnv(t)
	t.Setenv("DEFAULT_AUDIENCE", "")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, "", spec.DefaultAudience)

	t.Setenv("DEFAULT_AUDIENCE", "  ")
	spec, err = Load()
	require.NoError(t, err)
	assert.Equal(t, "", spec.DefaultAudience)

	require.NoError(t, os.Unsetenv("DEFAULT_AUDIENCE"))
	spec, err = Load()
	require.NoError(t, err)
	assert.Equal(t, "https://localhost:8443/api/v2/", spec.DefaultAudience)
}

func TestLoad_TokenLeeway_DefaultsToZero(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, time.Duration(0), spec.TokenLeeway)
}

func TestLoad_TokenLeeway_HonoursOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("TOKEN_LEEWAY", "60s")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 60*time.Second, spec.TokenLeeway)
}

func TestValidate_RejectsNegativeTokenLeeway(t *testing.T) {
	err := (&Specification{HTTPAddress: "127.0.0.1:8080", HTTPSAddress: "off", TokenLeeway: -time.Second}).Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TOKEN_LEEWAY must not be negative")
}

func TestLoad_LoginTTLs_DefaultToNever(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Zero(t, spec.SessionTTL)
	assert.Zero(t, spec.RefreshTokenTTL)
}

func TestLoad_LoginTTLs_HonourOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("SESSION_TTL", "72h")
	t.Setenv("REFRESH_TOKEN_TTL", "720h")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 72*time.Hour, spec.SessionTTL)
	assert.Equal(t, 720*time.Hour, spec.RefreshTokenTTL)
}

func TestValidate_RejectsNegativeLoginTTLs(t *testing.T) {
	err := (&Specification{HTTPAddress: "127.0.0.1:8080", HTTPSAddress: "off", SessionTTL: -time.Second}).Validate()
	require.EqualError(t, err, "SESSION_TTL must not be negative, got -1s")
	err = (&Specification{HTTPAddress: "127.0.0.1:8080", HTTPSAddress: "off", RefreshTokenTTL: -time.Second}).Validate()
	require.EqualError(t, err, "REFRESH_TOKEN_TTL must not be negative, got -1s")
}

func TestIsRemoteAddr(t *testing.T) {
	tests := map[string]bool{
		":8080":                   true,
		"0.0.0.0:8080":            true,
		"[::]:8443":               true,
		"192.168.1.5:8080":        true,
		"myhost:8080":             true,
		"example.com:443":         true,
		"127.0.0.1:8080":          false,
		"127.0.0.2:8080":          false,
		"[::1]:8080":              false,
		"localhost:8080":          false,
		"LOCALHOST:8080":          false,
		"not-an-address":          false,
		"[::1%lo0]:8080":          false,
		"[fe80::1%eth0]:8080":     true,
		"[::ffff:127.0.0.1]:8080": false,
	}
	for addr, want := range tests {
		t.Run(addr, func(t *testing.T) {
			assert.Equal(t, want, isRemoteAddr(addr))
		})
	}
}

func TestRemoteListeners(t *testing.T) {
	spec := &Specification{HTTPAddress: "0.0.0.0:8080", HTTPSAddress: "off"}
	assert.Equal(t, []string{"HTTP_ADDR=0.0.0.0:8080"}, spec.RemoteListeners())

	spec = &Specification{HTTPAddress: "0.0.0.0:8080", HTTPSAddress: "0.0.0.0:8443"}
	assert.Equal(t, []string{"HTTP_ADDR=0.0.0.0:8080", "HTTPS_ADDR=0.0.0.0:8443"}, spec.RemoteListeners())

	spec = &Specification{HTTPAddress: "127.0.0.1:8080", HTTPSAddress: "[::1]:8443"}
	assert.Empty(t, spec.RemoteListeners())
}

func TestValidate_RejectsRemoteListenerWithoutFlag(t *testing.T) {
	err := (&Specification{HTTPAddress: "0.0.0.0:8080", HTTPSAddress: "0.0.0.0:8443"}).Validate()
	assert.EqualError(t, err, "HTTP_ADDR=0.0.0.0:8080 and HTTPS_ADDR=0.0.0.0:8443 can be reached from other machines, but /admin0 is unauthenticated and can mint tokens; bind to 127.0.0.1, or set ADMIN_ALLOW_REMOTE=true to accept the risk (Docker needs this)")
}

func TestValidate_RemoteListenerAllowedWithFlag(t *testing.T) {
	spec := &Specification{HTTPAddress: "0.0.0.0:8080", HTTPSAddress: "0.0.0.0:8443", AdminAllowRemote: true}
	assert.NoError(t, spec.Validate())
}

func TestValidate_OneRemoteListenerStillRejected(t *testing.T) {
	err := (&Specification{HTTPAddress: "off", HTTPSAddress: ":8443"}).Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTPS_ADDR=:8443")
}

func TestLoad_AdminAllowRemote_DefaultsToFalse(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.False(t, spec.AdminAllowRemote)
}

func TestLoad_TokenEndpointStrict_DefaultsToFalse(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.False(t, spec.TokenEndpointStrict)
}

func TestLoad_TokenEndpointStrict_FromEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("TOKEN_ENDPOINT_STRICT", "true")
	spec, err := Load()
	require.NoError(t, err)
	assert.True(t, spec.TokenEndpointStrict)
}

func TestLoad_LoginPage_DefaultsToFalse(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.False(t, spec.LoginPage)
}

func TestLoad_LoginPage_FromEnv(t *testing.T) {
	clearEnv(t)
	t.Setenv("LOGIN_PAGE", "true")
	spec, err := Load()
	require.NoError(t, err)
	assert.True(t, spec.LoginPage)
}

func TestLoad_NamespaceMax(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 256, spec.NamespaceMax)

	t.Setenv("NAMESPACE_MAX", "-1")
	_, err = Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NAMESPACE_MAX")
}

func TestLoad_TrafficLogSize_DefaultsTo1000(t *testing.T) {
	clearEnv(t)
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 1000, spec.TrafficLogSize)
}

func TestLoad_TrafficLogSize_HonoursOverride(t *testing.T) {
	clearEnv(t)
	t.Setenv("TRAFFIC_LOG_SIZE", "25")
	spec, err := Load()
	require.NoError(t, err)
	assert.Equal(t, 25, spec.TrafficLogSize)
}
