package router_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/namespace"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/router"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

const nsIssuer = "https://mock/"

func newNamespaceRouter(t *testing.T, limit int, seedFile string) http.Handler {
	t.Helper()
	return newNamespaceRouterWith(t, limit, seedFile, nil)
}

func newNamespaceRouterWith(t *testing.T, limit int, seedFile string, tweak func(*router.Deps)) http.Handler {
	t.Helper()
	openapiSpec, validator := testkit.Management(t)
	clk := clock.NewControlled()
	ks := testkit.KeySet(t, jwks.Config{
		Issuer: nsIssuer, AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
	})
	store := matches.NewStore()
	claimsStore := claims.NewStore()
	mappings := claims.NewMappingStore()
	perms := permissions.NewStore()
	mfaStore := mfa.NewStore(mfa.WithNow(clk.Now))
	var mgr *seed.Manager
	if seedFile != "" {
		var err error
		mgr, err = seed.NewManager(seedFile, validator, seed.Stores{
			Matches: store, Claims: claimsStore, ClaimMappings: mappings, Permissions: perms, MFA: mfaStore,
		}, zerolog.Nop())
		require.NoError(t, err)
	}
	deps := router.Deps{
		Log: zerolog.Nop(), Store: store, Claims: claimsStore, ClaimMappings: mappings,
		Permissions: perms, PKCE: pkce.NewStore(pkce.WithNow(clk.Now)), MFA: mfaStore,
		Keys: ks, Spec: openapiSpec, Validator: validator, Clock: clk,
		Issuer: nsIssuer, DefaultAudience: nsIssuer + "api/v2/",
		Journal: journal.New(10), EventsReplayBuffer: 10, Seed: mgr, NamespaceMax: limit,
		CORSAllowedOrigins: []string{"http://localhost:3000"},
	}
	if tweak != nil {
		tweak(&deps)
	}
	h, err := router.New(deps)
	require.NoError(t, err)
	return h
}

// nsDo sends a request to h; ns is "" (default), "a" (prefix) or "header:b".
func nsDo(t *testing.T, h http.Handler, method, path, ns, body string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	switch {
	case strings.HasPrefix(ns, "header:"):
	case ns != "":
		path = "/ns/" + ns + path
	}
	req := httptest.NewRequest(method, path, rdr)
	if strings.HasPrefix(ns, "header:") {
		req.Header.Set(namespace.Header, strings.TrimPrefix(ns, "header:"))
	}
	if strings.HasPrefix(body, "grant_type=") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func nsToken(t *testing.T, h http.Handler, ns string) string {
	t.Helper()
	rec := nsDo(t, h, http.MethodPost, "/oauth/token", ns,
		"grant_type=client_credentials&client_id=c&client_secret=s&audience="+nsIssuer+"api/v2/")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out.AccessToken
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	return m
}

func stub(t *testing.T, h http.Handler, ns, name string) {
	t.Helper()
	rec := nsDo(t, h, http.MethodPost, "/admin0/expectations", ns,
		`{"method":"GET","path":"/api/v2/users/1","response":{"status":200,"body":{"name":"`+name+`"}}}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

func getUser(t *testing.T, h http.Handler, ns string) *httptest.ResponseRecorder {
	t.Helper()
	return nsDo(t, h, http.MethodGet, "/api/v2/users/1", ns, "", "Authorization", "Bearer "+nsToken(t, h, ns))
}

func TestNamespaces_StubsIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	stub(t, h, "a", "alpha")
	stub(t, h, "header:b", "beta")

	assert.Contains(t, getUser(t, h, "a").Body.String(), "alpha")
	assert.Contains(t, getUser(t, h, "header:b").Body.String(), "beta")
	assert.Equal(t, http.StatusNotFound, getUser(t, h, "").Code)
}

func TestNamespaces_ResetIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	stub(t, h, "", "default")
	stub(t, h, "a", "alpha")

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "", "").Code)
	assert.Contains(t, getUser(t, h, "a").Body.String(), "alpha")
	assert.Equal(t, http.StatusNotFound, getUser(t, h, "").Code)

	stub(t, h, "", "default")
	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "a", "").Code)
	assert.Contains(t, getUser(t, h, "").Body.String(), "default")
	assert.Equal(t, http.StatusNotFound, getUser(t, h, "a").Code)
}

func TestNamespaces_SigningKeyIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	boot := jwksBody(t, h, "")

	rotate(t, h, "a", "")
	rotate(t, h, "header:b", "")
	assert.Len(t, jwksKids(t, h, "a"), 2)
	assert.Len(t, jwksKids(t, h, "header:b"), 2)
	assert.NotEqual(t, jwksKids(t, h, "a")[0], jwksKids(t, h, "header:b")[0])
	assert.Equal(t, boot, jwksBody(t, h, ""))

	rotate(t, h, "", "")
	rotated := jwksBody(t, h, "")
	assert.Equal(t, boot, jwksBody(t, h, "fresh"))

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "a", "").Code)
	assert.Equal(t, boot, jwksBody(t, h, "a"))
	assert.Equal(t, rotated, jwksBody(t, h, ""))
}

func TestNamespaces_ClockIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	rec := nsDo(t, h, http.MethodPut, "/admin0/clock", "a", `{"now":"2030-01-01T00:00:00Z"}`)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	iat := func(ns string) time.Time {
		return time.Unix(int64(jwtClaims(t, nsToken(t, h, ns))["iat"].(float64)), 0).UTC()
	}
	assert.Equal(t, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), iat("a"))
	assert.WithinDuration(t, time.Now(), iat(""), time.Minute)
	assert.WithinDuration(t, time.Now(), iat("header:b"), time.Minute)
}

func TestNamespaces_DeviceCodeIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	rec := nsDo(t, h, http.MethodPost, "/oauth/device/code", "a", "client_id=app", "Content-Type", "application/x-www-form-urlencoded")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var dev struct {
		DeviceCode      string `json:"device_code"`
		VerificationURI string `json:"verification_uri"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &dev))
	assert.Equal(t, "https://mock/ns/a/activate", dev.VerificationURI)

	poll := "grant_type=urn:ietf:params:oauth:grant-type:device_code&client_id=app&device_code=" + dev.DeviceCode
	other := nsDo(t, h, http.MethodPost, "/oauth/token", "b", poll)
	assert.Equal(t, http.StatusForbidden, other.Code, other.Body.String())
	assert.Contains(t, other.Body.String(), "invalid_grant")
	def := nsDo(t, h, http.MethodPost, "/oauth/token", "", poll)
	assert.Equal(t, http.StatusForbidden, def.Code, def.Body.String())
	assert.Contains(t, def.Body.String(), `"error":"invalid_grant"`)

	own := nsDo(t, h, http.MethodPost, "/oauth/token", "a", poll)
	require.Equal(t, http.StatusOK, own.Code, own.Body.String())
}

func TestNamespaces_PrefixIssuer(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	tok := nsToken(t, h, "a")
	assert.Equal(t, "https://mock/ns/a/", jwtClaims(t, tok)["iss"])

	stub(t, h, "a", "alpha")
	assert.Equal(t, http.StatusOK, getUser(t, h, "a").Code)

	rec := nsDo(t, h, http.MethodGet, "/.well-known/openid-configuration", "a", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "https://mock/ns/a/")
}

func TestNamespaces_SeedApplied(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("expectations:\n  - method: GET\n    path: /api/v2/users/1\n    response: {status: 200, body: {name: seeded}}\n"), 0o600))
	h := newNamespaceRouter(t, 3, path)

	assert.Contains(t, getUser(t, h, "a").Body.String(), "seeded")
	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset?keep_seed=false", "a", "").Code)
	assert.Equal(t, http.StatusNotFound, getUser(t, h, "a").Code)
	assert.Contains(t, getUser(t, h, "").Body.String(), "seeded")
}

func TestNamespaces_SeedApplied_PlainResetReseeds(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("expectations:\n  - method: GET\n    path: /api/v2/users/1\n    response: {status: 200, body: {name: seeded}}\n"), 0o600))
	h := newNamespaceRouter(t, 3, path)

	rec := nsDo(t, h, http.MethodPost, "/admin0/expectations", "a",
		`{"method":"GET","path":"/api/v2/users/2","response":{"status":200,"body":{"name":"extra"}}}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	tok := nsToken(t, h, "a")
	get := func(p string) *httptest.ResponseRecorder {
		return nsDo(t, h, http.MethodGet, p, "a", "", "Authorization", "Bearer "+tok)
	}
	require.Equal(t, http.StatusOK, get("/api/v2/users/2").Code)

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "a", "").Code)
	assert.Contains(t, get("/api/v2/users/1").Body.String(), "seeded")
	assert.Equal(t, http.StatusNotFound, get("/api/v2/users/2").Code)
}

func TestNamespaces_JournalIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	tokA, tokD := nsToken(t, h, "a"), nsToken(t, h, "")
	nsDo(t, h, http.MethodGet, "/api/v2/users/in-a", "a", "", "Authorization", "Bearer "+tokA)
	nsDo(t, h, http.MethodGet, "/api/v2/users/in-default", "", "", "Authorization", "Bearer "+tokD)

	inA := nsDo(t, h, http.MethodGet, "/admin0/journal", "a", "").Body.String()
	inDef := nsDo(t, h, http.MethodGet, "/admin0/journal", "", "").Body.String()
	assert.Contains(t, inA, "in-a")
	assert.NotContains(t, inA, "in-default")
	assert.Contains(t, inDef, "in-default")
	assert.NotContains(t, inDef, "in-a")
}

func TestNamespaces_AuthorizeErrorsIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	rec := nsDo(t, h, http.MethodPost, "/admin0/authorize-errors", "a",
		`{"match":{"client_id":"abc"},"error":"access_denied"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	const q = "/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"
	inA := nsDo(t, h, http.MethodGet, q, "a", "")
	assert.Contains(t, inA.Header().Get("Location"), "error=access_denied")
	for _, ns := range []string{"", "header:b"} {
		assert.NotContains(t, nsDo(t, h, http.MethodGet, q, ns, "").Header().Get("Location"), "access_denied", ns)
	}
}

func TestNamespaces_DeleteClosesEvents(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 3, "")
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tok := nsToken(t, h, "a")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/ns/a/api/v2/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, resp.Body)
	}()
	del, err := http.NewRequestWithContext(ctx, http.MethodDelete, srv.URL+"/admin0/namespaces/a", nil)
	require.NoError(t, err)
	dr, err := http.DefaultClient.Do(del)
	require.NoError(t, err)
	_ = dr.Body.Close()
	require.Equal(t, http.StatusNoContent, dr.StatusCode)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("event stream did not end after namespace delete")
	}
}

func TestNamespaces_Disabled(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 0, "")
	assert.Equal(t, http.StatusNotFound, nsDo(t, h, http.MethodPost, "/oauth/token", "a",
		"grant_type=client_credentials&client_id=c&client_secret=s").Code)

	stub(t, h, "", "default")
	assert.Contains(t, getUser(t, h, "header:b").Body.String(), "default")
}

func TestNamespaces_DispatcherErrorsGetMiddleware(t *testing.T) {
	h := newNamespaceRouter(t, 5, "")

	rec := nsDo(t, h, http.MethodGet, "/oauth/token", "header:bad id!", "",
		"Origin", "http://localhost:3000")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "http://localhost:3000", rec.Header().Get("Access-Control-Allow-Origin"))
	assert.NotEmpty(t, rec.Header().Get("X-Request-Id"))
}

func TestNamespaces_LifecyclePreflight(t *testing.T) {
	h := newNamespaceRouter(t, 5, "")

	rec := nsDo(t, h, http.MethodOptions, "/admin0/namespaces/a", "", "",
		"Origin", "http://localhost:3000", "Access-Control-Request-Method", "DELETE")
	assert.NotEqual(t, http.StatusMethodNotAllowed, rec.Code)
	assert.Equal(t, "http://localhost:3000", rec.Header().Get("Access-Control-Allow-Origin"))
	assert.Contains(t, rec.Header().Get("Access-Control-Allow-Methods"), "DELETE")
}

func TestNamespaces_DispatcherErrorsBoundDebugBody(t *testing.T) {
	var logs bytes.Buffer
	h := newNamespaceRouterWith(t, 5, "", func(d *router.Deps) {
		d.Debug = true
		d.Log = zerolog.New(&logs)
		d.MaxRequestBodyBytes = 64
	})
	rec := nsDo(t, h, http.MethodPost, "/oauth/token", "header:bad id!", strings.Repeat("X", 20000))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	// DebugDump reads the body it logs; the limit must cap that read.
	assert.Contains(t, logs.String(), `"body_bytes":64`)
	assert.NotContains(t, logs.String(), `"body_bytes":20000`)
}

func TestNamespaceMFAUserKeyDecodedOnce(t *testing.T) {
	h := newNamespaceRouter(t, 3, "")
	cases := []struct{ path, key string }{
		{"50%25off", "50%off"},
		{"a%2Fb", "a/b"},
		{"auth0%7C123", "auth0|123"},
		{"auth0%7c123", "auth0|123"},
	}
	for _, c := range cases {
		rec := nsDo(t, h, http.MethodPut, "/admin0/mfa/users/"+c.path, "a", `{"authenticators":[{"type":"otp"}]}`)
		require.Equal(t, http.StatusOK, rec.Code, c.path+" "+rec.Body.String())
		assert.Contains(t, rec.Body.String(), `"user":`+strconv.Quote(c.key))
	}
}

func TestNamespaces_LoginPageIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"
	start := func() string {
		loc := nsDo(t, h, http.MethodGet, q, "t1", "").Header().Get("Location")
		require.True(t, strings.HasPrefix(loc, "u/login?state="), loc)
		return loc
	}
	post := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("username=jane%40example.com&password=pw&action=default"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := post("/ns/t1/" + start())
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "https://app/cb?code="))

	rec = post("/" + start())
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestNamespaces_PasswordReset(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"
	post := func(path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, http.MethodPost, path, "", body, "Content-Type", "application/x-www-form-urlencoded")
	}
	// Follow resolves the link called text on the page served at base.
	follow := func(base string, page *httptest.ResponseRecorder, text string) string {
		require.Equal(t, http.StatusOK, page.Code, page.Body.String())
		m := regexp.MustCompile(`href="([^"]+)">` + regexp.QuoteMeta(text) + `<`).FindStringSubmatch(page.Body.String())
		require.NotNil(t, m, page.Body.String())
		u, err := url.Parse(base)
		require.NoError(t, err)
		link, err := u.Parse(html.UnescapeString(m[1]))
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(link.String(), "/ns/t1/u/"), link.String())
		return link.String()
	}

	login := "/ns/t1/" + nsDo(t, h, http.MethodGet, q, "t1", "").Header().Get("Location")
	request := follow(login, nsDo(t, h, http.MethodGet, login, "", ""), "Forgot password?")
	verify := follow(request, post(request, "username=jane%40example.com"), "Open the reset link.")

	rec := nsDo(t, h, http.MethodGet, strings.TrimPrefix(verify, "/ns/t1"), "", "")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "Invalid Link")

	back := follow(verify, post(verify, "password-reset=pw&re-enter-password=pw"), "Back to app")
	assert.Equal(t, login, back)
	assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, back, "", "").Code)
}

func TestNamespaces_SignupPage(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code&screen_hint=signup"
	start := func() string {
		loc := nsDo(t, h, http.MethodGet, q, "header:t1", "").Header().Get("Location")
		require.True(t, strings.HasPrefix(loc, "u/signup?state="), loc)
		return loc
	}
	post := func(path string) *httptest.ResponseRecorder {
		return nsDo(t, h, http.MethodPost, path, "", "email=jane%40example.com&password=pw&action=default",
			"Content-Type", "application/x-www-form-urlencoded")
	}

	rec := post("/ns/t1/" + start())
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "https://app/cb?code="))

	rec = post("/" + start())
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// The "Log in" link stays in the namespace.
	loc := start()
	page := "/ns/t1/" + loc
	rec = nsDo(t, h, http.MethodGet, page, "", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	m := regexp.MustCompile(`href="([^"]+)">Log in<`).FindStringSubmatch(rec.Body.String())
	require.NotNil(t, m, rec.Body.String())
	base, err := url.Parse(page)
	require.NoError(t, err)
	link, err := base.Parse(m[1])
	require.NoError(t, err)
	assert.Equal(t, "/ns/t1/u/login?"+strings.TrimPrefix(loc, "u/signup?"), link.String())
	assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, link.String(), "", "").Code)
}

func TestNamespaces_SocialLoginIsolated(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) {
		d.LoginPage = true
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
	})
	mgmt := func(ns, method, path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, ns, body, "Authorization", "Bearer "+nsToken(t, h, ns),
			"Content-Type", "application/json")
	}
	send := func(method, path, form string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "", form, "Content-Type", "application/x-www-form-urlencoded")
	}
	// Resolves ref as a browser on page does, and requires it to stay in a.
	resolve := func(page, ref string) string {
		t.Helper()
		base, err := url.Parse(page)
		require.NoError(t, err)
		next, err := base.Parse(html.UnescapeString(ref))
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(next.String(), "/ns/a/"), next.String())
		return next.String()
	}
	// Returns the first capture of pattern in the page at path.
	find := func(path, pattern string) string {
		t.Helper()
		rec := send(http.MethodGet, path, "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		m := regexp.MustCompile(pattern).FindStringSubmatch(rec.Body.String())
		require.NotNil(t, m, rec.Body.String())
		return m[1]
	}
	follow := func(page string) string {
		t.Helper()
		rec := send(http.MethodGet, page, "")
		require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
		return resolve(page, rec.Header().Get("Location"))
	}
	rec := mgmt("a", http.MethodPost, "/api/v2/connections", `{"name":"google-oauth2","strategy":"google-oauth2"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	const authorize = "/ns/a/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"

	// The button on the login page.
	login := follow(authorize)
	require.True(t, strings.HasPrefix(login, "/ns/a/u/login?state="), login)
	button := resolve(login, find(login, `<form method="GET" action="([^"]*)"`))
	require.Equal(t, "/ns/a/u/social", button)
	u, err := url.Parse(login)
	require.NoError(t, err)
	rec = send(http.MethodGet, button+"?state="+url.QueryEscape(u.Query().Get("state"))+"&connection=google-oauth2", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "Continue with google-oauth2")

	// The connection parameter.
	page := follow(authorize + "&connection=google-oauth2")
	require.True(t, strings.HasPrefix(page, "/ns/a/u/social?"), page)
	target := resolve(page, find(page, `<form method="POST" action="([^"]*)"`))

	const form = "email=jane%40example.com&action=default"
	// The login belongs to a alone.
	rec = send(http.MethodPost, strings.TrimPrefix(target, "/ns/a"), form)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	rec = send(http.MethodPost, target, form)
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "app", loc.Host, loc.String())
	rec = send(http.MethodPost, "/ns/a/oauth/token",
		"grant_type=authorization_code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&code="+loc.Query().Get("code"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	users := func(ns string) string {
		rec := mgmt(ns, http.MethodGet, "/api/v2/users", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return rec.Body.String()
	}
	assert.Contains(t, users("a"), "jane@example.com")
	assert.JSONEq(t, "[]", users("b"))
}

func TestNamespaces_LoginPageMFA(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"
	const password = "username=jane%40example.com&password=pw&action=default"
	const code = "code=" + mfa.AcceptedOTP + "&action=default"
	rec := nsDo(t, h, http.MethodPut, "/admin0/mfa-required", "t1", `{"required":true}`)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	send := func(method, path, form string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "", form, "Content-Type", "application/x-www-form-urlencoded")
	}
	// Resolves the relative Location of rec as a browser on page does.
	follow := func(page string, rec *httptest.ResponseRecorder) string {
		t.Helper()
		require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
		base, err := url.Parse(page)
		require.NoError(t, err)
		loc, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		next := base.ResolveReference(loc).String()
		require.True(t, strings.HasPrefix(next, "/ns/t1/"), next)
		return next
	}
	formState := func(rec *httptest.ResponseRecorder) string {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		m := regexp.MustCompile(`name="state" value="([^"]+)"`).FindStringSubmatch(rec.Body.String())
		require.NotNil(t, m, rec.Body.String())
		return m[1]
	}

	start := "/ns/t1" + q
	login := follow(start, send(http.MethodGet, start, ""))
	challenge := follow(login, send(http.MethodPost, login, password))
	require.True(t, strings.HasPrefix(challenge, "/ns/t1/u/mfa-otp-challenge?state="), challenge)
	require.Equal(t, http.StatusOK, send(http.MethodGet, challenge, "").Code)
	// The login belongs to t1 alone.
	rec = send(http.MethodPost, strings.TrimPrefix(challenge, "/ns/t1"), code)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	rec = send(http.MethodPost, challenge, code)
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "https://app/cb?code="), rec.Header().Get("Location"))

	rec = send(http.MethodPost, "/ns/t1/oauth/device/code", "client_id=app")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var device struct {
		UserCode string `json:"user_code"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &device))
	const activate = "/ns/t1/activate"
	step := formState(send(http.MethodPost, activate, "code="+url.QueryEscape(device.UserCode)+"&action=default"))
	challenge = follow(activate, send(http.MethodPost, activate, "state="+url.QueryEscape(step)+"&"+password))
	require.True(t, strings.HasPrefix(challenge, "/ns/t1/u/mfa-otp-challenge?state="), challenge)
	back := follow(challenge, send(http.MethodPost, challenge, code))
	require.True(t, strings.HasPrefix(back, activate+"?state="), back)
	rec = send(http.MethodGet, back, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "Device Confirmation")

	// MFA is on in t1 only.
	login = send(http.MethodGet, "/ns/t2"+q, "").Header().Get("Location")
	rec = send(http.MethodPost, "/ns/t2/"+login, password)
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "https://app/cb?code="), rec.Header().Get("Location"))
}

func TestNamespaces_LoginPageMFASetup(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code"
	const password = "username=jane%40example.com&password=pw&action=default"
	const user = "/admin0/mfa/users/jane@example.com"
	for _, ns := range []string{"t1", "t2"} {
		rec := nsDo(t, h, http.MethodPut, user, ns, `{"required":true,"authenticators":[]}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}
	post := func(ns, path, form string) string {
		t.Helper()
		rec := nsDo(t, h, http.MethodPost, path, ns, form, "Content-Type", "application/x-www-form-urlencoded")
		require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
		return rec.Header().Get("Location")
	}
	// The page the password leads to in ns, as a path inside it.
	login := func(ns string) string {
		t.Helper()
		loc := nsDo(t, h, http.MethodGet, q, ns, "").Header().Get("Location")
		return "/u/" + post(ns, "/"+loc, password)
	}

	page := login("t1")
	require.True(t, strings.HasPrefix(page, "/u/mfa-begin-enroll-options?state="), page)
	page = "/u/" + post("t1", page, "action=otp")
	page = "/u/" + post("t1", page, "code="+mfa.AcceptedOTP+"&action=default")
	require.True(t, strings.HasPrefix(page, "/u/mfa-recovery-code-enrollment?state="), page)

	assert.Contains(t, nsDo(t, h, http.MethodGet, user, "t1", "").Body.String(), `"type":"otp"`)
	assert.NotContains(t, nsDo(t, h, http.MethodGet, user, "t2", "").Body.String(), `"type":"otp"`)
	assert.True(t, strings.HasPrefix(login("t1"), "/u/mfa-otp-challenge?state="))
	assert.True(t, strings.HasPrefix(login("t2"), "/u/mfa-begin-enroll-options?state="))
}

func TestNamespaces_LoginPageIssuerMatchesAutoApprove(t *testing.T) {
	t.Parallel()
	const q = "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s1&response_type=code&scope=openid"
	idIssuer := func(h http.Handler, loc string, rec *httptest.ResponseRecorder) string {
		t.Helper()
		if rec != nil {
			req := httptest.NewRequest(http.MethodPost, "/ns/t1/"+loc, strings.NewReader("username=jane%40example.com&password=pw&action=default"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			h.ServeHTTP(rec, req)
		}
		u, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		code := u.Query().Get("code")
		require.NotEmpty(t, code, rec.Header().Get("Location"))
		tok := nsDo(t, h, http.MethodPost, "/oauth/token", "t1",
			"grant_type=authorization_code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&code="+code)
		require.Equal(t, http.StatusOK, tok.Code, tok.Body.String())
		var out struct {
			IDToken string `json:"id_token"`
		}
		require.NoError(t, json.Unmarshal(tok.Body.Bytes(), &out))
		iss, _ := jwtClaims(t, out.IDToken)["iss"].(string)
		return iss
	}

	on := newNamespaceRouterWith(t, 3, "", func(d *router.Deps) { d.LoginPage = true })
	loc := nsDo(t, on, http.MethodGet, q, "t1", "").Header().Get("Location")
	pageIss := idIssuer(on, loc, httptest.NewRecorder())

	off := newNamespaceRouter(t, 3, "")
	autoIss := idIssuer(off, "", nsDo(t, off, http.MethodGet, q, "t1", ""))

	assert.Equal(t, "https://mock/ns/t1/", autoIss)
	assert.Equal(t, autoIss, pageIss)
}

func TestNamespacesHaveSeparateStores(t *testing.T) {
	h := newNamespaceRouterWith(t, 4, "", func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
	})
	do := func(ns, method, path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, ns, body, "Authorization", "Bearer "+nsToken(t, h, ns),
			"Content-Type", "application/json")
	}
	create := func(ns, name string) string {
		rec := do(ns, http.MethodPost, "/api/v2/roles", `{"name":"`+name+`"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var role struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &role))
		return role.ID
	}
	idA, idB := create("a", "r1"), create("b", "r2")
	assert.Equal(t, http.StatusOK, do("a", http.MethodGet, "/api/v2/roles/"+idA, "").Code)
	assert.Equal(t, http.StatusNotFound, do("b", http.MethodGet, "/api/v2/roles/"+idA, "").Code)

	require.Equal(t, http.StatusNoContent, do("a", http.MethodPost, "/admin0/reset", "").Code)
	assert.Equal(t, http.StatusNotFound, do("a", http.MethodGet, "/api/v2/roles/"+idA, "").Code)
	assert.Equal(t, http.StatusOK, do("b", http.MethodGet, "/api/v2/roles/"+idB, "").Code)
}

func TestNamespaceResetKeepsSeededManagementData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("management:\n  roles:\n    - {id: rol_seeded, name: seeded}\n"), 0o600))
	h := newNamespaceRouterWith(t, 4, path, func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
	})
	do := func(method, path string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "a", "", "Authorization", "Bearer "+nsToken(t, h, "a"))
	}
	require.Equal(t, http.StatusOK, do(http.MethodGet, "/api/v2/roles/rol_seeded").Code)
	require.Equal(t, http.StatusNoContent, do(http.MethodPost, "/admin0/reset").Code)
	assert.Equal(t, http.StatusOK, do(http.MethodGet, "/api/v2/roles/rol_seeded").Code)
}

func TestDeleteUserEndsSessions(t *testing.T) {
	sessions := session.NewStore()
	h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
		d.Mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
		d.Sessions = sessions
	})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "", body, "Authorization", "Bearer "+nsToken(t, h, ""), "Content-Type", "application/json")
	}
	rec := do(http.MethodPost, "/api/v2/users", `{"user_id":"auth0|x","connection":"c","email":"x@b.co"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	sessions.RememberProfile("auth0|x", map[string]any{"sub": "auth0|x"}, 0)
	sessions.RememberProfile("auth0|y", map[string]any{"sub": "auth0|y"}, 0)

	rec = do(http.MethodDelete, "/api/v2/users/auth0%7Cx", "")
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	_, ok := sessions.Profile("auth0|x")
	assert.False(t, ok)
	_, ok = sessions.Profile("auth0|y")
	assert.True(t, ok)
}

func TestDeleteUserInvalidatesAuthorizationCodes(t *testing.T) {
	h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
		d.Mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
		d.TokenEndpointStrict = true
	})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "", body, "Authorization", "Bearer "+nsToken(t, h, ""), "Content-Type", "application/json")
	}
	rec := do(http.MethodPost, "/api/v2/users", `{"user_id":"auth0|x","connection":"c","email":"x@b.co"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	code := func(user string) string {
		rec := nsDo(t, h, http.MethodGet, "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s&response_type=code&scope=openid&login_hint="+user, "", "")
		u, err := url.Parse(rec.Header().Get("Location"))
		require.NoError(t, err)
		require.NotEmpty(t, u.Query().Get("code"), rec.Header().Get("Location"))
		return u.Query().Get("code")
	}
	exchange := func(c string) *httptest.ResponseRecorder {
		return nsDo(t, h, http.MethodPost, "/oauth/token", "",
			"grant_type=authorization_code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&code="+c)
	}
	gone, kept := code("auth0%7Cx"), code("auth0%7Cy")

	rec = do(http.MethodDelete, "/api/v2/users/auth0%7Cx", "")
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())

	rec = exchange(gone)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "invalid_grant")
	assert.Equal(t, http.StatusOK, exchange(kept).Code)
}

func TestNamespaceSharesStore(t *testing.T) {
	h := newNamespaceRouterWith(t, 4, "", func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
	})
	rec := nsDo(t, h, http.MethodPost, "/api/v2/users", "header:n", `{"connection":"Username-Password-Authentication","email":"alice@example.com","password":"Sup3r-secret!"}`,
		"Authorization", "Bearer "+nsToken(t, h, "header:n"), "Content-Type", "application/json")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	login := func(ns, password string) *httptest.ResponseRecorder {
		return nsDo(t, h, http.MethodPost, "/oauth/token", ns,
			"grant_type=password&client_id=c&username=alice@example.com&password="+password)
	}
	wrong := login("header:n", "nope")
	assert.Equal(t, http.StatusForbidden, wrong.Code)
	assert.JSONEq(t, `{"error":"invalid_grant","error_description":"Wrong email or password."}`, wrong.Body.String())
	assert.Equal(t, http.StatusOK, login("header:n", "Sup3r-secret!").Code)
	// Namespace m has no such user: any password is accepted.
	assert.Equal(t, http.StatusOK, login("header:m", "nope").Code)
}

// A credential issued for a stored user must stop working once the user is
// deleted, in strict and non-strict mode alike: the non-strict stateless
// fallback for unknown codes and refresh tokens must not mint for it.
func TestDeleteUserRevokesCredentialsInAnyMode(t *testing.T) {
	for _, strict := range []bool{true, false} {
		t.Run("strict="+strconv.FormatBool(strict), func(t *testing.T) {
			h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
				d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
				d.Mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
				d.TokenEndpointStrict = strict
			})
			do := func(method, path, body string) *httptest.ResponseRecorder {
				return nsDo(t, h, method, path, "", body, "Authorization", "Bearer "+nsToken(t, h, ""), "Content-Type", "application/json")
			}
			require.Equal(t, http.StatusCreated, do(http.MethodPost, "/api/v2/users", `{"user_id":"auth0|x","connection":"c","email":"x@b.co"}`).Code)
			code := func(user string) string {
				rec := nsDo(t, h, http.MethodGet, "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=s&response_type=code&scope=openid+offline_access&login_hint="+user, "", "")
				u, err := url.Parse(rec.Header().Get("Location"))
				require.NoError(t, err)
				require.NotEmpty(t, u.Query().Get("code"), rec.Header().Get("Location"))
				return u.Query().Get("code")
			}
			token := func(form string) *httptest.ResponseRecorder {
				return nsDo(t, h, http.MethodPost, "/oauth/token", "", form)
			}
			exchange := func(c string) *httptest.ResponseRecorder {
				return token("grant_type=authorization_code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&code=" + c)
			}
			refreshOf := func(c string) string {
				rec := exchange(c)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var tr struct {
					RefreshToken string `json:"refresh_token"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
				require.NotEmpty(t, tr.RefreshToken)
				return tr.RefreshToken
			}
			refresh := func(rt string) *httptest.ResponseRecorder {
				return token("grant_type=refresh_token&client_id=app&refresh_token=" + rt)
			}
			rtGone := refreshOf(code("auth0%7Cx"))
			rtKept := refreshOf(code("auth0%7Cy"))
			codeGone, codeKept := code("auth0%7Cx"), code("auth0%7Cy")

			require.Equal(t, http.StatusNoContent, do(http.MethodDelete, "/api/v2/users/auth0%7Cx", "").Code)

			for name, rec := range map[string]*httptest.ResponseRecorder{
				"refresh_token":      refresh(rtGone),
				"authorization_code": exchange(codeGone),
			} {
				assert.Equal(t, http.StatusForbidden, rec.Code, name+": "+rec.Body.String())
				assert.Contains(t, rec.Body.String(), "invalid_grant", name)
			}
			assert.Equal(t, http.StatusOK, refresh(rtKept).Code)
			assert.Equal(t, http.StatusOK, exchange(codeKept).Code)
		})
	}
}

// Deleting a user and creating it again with the same id does not revive the
// old user's credentials, in strict and non-strict mode alike, while a new
// login for the recreated user works, and so do its credentials. Between the
// two, the id is just a subject the store does not hold, which the mock
// accepts like any other.
func TestRecreatedUserDoesNotReviveOldCredentials(t *testing.T) {
	for _, strict := range []bool{true, false} {
		t.Run("strict="+strconv.FormatBool(strict), func(t *testing.T) {
			h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
				d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
				d.Mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
				d.TokenEndpointStrict = strict
			})
			do := func(method, path, body string) *httptest.ResponseRecorder {
				return nsDo(t, h, method, path, "", body, "Authorization", "Bearer "+nsToken(t, h, ""), "Content-Type", "application/json")
			}
			createUser := func() {
				require.Equal(t, http.StatusCreated, do(http.MethodPost, "/api/v2/users", `{"user_id":"auth0|x","connection":"c","email":"x@b.co"}`).Code)
			}
			authorize := func(query string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope=openid+offline_access&"+query, nil)
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
				return rec
			}
			codeOf := func(rec *httptest.ResponseRecorder) string {
				u, err := url.Parse(rec.Header().Get("Location"))
				require.NoError(t, err)
				return u.Query().Get("code")
			}
			token := func(form string) *httptest.ResponseRecorder {
				return nsDo(t, h, http.MethodPost, "/oauth/token", "", form)
			}
			exchange := func(c string) *httptest.ResponseRecorder {
				return token("grant_type=authorization_code&client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&code=" + c)
			}
			refresh := func(rt string) *httptest.ResponseRecorder {
				return token("grant_type=refresh_token&client_id=app&refresh_token=" + url.QueryEscape(rt))
			}
			password := func() *httptest.ResponseRecorder {
				return token("grant_type=password&client_id=app&username=auth0%7Cx&password=pw&scope=openid+offline_access")
			}
			refreshTokenOf := func(rec *httptest.ResponseRecorder) string {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var tr struct {
					RefreshToken string `json:"refresh_token"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
				require.NotEmpty(t, tr.RefreshToken)
				return tr.RefreshToken
			}
			refused := func(name string, rec *httptest.ResponseRecorder) {
				t.Helper()
				assert.Equal(t, http.StatusForbidden, rec.Code, name+": "+rec.Body.String())
				assert.Contains(t, rec.Body.String(), "invalid_grant", name)
				assert.NotContains(t, rec.Body.String(), "access_token", name)
			}

			createUser()
			login := authorize("login_hint=auth0%7Cx")
			oldCookies := login.Result().Cookies()
			require.NotEmpty(t, oldCookies)
			oldRT := refreshTokenOf(exchange(codeOf(login)))
			oldCode := codeOf(authorize("login_hint=auth0%7Cx"))
			oldPasswordRT := refreshTokenOf(password())

			require.Equal(t, http.StatusNoContent, do(http.MethodDelete, "/api/v2/users/auth0%7Cx", "").Code)
			// Not stored now: a login for the id is one for any unknown subject.
			assert.Equal(t, http.StatusOK, password().Code)
			createUser()

			refused("old refresh token", refresh(oldRT))
			refused("old password refresh token", refresh(oldPasswordRT))
			refused("old code", exchange(oldCode))
			assert.Empty(t, codeOf(authorize("prompt=none", oldCookies...)), "old session not reused")

			newLogin := authorize("login_hint=auth0%7Cx")
			newRT := refreshTokenOf(exchange(codeOf(newLogin)))
			assert.Equal(t, http.StatusOK, refresh(newRT).Code)
			assert.NotEmpty(t, codeOf(authorize("prompt=none", newLogin.Result().Cookies()...)), "new session reused")
			assert.Equal(t, http.StatusOK, refresh(refreshTokenOf(password())).Code)
		})
	}
}

// A delete callback that runs late, for the generation it deleted, leaves the
// profile of the user created again since, and logged in, alone: /userinfo
// still answers with the full profile.
func TestLateDeleteCallbackKeepsRecreatedUsersProfile(t *testing.T) {
	sessions := session.NewStore()
	var mgmt *mgmtstore.Store
	h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
		mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
		d.Mgmt = mgmt
		d.Sessions = sessions
	})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return nsDo(t, h, method, path, "", body, "Authorization", "Bearer "+nsToken(t, h, ""), "Content-Type", "application/json")
	}
	create := func() {
		require.Equal(t, http.StatusCreated, do(http.MethodPost, "/api/v2/users", `{"user_id":"auth0|x","connection":"c","email":"x@b.co"}`).Code)
	}
	create()
	oldGen, ok := mgmt.UserGeneration("auth0|x")
	require.True(t, ok)
	require.Equal(t, http.StatusNoContent, do(http.MethodDelete, "/api/v2/users/auth0%7Cx", "").Code)
	create()

	rec := nsDo(t, h, http.MethodPost, "/oauth/token", "", "grant_type=password&client_id=app&username=auth0%7Cx&password=pw&scope=openid")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))

	sessions.ForgetSubject("auth0|x", oldGen) // The old delete's callback, late.

	rec = nsDo(t, h, http.MethodGet, "/userinfo", "", "", "Authorization", "Bearer "+tr.AccessToken)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var info map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &info))
	assert.Equal(t, "auth0|x", info["sub"])
	assert.Contains(t, info, "name", "full profile, not only sub")
	assert.Contains(t, info, "email")
}

func TestProbesAndJWKSEndpoints(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 0, "")

	for path, want := range map[string]string{
		"/healthz": `{"status":"ok"}`,
		"/readyz":  `{"status":"ready"}`,
	} {
		rec := nsDo(t, h, http.MethodGet, path, "", "")
		assert.Equal(t, http.StatusOK, rec.Code, path)
		assert.Equal(t, "application/json", rec.Header().Get("Content-Type"), path)
		assert.Equal(t, want, rec.Body.String(), path)
	}

	rec := nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", "", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &set))
	require.Len(t, set.Keys, 1)
	assert.Equal(t, "RSA", set.Keys[0]["kty"])
}

func TestReadyzReportsNotReadyWithoutKeys(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) { d.Keys = nil })
	rec := nsDo(t, h, http.MethodGet, "/readyz", "", "")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, `{"status":"not_ready","reason":"jwks key not initialised"}`, rec.Body.String())
}

func TestNamespaces_RequireSigningKeys(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouterWith(t, 5, "", func(d *router.Deps) { d.Keys = nil })
	rec := nsDo(t, h, http.MethodGet, "/api/v2/users", "a", "")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, rec.Body.String(), "namespaces require signing keys")
	assert.Contains(t, rec.Body.String(), "namespace_build_failed")
}

// failingWriter is a ResponseWriter whose body writes always fail, like a
// client that hung up mid-response.
type failingWriter struct {
	header http.Header
	code   int
}

func (w *failingWriter) Header() http.Header       { return w.header }
func (w *failingWriter) WriteHeader(code int)      { w.code = code }
func (w *failingWriter) Write([]byte) (int, error) { return 0, errors.New("client gone") }

func TestProbesLogFailedWrites(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/healthz", "/readyz", "/.well-known/jwks.json"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			h := newNamespaceRouterWith(t, 0, "", func(d *router.Deps) {
				d.Log = zerolog.New(&logs).Level(zerolog.DebugLevel)
			})
			logs.Reset()
			w := &failingWriter{header: http.Header{}}
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			assert.Contains(t, logs.String(), "write failed (client likely gone)")
			assert.Contains(t, logs.String(), "client gone")
		})
	}
}

func TestNamespaces_FaultsStayInTheirNamespace(t *testing.T) {
	h := newNamespaceRouter(t, 4, "")
	for _, ns := range []string{"a", "header:a"} {
		addFault(t, h, ns, `{"path":"/.well-known/jwks.json","status":503,"times":2}`)

		for _, other := range []string{"", "b", "header:b"} {
			assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", other, "").Code, "%q", other)
		}
		assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", "a", "").Code)
		assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", "header:a", "").Code)
		assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", "a", "").Code)
	}
}

func TestNamespaces_ResetKeepsOtherNamespacesFaults(t *testing.T) {
	h := newNamespaceRouter(t, 4, "")
	const jwks = "/.well-known/jwks.json"
	for _, ns := range []string{"", "a", "b"} {
		addFault(t, h, ns, `{"path":"`+jwks+`","status":503}`)
	}

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "a", "").Code)
	assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, jwks, "a", "").Code)
	assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, jwks, "b", "").Code)
	assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, jwks, "", "").Code)

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "", "").Code)
	assert.Equal(t, http.StatusOK, nsDo(t, h, http.MethodGet, jwks, "", "").Code)
	assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, jwks, "b", "").Code)
}

// The probes always answer from the default namespace, so a rule for them
// added in a namespace would never apply.
func TestNamespaces_FaultsRefuseProbesInsideNamespace(t *testing.T) {
	h := newNamespaceRouter(t, 4, "")
	for _, path := range []string{"/healthz", "/readyz"} {
		for _, ns := range []string{"a", "header:a"} {
			rec := nsDo(t, h, http.MethodPost, "/admin0/faults", ns, `{"path":"`+path+`","status":503}`)
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s", ns, path)
			assert.Contains(t, rec.Body.String(), "invalid_path")
			assert.Contains(t, rec.Body.String(),
				"/healthz and /readyz always answer from outside namespaces, so add the rule without one")
			assert.JSONEq(t, `{"rules":[]}`, nsDo(t, h, http.MethodGet, "/admin0/faults", ns, "").Body.String())
		}
	}

	addFault(t, h, "", `{"path":"/healthz","status":503}`)
	assert.Equal(t, http.StatusServiceUnavailable, nsDo(t, h, http.MethodGet, "/healthz", "", "").Code)
}
