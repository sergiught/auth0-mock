package authapi

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/middleware"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/spec"
)

const (
	storeConn      = "Username-Password-Authentication"
	wrongPassword  = `{"error":"invalid_grant","error_description":"Wrong email or password."}`
	blockedMessage = `{"error":"unauthorized","error_description":"user is blocked"}`
)

type storeFixture struct {
	r        chi.Router
	store    *mgmtstore.Store
	mfa      *mfa.Store
	sessions *session.Store
	claims   *claims.Store
	perms    *permissions.Store
	pkce     *pkce.Store
	errs     *authorizeerr.Store
	keys     *jwks.KeySet
	create   func(body string)
	serve    func(method, path, body string) *httptest.ResponseRecorder
	onRead   func() // Called whenever the Auth API reads the clock, when set.
	// StoreTime is the Management API store's clock.
	storeTime time.Time
}

var (
	specOnce      sync.Once
	sharedSpecDoc *spec.Spec
	sharedSpecVal *spec.Validator
	sharedSpecErr error
)

// sharedSpec parses the Management API spec and builds its validator once per
// test binary; both are read-only after construction, and parsing costs
// hundreds of milliseconds.
func sharedSpec(t *testing.T) (*spec.Spec, *spec.Validator) {
	t.Helper()
	specOnce.Do(func() {
		sharedSpecDoc, sharedSpecErr = spec.Load(api.ManagementOpenAPIJSON)
		if sharedSpecErr == nil {
			sharedSpecVal, sharedSpecErr = spec.NewValidator(sharedSpecDoc)
		}
	})
	require.NoError(t, sharedSpecErr)
	return sharedSpecDoc, sharedSpecVal
}

func newStoreFixture(t *testing.T) *storeFixture { return newStoreFixtureStrict(t, false) }

func newStoreFixtureStrict(t *testing.T, strict bool) *storeFixture {
	t.Helper()
	return newStoreFixtureLogged(t, strict, zerolog.Nop(), nil)
}

// newStoreFixtureLogged is newStoreFixtureStrict with a real logger, and, when
// dump is set, the debug request dump in front of every route.
func newStoreFixtureLogged(t *testing.T, strict bool, log zerolog.Logger, dump io.Writer) *storeFixture {
	t.Helper()
	openapi, v := sharedSpec(t)
	f := &storeFixture{storeTime: time.Unix(0, 0), mfa: mfa.NewStore(), sessions: session.NewStore(), claims: claims.NewStore(), perms: permissions.NewStore(), pkce: pkce.NewStore(), errs: authorizeerr.NewStore()}
	store := mgmtstore.NewEngine(openapi, v).NewStore(func() time.Time { return f.storeTime }).WithLogger(log)
	f.store = store
	now := func() time.Time {
		if f.onRead != nil {
			f.onRead()
		}
		return time.Now()
	}
	ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: now})
	require.NoError(t, err)
	f.keys = ks
	f.r = chi.NewRouter()
	if dump != nil {
		f.r.Use(middleware.DebugDump(log, dump))
	}
	Mount(Deps{
		Router: f.r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: log, Mgmt: store, MFA: f.mfa, Sessions: f.sessions, Claims: f.claims, Permissions: f.perms,
		LoginPage: true, PKCE: f.pkce, TokenEndpointStrict: strict, AuthorizeErrors: f.errs,
	})
	f.serve = func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		op, err := v.Resolve(method, path)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		store.Serve(w, httptest.NewRequest(method, path, strings.NewReader(body)), op, []byte(body))
		return w
	}
	f.create = func(body string) {
		t.Helper()
		w := f.serve(http.MethodPost, "/api/v2/users", body)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}
	return f
}

func (f *storeFixture) grant(grantType, user, password, realm string) *httptest.ResponseRecorder {
	form := url.Values{
		"grant_type": {grantType}, "client_id": {"demo"}, "username": {user}, "password": {password},
		"scope": {"openid offline_access"},
	}
	if realm != "" {
		form.Set("realm", realm)
	}
	return postTokenForm(f.r, form)
}

const realmGrant = "http://auth0.com/oauth/grant-type/password-realm"

func jwtSub(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c struct {
		Sub string `json:"sub"`
	}
	require.NoError(t, json.Unmarshal(raw, &c))
	return c.Sub
}

func TestPasswordGrantStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","password":"Sup3r-secret!"}`)

	resp := decodeToken(t, f.grant("password", "Alice@Example.com", "Sup3r-secret!", ""))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.IDToken))
	g, ok := f.sessions.Refresh(resp.RefreshToken)
	require.True(t, ok)
	assert.Equal(t, "auth0|alice", g.Subject)

	w := f.grant("password", "alice@example.com", "wrong", "")
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, wrongPassword, w.Body.String())

	// One success so far: the wrong password did not count.
	w = f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.EqualValues(t, 1, got["logins_count"])
	assert.NotEmpty(t, got["last_login"])
	assert.Equal(t, "192.0.2.1", got["last_ip"])
}

func TestPasswordRealmUsesRealm(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|corp","connection":"Corp","email":"carol@example.com","password":"Sup3r-secret!"}`)

	resp := decodeToken(t, f.grant(realmGrant, "carol@example.com", "Sup3r-secret!", "Corp"))
	assert.Equal(t, "auth0|corp", jwtSub(t, resp.AccessToken))
	w := f.grant(realmGrant, "carol@example.com", "wrong", "Corp")
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, wrongPassword, w.Body.String())

	// Other realm and the plain password grant do not see the Corp user.
	other := decodeToken(t, f.grant(realmGrant, "carol@example.com", "anything", "Other"))
	assert.Equal(t, "carol@example.com", jwtSub(t, other.AccessToken))
	plain := decodeToken(t, f.grant("password", "carol@example.com", "anything", ""))
	assert.Equal(t, "carol@example.com", jwtSub(t, plain.AccessToken))
}

func TestPasswordGrantNoPasswordStored(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|nopw","connection":"` + storeConn + `","email":"nopw@example.com"}`)
	resp := decodeToken(t, f.grant("password", "nopw@example.com", "whatever", ""))
	assert.Equal(t, "auth0|nopw", jwtSub(t, resp.AccessToken))
}

func TestBlockedUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|bad","connection":"` + storeConn + `","email":"bad@example.com","blocked":true}`)
	for _, w := range []*httptest.ResponseRecorder{
		f.grant("password", "bad@example.com", "x", ""),
		f.grant(realmGrant, "bad@example.com", "x", storeConn),
	} {
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.JSONEq(t, blockedMessage, w.Body.String())
	}
}

func TestMFAWithStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|m1","connection":"` + storeConn + `","email":"m1@example.com"}`)
	f.create(`{"user_id":"auth0|m2","connection":"` + storeConn + `","email":"m2@example.com"}`)
	yes := true
	_, err := f.mfa.SetUser("auth0|m1", mfa.UserConfig{Required: &yes})
	require.NoError(t, err)
	_, err = f.mfa.SetUser("m2@example.com", mfa.UserConfig{Required: &yes})
	require.NoError(t, err)
	for _, login := range []string{"m1@example.com", "m2@example.com"} {
		for _, w := range []*httptest.ResponseRecorder{
			f.grant("password", login, "x", ""),
			f.grant(realmGrant, login, "x", storeConn),
		} {
			assert.Equal(t, http.StatusForbidden, w.Code, login)
			assert.Contains(t, w.Body.String(), "mfa_required", login)
		}
	}
}

func TestMFAFollowsStoredUserAcrossLoginNames(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|m3","connection":"` + storeConn + `","email":"m3@example.com","username":"m3user"}`)
	f.create(`{"user_id":"auth0|m4","connection":"` + storeConn + `","email":"m4@example.com","username":"m4user"}`)
	f.create(`{"user_id":"auth0|m5","connection":"` + storeConn + `","email":"m5@example.com","username":"m5user"}`)
	yes := true
	for _, key := range []string{"m3@example.com", "m4user", "M5@EXAMPLE.COM"} {
		_, err := f.mfa.SetUser(key, mfa.UserConfig{Required: &yes})
		require.NoError(t, err)
	}
	for _, login := range []string{"m3user", "M3@Example.com", " m3@example.com ", "m4@example.com", "M4USER", "m5@example.com", "m5user"} {
		for _, w := range []*httptest.ResponseRecorder{
			f.grant("password", login, "x", ""),
			f.grant(realmGrant, login, "x", storeConn),
		} {
			assert.Equal(t, http.StatusForbidden, w.Code, login)
			assert.Contains(t, w.Body.String(), "mfa_required", login)
		}
	}
}

func TestMFAOptOutFollowsStoredUserAcrossLoginNames(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|m6","connection":"` + storeConn + `","email":"m6@example.com","username":"m6user"}`)
	no := false
	_, err := f.mfa.SetUser("m6@example.com", mfa.UserConfig{Required: &no})
	require.NoError(t, err)
	f.mfa.SetRequired(true)
	for _, login := range []string{"m6user", "M6@EXAMPLE.COM"} {
		for _, w := range []*httptest.ResponseRecorder{
			f.grant("password", login, "x", ""),
			f.grant(realmGrant, login, "x", storeConn),
		} {
			assert.Equal(t, http.StatusOK, w.Code, login+": "+w.Body.String())
		}
	}
}

func TestAuthenticatorsFollowStoredUserAcrossLoginNames(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|m7","connection":"` + storeConn + `","email":"m7@example.com","username":"m7user"}`)
	_, err := f.mfa.SetUser("M7@Example.com", mfa.UserConfig{Authenticators: []mfa.AuthenticatorConfig{{Type: mfa.TypeOTP}}})
	require.NoError(t, err)
	token := func(scope string) string {
		tok, err := f.keys.Mint(jwks.MintOpts{
			Issuer: "https://mock/", Subject: "auth0|m7", Scope: scope, TTL: time.Hour,
			Audience: []string{"https://mock/mfa/"},
		})
		require.NoError(t, err)
		return tok
	}

	got := decodeList(t, authenticatorsReq(f.r, http.MethodGet, "/mfa/authenticators", token("read:authenticators")))
	require.Len(t, got, 1)
	id, _ := got[0]["id"].(string)
	require.NotEmpty(t, id)

	w := authenticatorsReq(f.r, http.MethodDelete, "/mfa/authenticators/"+url.PathEscape(id), token("remove:authenticators"))
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	cfg, ok := f.mfa.GetUser("M7@Example.com")
	require.True(t, ok)
	assert.Empty(t, cfg.Authenticators)
}

func TestRefreshAfterDeleteOrBlock(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|d","connection":"` + storeConn + `","email":"d@example.com"}`)
	f.create(`{"user_id":"auth0|b","connection":"` + storeConn + `","email":"b@example.com"}`)
	f.store.OnUserDelete(f.sessions.ForgetSubject)

	del := decodeToken(t, f.grant("password", "d@example.com", "x", ""))
	blk := decodeToken(t, f.grant("password", "b@example.com", "x", ""))
	require.NotEmpty(t, del.RefreshToken)

	// A live stored user refreshes fine.
	assert.Equal(t, http.StatusOK, refreshWith(f.r, blk.RefreshToken, nil).Code)

	w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Cd", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	unknown := refreshWith(f.r, del.RefreshToken, nil)
	assert.Equal(t, http.StatusForbidden, unknown.Code, "a deleted stored user's refresh token is refused even leniently")
	assert.Contains(t, unknown.Body.String(), "invalid_grant")

	w = f.serve(http.MethodPatch, "/api/v2/users/auth0%7Cb", `{"blocked":true}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = refreshWith(f.r, blk.RefreshToken, nil)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.JSONEq(t, blockedMessage, w.Body.String())
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c map[string]any
	require.NoError(t, json.Unmarshal(raw, &c))
	return c
}

const storedProfileUser = `{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","email_verified":false,` +
	`"name":"Alice Stored","nickname":"ally","picture":"https://img.example/alice.png","password":"Sup3r-secret!"}`

func (f *storeFixture) userinfo(t *testing.T, accessToken string) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	return got
}

func (f *storeFixture) storedUpdatedAt(t *testing.T) string {
	t.Helper()
	w := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	s, _ := got["updated_at"].(string)
	require.NotEmpty(t, s)
	return s
}

func TestIDTokenStoredProfile(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedProfileUser)
	want := f.storedUpdatedAt(t)
	var resp tokenResponse
	w := f.grant("password", "alice@example.com", "Sup3r-secret!", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	c := jwtClaims(t, resp.IDToken)
	assert.Equal(t, "alice@example.com", c["email"])
	assert.Equal(t, false, c["email_verified"])
	assert.Equal(t, "Alice Stored", c["name"])
	assert.Equal(t, "ally", c["nickname"])
	assert.Equal(t, "https://img.example/alice.png", c["picture"])
	// Auth0 sends updated_at as an ISO 8601 string, as the Management API does.
	assert.Equal(t, want, c["updated_at"])

	// A refreshed id_token carries the same profile.
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"demo"}, "refresh_token": {resp.RefreshToken}}
	w = postTokenForm(f.r, form)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var again tokenResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &again))
	rc := jwtClaims(t, again.IDToken)
	for _, k := range []string{"email", "email_verified", "name", "nickname", "picture", "updated_at"} {
		assert.Equal(t, c[k], rc[k], k)
	}
}

func TestUserinfoStoredProfile(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedProfileUser)
	want := f.storedUpdatedAt(t)
	var resp tokenResponse
	w := f.grant("password", "alice@example.com", "Sup3r-secret!", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	got := f.userinfo(t, resp.AccessToken)
	assert.Equal(t, "auth0|alice", got["sub"])
	assert.Equal(t, "alice@example.com", got["email"])
	assert.Equal(t, false, got["email_verified"])
	assert.Equal(t, "Alice Stored", got["name"])
	assert.Equal(t, "ally", got["nickname"])
	assert.Equal(t, "https://img.example/alice.png", got["picture"])
	assert.Equal(t, want, got["updated_at"])
}

func TestOverlayStillWins(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedProfileUser)
	f.claims.Set(map[string]any{"name": "Overlay Name"})
	var resp tokenResponse
	w := f.grant("password", "alice@example.com", "Sup3r-secret!", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	got := f.userinfo(t, resp.AccessToken)
	assert.Equal(t, "Overlay Name", got["name"])
	assert.Equal(t, "ally", got["nickname"])
}

const (
	permAudA = "https://api-a/"
	permAudB = "https://api-b/"
)

// post creates through the store API and returns the response's id.
func (f *storeFixture) post(t *testing.T, path, body string) string {
	t.Helper()
	w := f.serve(http.MethodPost, path, body)
	require.Less(t, w.Code, 300, w.Body.String())
	var got map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	id, _ := got["id"].(string)
	return id
}

func (f *storeFixture) accessPermissions(t *testing.T, w *httptest.ResponseRecorder) any {
	t.Helper()
	return jwtClaims(t, decodeToken(t, w).AccessToken)["permissions"]
}

func (f *storeFixture) passwordFor(aud string) *httptest.ResponseRecorder {
	form := url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"},
		"password": {"x"}, "audience": {aud}, "scope": {"openid offline_access"},
	}
	return postTokenForm(f.r, form)
}

// seedRoleUser stores alice with role R (read:x on A) and a direct write:y on A.
func (f *storeFixture) seedRoleUser(t *testing.T) (roleID string) {
	t.Helper()
	f.create(`{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com"}`)
	roleID = f.post(t, "/api/v2/roles", `{"name":"R"}`)
	f.post(t, "/api/v2/roles/"+roleID+"/permissions", `{"permissions":[{"resource_server_identifier":"`+permAudA+`","permission_name":"read:x"}]}`)
	f.post(t, "/api/v2/users/auth0%7Calice/roles", `{"roles":["`+roleID+`"]}`)
	f.post(t, "/api/v2/users/auth0%7Calice/permissions", `{"permissions":[{"resource_server_identifier":"`+permAudA+`","permission_name":"write:y"}]}`)
	return roleID
}

func TestPermissionsFromRoles(t *testing.T) {
	f := newStoreFixture(t)
	f.seedRoleUser(t)
	f.perms.Set(permAudA, []string{"per:audience"})

	assert.Equal(t, []any{"write:y", "read:x"}, f.accessPermissions(t, f.passwordFor(permAudA)))
	assert.NotContains(t, jwtClaims(t, decodeToken(t, f.passwordFor(permAudB)).AccessToken), "permissions")

	// The realm grant fills it the same way.
	form := url.Values{
		"grant_type": {realmGrant}, "realm": {storeConn}, "client_id": {"demo"}, "username": {"alice@example.com"},
		"password": {"x"}, "audience": {permAudA}, "scope": {"openid"},
	}
	assert.Equal(t, []any{"write:y", "read:x"}, f.accessPermissions(t, postTokenForm(f.r, form)))
}

func TestPermissionsNeedRBACSwitch(t *testing.T) {
	f := newStoreFixture(t)
	f.seedRoleUser(t)
	// Rebuild the router without a permissions store.
	r := chi.NewRouter()
	ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	require.NoError(t, err)
	Mount(Deps{Router: r, Keys: ks, Issuer: "https://mock/", Log: zerolog.Nop(), Mgmt: f.store, Sessions: f.sessions})
	form := url.Values{"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"x"}, "audience": {permAudA}}
	assert.NotContains(t, jwtClaims(t, decodeToken(t, postTokenForm(r, form)).AccessToken), "permissions")
}

// TestPermissionsFromOrgRoles uses a seeded refresh grant because no password grant reads `organization` yet.
func TestPermissionsFromOrgRoles(t *testing.T) {
	f := newStoreFixture(t)
	f.seedRoleUser(t)
	r2 := f.post(t, "/api/v2/roles", `{"name":"R2"}`)
	f.post(t, "/api/v2/roles/"+r2+"/permissions", `{"permissions":[{"resource_server_identifier":"`+permAudA+`","permission_name":"org:only"}]}`)
	org := f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
	f.post(t, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
	f.post(t, "/api/v2/organizations/"+org+"/members/auth0%7Calice/roles", `{"roles":["`+r2+`"]}`)

	// The password grants take no organization, so log in through a refresh
	// grant that carries the org, as the authorization-code flow leaves it.
	f.sessions.RememberRefresh("rt-org", session.Grant{Subject: "auth0|alice", Stored: true, Gen: f.gen("auth0|alice"), ClientID: "demo", Audience: permAudA, Scope: "openid", OrgID: org})
	f.sessions.RememberRefresh("rt-plain", session.Grant{Subject: "auth0|alice", Stored: true, Gen: f.gen("auth0|alice"), ClientID: "demo", Audience: permAudA, Scope: "openid"})
	assert.Equal(t, []any{"write:y", "read:x", "org:only"}, f.accessPermissions(t, refreshWith(f.r, "rt-org", nil)))
	assert.Equal(t, []any{"write:y", "read:x"}, f.accessPermissions(t, refreshWith(f.r, "rt-plain", nil)))
}

func TestPermissionsOnRefresh(t *testing.T) {
	f := newStoreFixture(t)
	roleID := f.seedRoleUser(t)
	resp := decodeToken(t, f.passwordFor(permAudA))
	require.NotEmpty(t, resp.RefreshToken)

	w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice/roles", `{"roles":["`+roleID+`"]}`)
	require.Less(t, w.Code, 300, w.Body.String())
	assert.Equal(t, []any{"write:y"}, f.accessPermissions(t, refreshWith(f.r, resp.RefreshToken, nil)))
}

func TestUnstoredUserKeepsPerAudienceList(t *testing.T) {
	f := newStoreFixture(t)
	f.seedRoleUser(t)
	f.perms.Set(permAudA, []string{"per:audience"})
	form := url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"bob@example.com"},
		"password": {"x"}, "audience": {permAudA}, "scope": {"openid"},
	}
	assert.Equal(t, []any{"per:audience"}, f.accessPermissions(t, postTokenForm(f.r, form)))
}

func TestResourceServerDeleteDropsTokenPermissions(t *testing.T) {
	f := newStoreFixture(t)
	roleID := f.seedRoleUser(t)
	rs := f.post(t, "/api/v2/resource-servers", `{"identifier":"`+permAudA+`","name":"A"}`)
	require.NotEmpty(t, rs)
	assert.Equal(t, []any{"write:y", "read:x"}, f.accessPermissions(t, f.passwordFor(permAudA)))

	w := f.serve(http.MethodDelete, "/api/v2/resource-servers/"+rs, "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	w = f.serve(http.MethodGet, "/api/v2/roles/"+roleID+"/permissions", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.JSONEq(t, `[]`, w.Body.String())
	assert.NotContains(t, jwtClaims(t, decodeToken(t, f.passwordFor(permAudA)).AccessToken), "permissions")
}

// gen is the generation of the stored user subject, as a credential issued for
// it would record.
func (f *storeFixture) gen(subject string) uint64 {
	g, _ := f.store.UserGeneration(subject)
	return g
}
