package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/session"
)

const socialSubject = "google-oauth2|100000000000000000001"

// socialSession returns a router with the login page on, and the cookie of a
// session of socialSubject through connection.
func socialSession(t *testing.T, connection string) (chi.Router, *session.Store, *http.Cookie) {
	t.Helper()
	r, _, sessions, clk := newMFAPageRouter(t)
	id := sessions.StartLoginFor(session.Login{
		Subject: socialSubject, Name: "Alice@Example.com", Connection: connection, AuthTime: clk.Now(),
	})
	return r, sessions, &http.Cookie{Name: loginCookieName, Value: id}
}

func requireProfile(t *testing.T, claims map[string]any, email, nickname string) {
	t.Helper()
	assert.Equal(t, socialSubject, claims["sub"])
	assert.Equal(t, email, claims["email"])
	assert.Equal(t, email, claims["name"])
	assert.Equal(t, nickname, claims["nickname"])
	assert.Equal(t, true, claims["email_verified"])
}

// redirectFragment returns the fragment parameters of the redirect w.
func redirectFragment(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	frag, err := url.ParseQuery(loc.EscapedFragment())
	require.NoError(t, err)
	return frag
}

func TestAuthorize_ConnectionLookup(t *testing.T) {
	f := newStoreFixture(t)
	f.connection(t, "corp", "samlp")

	for name, tc := range map[string]struct {
		loginPage  bool
		connection string
		strategy   string
		reads      bool // Whether the stored connections are read, which copies them.
	}{
		"page on":       {true, "corp", "samlp", true},
		"page off":      {false, "corp", "", false},
		"no connection": {true, "", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			h := &AuthorizeHandler{Token: &TokenHandler{Mgmt: f.store}, LoginPage: tc.loginPage}
			strategy, ok := h.externalConnection(tc.connection)
			assert.Equal(t, tc.strategy, strategy)
			assert.Equal(t, tc.strategy != "", ok)
			allocs := testing.AllocsPerRun(10, func() { h.externalConnection(tc.connection) })
			assert.Equal(t, tc.reads, allocs > 0, "%v allocations", allocs)
		})
	}
}

func TestAuthorize_SocialSession(t *testing.T) {
	for name, tc := range map[string]struct{ connection, email, nickname string }{
		"external":      {"google-oauth2", "Alice@Example.com", "Alice"},
		"no connection": {"", "100000000000000000001@example.com", "100000000000000000001"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Run("code exchange and refresh", func(t *testing.T) {
				r, _, cookie := socialSession(t, tc.connection)
				code := appCode(t, loginPageAuthorize(r, cookie, nil))
				login := decodeToken(t, exchangeCode(r, code, ""))
				requireProfile(t, jwtClaims(t, login.IDToken), tc.email, tc.nickname)
				requireProfile(t, getUserinfo(t, r, login.AccessToken), tc.email, tc.nickname)

				refreshed := decodeToken(t, refreshWith(r, login.RefreshToken, nil))
				requireProfile(t, jwtClaims(t, refreshed.IDToken), tc.email, tc.nickname)
				requireProfile(t, getUserinfo(t, r, refreshed.AccessToken), tc.email, tc.nickname)
			})

			t.Run("id_token token", func(t *testing.T) {
				r, _, cookie := socialSession(t, tc.connection)
				frag := redirectFragment(t, loginPageAuthorize(r, cookie, url.Values{"response_type": {"id_token token"}, "nonce": {"n1"}}))
				requireProfile(t, jwtClaims(t, frag.Get("id_token")), tc.email, tc.nickname)
				requireProfile(t, getUserinfo(t, r, frag.Get("access_token")), tc.email, tc.nickname)
			})

			t.Run("token", func(t *testing.T) {
				r, _, cookie := socialSession(t, tc.connection)
				frag := redirectFragment(t, loginPageAuthorize(r, cookie, url.Values{"response_type": {"token"}}))
				requireProfile(t, getUserinfo(t, r, frag.Get("access_token")), tc.email, tc.nickname)
			})
		})
	}

	t.Run("step-up keeps the connection", func(t *testing.T) {
		r, sessions, cookie := socialSession(t, "google-oauth2")
		w := loginPageAuthorize(r, cookie, url.Values{"acr_values": {acrMultiFactor}})
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		page, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)

		done := mfaPostAs(r, cookie, page.Path, page.Query().Get("state"))
		fresh := loginCookieOf(t, done)
		assert.NotEqual(t, cookie.Value, fresh.Value)
		login, ok := sessions.Login(fresh.Value)
		require.True(t, ok)
		assert.Equal(t, "Alice@Example.com", login.Name)
		assert.Equal(t, "google-oauth2", login.Connection)
		requireProfile(t, exchangedIDClaims(t, r, appCode(t, done)), "Alice@Example.com", "Alice")
	})
}

func TestActivate_SocialSession(t *testing.T) {
	r, _, cookie := socialSession(t, "google-oauth2")
	web := decodeToken(t, exchangeCode(r, appCode(t, loginPageAuthorize(r, cookie, nil)), ""))

	dc, uc := startDevice(t, r, url.Values{"client_id": {"app"}, "scope": {"openid offline_access"}})
	confirm := postActivate(r, cookie, url.Values{"code": {uc}, "action": {"default"}})
	require.Equal(t, http.StatusOK, confirm.Code, confirm.Body.String())
	w := postActivate(r, cookie, url.Values{"state": {stateOf(t, confirm)}, "action": {"confirm"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	device := decodeToken(t, pollDevice(r, dc, "app"))
	requireProfile(t, jwtClaims(t, device.IDToken), "Alice@Example.com", "Alice")
	requireProfile(t, getUserinfo(t, r, device.AccessToken), "Alice@Example.com", "Alice")
	requireProfile(t, getUserinfo(t, r, web.AccessToken), "Alice@Example.com", "Alice")

	refreshed := decodeToken(t, refreshWith(r, device.RefreshToken, url.Values{"client_id": {"app"}}))
	requireProfile(t, jwtClaims(t, refreshed.IDToken), "Alice@Example.com", "Alice")
}
