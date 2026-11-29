package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

// TestRetainedGrantWithOrgRefusesFormerMember logs a stored user in with an
// organization, removes the membership, and then mints from each kept piece
// of state that carries the organization.
func TestRetainedGrantWithOrgRefusesFormerMember(t *testing.T) {
	const notMember = `{"error":"access_denied","error_description":"` + notMemberText + `"}`
	setup := func(t *testing.T, strict bool) (*storeFixture, string) {
		f := newStoreFixtureStrict(t, strict)
		f.create(storedAlice)
		org := f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
		f.post(t, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
		return f, org
	}
	leave := func(t *testing.T, f *storeFixture, org string) {
		w := f.serve(http.MethodDelete, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	}
	paths := map[string]func(t *testing.T) *httptest.ResponseRecorder{
		"code exchange": func(t *testing.T) *httptest.ResponseRecorder {
			f, org := setup(t, false)
			f.pkce.Put("code-org", pkce.Entry{ClientID: "app", Redirect: "https://app/cb", LoginHint: "auth0|alice", Stored: true, OrgID: org, OrgName: "acme"})
			leave(t, f, org)
			return postTokenForm(f.r, url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {"code-org"}, "redirect_uri": {"https://app/cb"}})
		},
		"refresh": func(t *testing.T) *httptest.ResponseRecorder {
			f, org := setup(t, false)
			f.sessions.RememberRefresh("rt-org", session.Grant{Subject: "auth0|alice", Stored: true, ClientID: "demo", Scope: "openid", OrgID: org})
			leave(t, f, org)
			return refreshWith(f.r, "rt-org", nil)
		},
		"strict refresh": func(t *testing.T) *httptest.ResponseRecorder {
			f, org := setup(t, true)
			f.sessions.RememberRefresh("rt-org", session.Grant{Subject: "auth0|alice", Stored: true, ClientID: "demo", Scope: "openid", OrgID: org})
			leave(t, f, org)
			got := refreshWith(f.r, "rt-org", nil)
			// The refusal did not consume the token: once the user is a member
			// again the same token refreshes.
			f.post(t, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
			assert.Equal(t, http.StatusOK, refreshWith(f.r, "rt-org", nil).Code)
			return got
		},
	}
	for name, run := range paths {
		t.Run(name, func(t *testing.T) {
			got := run(t)
			assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
			assert.JSONEq(t, notMember, got.Body.String())
		})
	}
}

func (f *storeFixture) block(t *testing.T, userID string, blocked bool) {
	t.Helper()
	body := `{"blocked":false}`
	if blocked {
		body = `{"blocked":true}`
	}
	w := f.serve(http.MethodPatch, "/api/v2/users/"+url.PathEscape(userID), body)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func (f *storeFixture) loginCount(t *testing.T) float64 {
	t.Helper()
	w := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	n, _ := got["logins_count"].(float64)
	return n
}

// pageLogin logs alice in on the login page and returns the redirect and the
// session cookie.
func (f *storeFixture) pageLogin(t *testing.T) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	id := f.authorizePage(t, nil)
	w := f.pagePost(id, "alice@example.com", "Sup3r-secret!")
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	return w, loginCookieOf(t, w)
}

func TestSessionReuseRefusesBlockedStoredUser(t *testing.T) {
	for name, extra := range map[string]url.Values{
		"prompt none":  {"prompt": {"none"}},
		"live session": nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			_, cookie := f.pageLogin(t)

			ok := loginPageAuthorize(f.r, cookie, extra)
			require.Equal(t, http.StatusFound, ok.Code)
			assert.Contains(t, ok.Header().Get("Location"), "code=")

			f.block(t, "auth0|alice", true)
			w := loginPageAuthorize(f.r, cookie, extra)
			require.Equal(t, http.StatusFound, w.Code)
			loc, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "unauthorized", loc.Query().Get("error"))
			assert.Equal(t, "user is blocked", loc.Query().Get("error_description"))
			assert.Equal(t, "s1", loc.Query().Get("state"))
			assert.Empty(t, loc.Query().Get("code"))
		})
	}
}

func TestSessionReuseRefusesDeletedStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	_, cookie := f.pageLogin(t)
	w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	got := loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}})
	loc, err := url.Parse(got.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "unauthorized", loc.Query().Get("error"))
}

func TestActivateLiveSessionRefusesBlockedStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	_, cookie := f.pageLogin(t)
	f.block(t, "auth0|alice", true)
	_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	w := postActivate(f.r, cookie, url.Values{"code": {uc}, "action": {"default"}})
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "user is blocked")
	assert.NotContains(t, w.Body.String(), "Device Confirmation")
}

func TestCodeExchangeRefusesUserBlockedAfterLogin(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	w, _ := f.pageLogin(t)
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	f.block(t, "auth0|alice", true)
	got := postTokenForm(f.r, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://app/cb"},
	})
	assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
	assert.JSONEq(t, blockedMessage, got.Body.String())
}

func TestDevicePollRefusesUserBlockedAfterApproval(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code)
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
	require.Contains(t, w.Body.String(), "Device Confirmation")
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
	require.Contains(t, w.Body.String(), "all set")
	f.block(t, "auth0|alice", true)
	got := pollDevice(f.r, dc, "app")
	assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
	assert.JSONEq(t, blockedMessage, got.Body.String())
}

// The fixture does not wire OnUserDelete, so the grant outlives the user, as
// when the Auth API is mounted without the session cleanup.
func TestRefreshOfDeletedUserIsRefused(t *testing.T) {
	for name, strict := range map[string]bool{"lenient": false, "strict": true} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixtureStrict(t, strict)
			f.create(storedAlice)
			tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
			require.NotEmpty(t, tok.RefreshToken)
			w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

			got := refreshWith(f.r, tok.RefreshToken, nil)
			assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
			assert.JSONEq(t, blockedMessage, got.Body.String())
			if strict {
				// A refused token is not consumed: it is refused again, not reported reused.
				again := refreshWith(f.r, tok.RefreshToken, nil)
				assert.Equal(t, http.StatusUnauthorized, again.Code, again.Body.String())
			}
		})
	}
}

func TestStrictRefreshOfBlockedUserKeepsToken(t *testing.T) {
	f := newStoreFixtureStrict(t, true)
	f.create(storedAlice)
	tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
	require.NotEmpty(t, tok.RefreshToken)

	f.block(t, "auth0|alice", true)
	w := refreshWith(f.r, tok.RefreshToken, nil)
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	assert.JSONEq(t, blockedMessage, w.Body.String())

	f.block(t, "auth0|alice", false)
	assert.Equal(t, http.StatusOK, refreshWith(f.r, tok.RefreshToken, nil).Code, "the refused refresh must not burn the token")
}

func TestMFALoginCountedOnce(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.mfa.SetRequired(true)
	w := postTokenForm(f.r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Equal(t, float64(0), f.loginCount(t), "a challenge is not a login")
	var ch mfaChallengeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	decodeToken(t, postTokenForm(f.r, mfaGrantForm(grantMFAOTP, ch.MFAToken, url.Values{"otp": {mfa.AcceptedOTP}})))
	assert.Equal(t, float64(1), f.loginCount(t))
}

func TestMFAGrantRefusesUserBlockedAfterChallenge(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.mfa.SetRequired(true)
	w := postTokenForm(f.r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var ch mfaChallengeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	f.block(t, "auth0|alice", true)
	got := postTokenForm(f.r, mfaGrantForm(grantMFAOTP, ch.MFAToken, url.Values{"otp": {mfa.AcceptedOTP}}))
	assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
	assert.JSONEq(t, blockedMessage, got.Body.String())
	assert.Equal(t, float64(0), f.loginCount(t))
}

func TestLoginPageOrgRefusalNotCounted(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.post(t, "/api/v2/organizations", `{"id":"org_abc","name":"acme"}`)
	id := f.authorizePage(t, url.Values{"organization": {"org_abc"}})
	w := f.pagePost(id, "alice@example.com", "Sup3r-secret!")
	require.Equal(t, http.StatusFound, w.Code)
	assert.Contains(t, w.Header().Get("Location"), "access_denied")
	assert.Equal(t, float64(0), f.loginCount(t))
}
