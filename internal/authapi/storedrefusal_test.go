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
			f.pkce.Put("code-org", pkce.Entry{ClientID: "app", Redirect: "https://app/cb", LoginHint: "auth0|alice", Gen: f.gen("auth0|alice"), OrgID: org, OrgName: "acme"})
			leave(t, f, org)
			return postTokenForm(f.r, url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {"code-org"}, "redirect_uri": {"https://app/cb"}})
		},
		"refresh": func(t *testing.T) *httptest.ResponseRecorder {
			f, org := setup(t, false)
			f.sessions.RememberRefresh("rt-org", session.Grant{Subject: "auth0|alice", Gen: f.gen("auth0|alice"), ClientID: "demo", Scope: "openid", OrgID: org})
			leave(t, f, org)
			return refreshWith(f.r, "rt-org", nil)
		},
		"strict refresh": func(t *testing.T) *httptest.ResponseRecorder {
			f, org := setup(t, true)
			f.sessions.RememberRefresh("rt-org", session.Grant{Subject: "auth0|alice", Gen: f.gen("auth0|alice"), ClientID: "demo", Scope: "openid", OrgID: org})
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
	assert.Equal(t, "login_required", loc.Query().Get("error"), "a deleted user's session is not live")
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
			assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
			assert.Contains(t, got.Body.String(), "invalid_grant")
			if strict {
				// A refused token is not consumed: it is refused again, not reported reused.
				again := refreshWith(f.r, tok.RefreshToken, nil)
				assert.Equal(t, http.StatusForbidden, again.Code, again.Body.String())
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

func (f *storeFixture) mfaToken(t *testing.T) string {
	t.Helper()
	f.mfa.SetRequired(true)
	w := postTokenForm(f.r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var ch mfaChallengeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	return ch.MFAToken
}

// A refused user changes no MFA state: after unblocking, the same challenge
// finishes the login.
func TestMFARefusedUserChangesNoMFAState(t *testing.T) {
	steps := map[string]func(f *storeFixture, tok string) *httptest.ResponseRecorder{
		"associate": func(f *storeFixture, tok string) *httptest.ResponseRecorder {
			return associateJSON(f.r, tok, `{"authenticator_types":["otp"]}`)
		},
		"challenge": func(f *storeFixture, tok string) *httptest.ResponseRecorder {
			return postChallenge(f.r, url.Values{"mfa_token": {tok}, "challenge_type": {"otp"}})
		},
		"otp grant": func(f *storeFixture, tok string) *httptest.ResponseRecorder {
			return postTokenForm(f.r, mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}}))
		},
		"recovery grant": func(f *storeFixture, tok string) *httptest.ResponseRecorder {
			return postTokenForm(f.r, mfaGrantForm(grantMFARecovery, tok, url.Values{"recovery_code": {mfa.AcceptedRecoveryCode}}))
		},
	}
	for name, step := range steps {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			tok := f.mfaToken(t)
			f.block(t, "auth0|alice", true)
			got := step(f, tok)
			assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
			assert.Contains(t, got.Body.String(), blockedText)
			_, _, enrolled := f.mfa.Lookup(mfa.Context{Subject: "auth0|alice"})
			assert.False(t, enrolled, "a refused request enrolled the user")

			f.block(t, "auth0|alice", false)
			ok := postTokenForm(f.r, mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}}))
			assert.Equal(t, http.StatusOK, ok.Code, "the challenge was consumed: "+ok.Body.String())
		})
	}
}

func TestStrictRefreshOfBlockedUserKeepsReuseDetection(t *testing.T) {
	f := newStoreFixtureStrict(t, true)
	f.create(storedAlice)
	tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
	require.NotEmpty(t, tok.RefreshToken)
	rotated := decodeToken(t, refreshWith(f.r, tok.RefreshToken, nil))
	require.NotEmpty(t, rotated.RefreshToken)
	f.block(t, "auth0|alice", true)

	// A replay of the rotated token revokes the chain, as for any user.
	replay := refreshWith(f.r, tok.RefreshToken, nil)
	assert.Equal(t, http.StatusForbidden, replay.Code, replay.Body.String())
	assert.Contains(t, replay.Body.String(), "invalid_grant")

	f.block(t, "auth0|alice", false)
	revoked := refreshWith(f.r, rotated.RefreshToken, nil)
	assert.Equal(t, http.StatusForbidden, revoked.Code, "the chain was not revoked: "+revoked.Body.String())
}

func TestStrictRefreshOfBlockedUserWrongClientGetsBindingError(t *testing.T) {
	f := newStoreFixtureStrict(t, true)
	f.create(storedAlice)
	tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
	f.block(t, "auth0|alice", true)
	got := postTokenForm(f.r, url.Values{"grant_type": {"refresh_token"}, "client_id": {"other"}, "refresh_token": {tok.RefreshToken}})
	assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
	assert.Contains(t, got.Body.String(), "invalid_grant")
	assert.NotContains(t, got.Body.String(), blockedText)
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

func TestTokenExchangeChecksStoredUserOrgMembership(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	org := f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
	exchange := func(subject, organization string) *httptest.ResponseRecorder {
		return postTokenForm(f.r, exchangeForm(subject, url.Values{"organization": {organization}}))
	}

	// A stored user who is not a member is refused, by id or by name.
	for _, o := range []string{org, "acme"} {
		got := exchange("auth0|alice", o)
		assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
		assert.JSONEq(t, `{"error":"access_denied","error_description":"`+notMemberText+`"}`, got.Body.String())
	}
	// A subject that is no stored user keeps the old behaviour.
	assert.Equal(t, http.StatusOK, exchange("someone-else", org).Code)
	// A member gets the organization claims.
	f.post(t, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
	assert.Equal(t, http.StatusOK, exchange("auth0|alice", org).Code)
	// A blocked stored user is refused like at every other mint.
	f.block(t, "auth0|alice", true)
	assert.Equal(t, http.StatusUnauthorized, exchange("auth0|alice", org).Code)
}

func TestRefusedCodeExchangeKeepsCode(t *testing.T) {
	for _, strict := range []bool{false, true} {
		f := newStoreFixtureStrict(t, strict)
		f.create(storedAlice)
		w, _ := f.pageLogin(t)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://app/cb"}}
		f.block(t, "auth0|alice", true)
		got := postTokenForm(f.r, form)
		require.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
		f.block(t, "auth0|alice", false)
		got = postTokenForm(f.r, form)
		assert.Equal(t, http.StatusOK, got.Code, "the refusal consumed the code: "+got.Body.String())
		if strict {
			// Once redeemed, the code is single use.
			assert.Equal(t, http.StatusForbidden, postTokenForm(f.r, form).Code)
		}
	}
}

func TestRefusedDevicePollKeepsDeviceCode(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code)
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
	require.Contains(t, w.Body.String(), "all set")
	f.block(t, "auth0|alice", true)
	require.Equal(t, http.StatusUnauthorized, pollDevice(f.r, dc, "app").Code)
	f.block(t, "auth0|alice", false)
	got := pollDevice(f.r, dc, "app")
	assert.Equal(t, http.StatusOK, got.Code, "the refusal consumed the device code: "+got.Body.String())
}

// Eligibility comes from the store as it is now, not from the Stored marker a
// grant carried: a grant made before the user existed is refused once the
// user is blocked.
func TestRefreshGrantIssuedBeforeUserExistedIsRefusedWhenBlocked(t *testing.T) {
	for _, strict := range []bool{false, true} {
		f := newStoreFixtureStrict(t, strict)
		f.sessions.RememberRefresh("rt-early", session.Grant{Subject: "auth0|alice", ClientID: "demo", Scope: "openid"})
		f.create(storedAlice)
		f.block(t, "auth0|alice", true)
		got := refreshWith(f.r, "rt-early", nil)
		assert.Equal(t, http.StatusUnauthorized, got.Code, got.Body.String())
		assert.JSONEq(t, blockedMessage, got.Body.String())
	}
}
