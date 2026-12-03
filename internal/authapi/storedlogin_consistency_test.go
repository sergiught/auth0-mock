package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user deleted, or deleted and created again, between the password check
// and the mint must not get tokens, and a new user's login counters stay as
// they were: the login is minted at the generation read
// with the password check, which the mint then finds stale.
func TestUserChangedAfterPasswordCheckGetsNoTokens(t *testing.T) {
	const realm = "http://auth0.com/oauth/grant-type/password-realm"
	change := map[string]func(f *storeFixture, t *testing.T){
		"deleted": func(f *storeFixture, t *testing.T) {
			w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		},
		"recreated": func(f *storeFixture, t *testing.T) {
			w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			f.create(storedAlice)
		},
	}
	noTokens := func(t *testing.T, w *httptest.ResponseRecorder) {
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), "access_token")
	}
	paths := map[string]func(t *testing.T, f *storeFixture){
		"password grant": func(t *testing.T, f *storeFixture) {
			noTokens(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
		},
		"password-realm grant": func(t *testing.T, f *storeFixture) {
			noTokens(t, f.grant(realm, "alice@example.com", "Sup3r-secret!", storeConn))
		},
		"login page": func(t *testing.T, f *storeFixture) {
			w := f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!")
			loc, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			code := loc.Query().Get("code")
			if code == "" {
				return // Refused before a code was issued.
			}
			noTokens(t, postTokenForm(f.r, url.Values{
				"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"},
			}))
		},
		"activate": func(t *testing.T, f *storeFixture) {
			dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
			w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
			require.Equal(t, http.StatusOK, w.Code)
			w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
			if m := stateRe.FindStringSubmatch(w.Body.String()); m != nil {
				postActivate(f.r, nil, url.Values{"state": {m[1]}, "action": {"confirm"}})
			}
			noTokens(t, pollDevice(f.r, dc, "app"))
		},
	}
	for _, strict := range []bool{false, true} {
		mode := map[bool]string{false: "lenient", true: "strict"}[strict]
		for pname, run := range paths {
			for cname, apply := range change {
				t.Run(mode+"/"+pname+"/"+cname, func(t *testing.T) {
					f := newStoreFixtureStrict(t, strict)
					f.create(storedAlice)
					afterStoredLogin = func() {
						afterStoredLogin = func() {}
						apply(f, t)
					}
					t.Cleanup(func() { afterStoredLogin = func() {} })
					run(t, f)
					if cname == "recreated" {
						w := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						var u map[string]any
						require.NoError(t, json.Unmarshal(w.Body.Bytes(), &u))
						assert.Empty(t, u["logins_count"], "the new user is not counted")
						assert.Empty(t, u["last_login"])
						assert.Empty(t, u["last_ip"])
					}
				})
			}
		}
	}
}

// The generation a stored login carries is the one read with the password
// check.
func TestAuthenticateLoginReturnsTheGenerationOfTheCheckedUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	u, found, ok := f.store.AuthenticateLogin(storeConn, "alice@example.com", "Sup3r-secret!")
	require.True(t, found)
	require.True(t, ok)
	assert.Equal(t, f.gen("auth0|alice"), u.Gen)
	assert.NotZero(t, u.Gen)
	_, _, ok = f.store.AuthenticateLogin(storeConn, "alice@example.com", "wrong")
	assert.False(t, ok)
}

// An organization whose name starts with org_ is found by that name; an id
// match wins over a name match.
func TestOrganizationOrgPrefixedNames(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	named := f.post(t, "/api/v2/organizations", `{"name":"org_acme"}`)
	require.NotEqual(t, "org_acme", named)

	id, name, ok := f.store.Organization("org_acme")
	require.True(t, ok)
	assert.Equal(t, named, id)
	assert.Equal(t, "org_acme", name)
	id, _, ok = f.store.Organization(named)
	require.True(t, ok)
	assert.Equal(t, named, id)

	// Token-exchange into it: a non-member is refused, a member gets the real id.
	exchange := func() *httptest.ResponseRecorder {
		return postTokenForm(f.r, url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"demo"}, "subject_token": {"auth0|alice"},
			"subject_token_type": {"urn:acme:legacy"}, "audience": {"https://api/"}, "organization": {"org_acme"},
		})
	}
	got := exchange()
	assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
	assert.Contains(t, got.Body.String(), notMemberText)
	f.post(t, "/api/v2/organizations/"+named+"/members", `{"members":["auth0|alice"]}`)
	got = exchange()
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	assert.Equal(t, named, jwtClaims(t, decodeToken(t, got).AccessToken)["org_id"])
	assert.Equal(t, "org_acme", jwtClaims(t, decodeToken(t, got).AccessToken)["org_name"])
}

// A name that equals another organization's id loses to that id.
func TestOrganizationIDWinsOverName(t *testing.T) {
	f := newStoreFixture(t)
	first := f.post(t, "/api/v2/organizations", `{"name":"first"}`)
	f.post(t, "/api/v2/organizations", `{"name":"`+first+`"}`)
	id, name, ok := f.store.Organization(first)
	require.True(t, ok)
	assert.Equal(t, first, id)
	assert.Equal(t, "first", name)
}

// A login that differs from a stored user's email or username only in letter
// case is still a login of that user: the password is checked and the subject
// is the user_id, never the typed name.
func TestLoginNameCaseVariantsAreStoredLogins(t *testing.T) {
	const realm = "http://auth0.com/oauth/grant-type/password-realm"
	for _, name := range []string{"ALICE@Example.COM", " Alice@example.com ", "AliceU", "ALICEU"} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(`{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","username":"aliceU","password":"Sup3r-secret!"}`)
			for gname, grant := range map[string]func(pw string) *httptest.ResponseRecorder{
				"password": func(pw string) *httptest.ResponseRecorder { return f.grant("password", name, pw, "") },
				"realm":    func(pw string) *httptest.ResponseRecorder { return f.grant(realm, name, pw, storeConn) },
			} {
				bad := grant("wrong-password")
				assert.Equal(t, http.StatusForbidden, bad.Code, gname+": "+bad.Body.String())
				good := grant("Sup3r-secret!")
				require.Equal(t, http.StatusOK, good.Code, gname+": "+good.Body.String())
				assert.Equal(t, "auth0|alice", jwtClaims(t, decodeToken(t, good).AccessToken)["sub"], gname)
			}
			// The login page: a wrong password gets no code, the right one does.
			w := f.pagePost(f.authorizePage(t, nil), name, "wrong-password")
			assert.NotContains(t, w.Header().Get("Location"), "code=")
			w = f.pagePost(f.authorizePage(t, nil), name, "Sup3r-secret!")
			assert.Contains(t, w.Header().Get("Location"), "code=")
		})
	}
}

// Two users of a connection cannot differ only in the case of their email or
// username, whether created by POST /users or by signup.
func TestUserNamesDifferingOnlyInCaseConflict(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","username":"aliceU","password":"Sup3r-secret!"}`)
	for body, field := range map[string]string{
		`{"connection":"` + storeConn + `","email":"ALICE@Example.com","password":"Sup3r-secret!"}`:                     "email",
		`{"connection":"` + storeConn + `","email":"other@example.com","username":"ALICEU","password":"Sup3r-secret!"}`: "username",
	} {
		w := f.serve(http.MethodPost, "/api/v2/users", body)
		assert.Equal(t, http.StatusConflict, w.Code, field+": "+w.Body.String())
	}
	w := f.signup(`{"client_id":"x","email":"ALICE@example.com","password":"P4ss!","connection":"` + storeConn + `"}`)
	assert.GreaterOrEqual(t, w.Code, 400, w.Body.String())
	assert.NotContains(t, w.Body.String(), "_id")
}
