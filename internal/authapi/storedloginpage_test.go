package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

const storedAlice = `{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","name":"Alice A","password":"Sup3r-secret!"}`

// pagePost submits the login form for the transaction id.
func (f *storeFixture) pagePost(id, username, password string) *httptest.ResponseRecorder {
	form := url.Values{"username": {username}, "password": {password}}
	req := httptest.NewRequest("POST", "/u/login?state="+url.QueryEscape(id), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

// authorizePage starts /authorize and returns the login transaction id.
func (f *storeFixture) authorizePage(t *testing.T, extra url.Values) string {
	t.Helper()
	return pageID(t, loginPageAuthorize(f.r, nil, extra))
}

// exchange trades the code in a login-page redirect for tokens.
func (f *storeFixture) exchange(t *testing.T, w *httptest.ResponseRecorder) tokenResponse {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, loc.String())
	return decodeToken(t, postTokenForm(f.r, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"},
	}))
}

func TestLoginPageWrongPassword(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	id := f.authorizePage(t, nil)
	w := f.pagePost(id, "alice@example.com", "nope-nope")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "Wrong email or password.")
	assert.Contains(t, w.Body.String(), `value="alice@example.com"`)
	assert.NotContains(t, w.Body.String(), "nope-nope")
	assert.Empty(t, w.Header().Get("Location"))
	// The transaction stays usable.
	f.exchange(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"))
}

func TestLoginPageStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.perms.Set(permAudA, []string{"per:audience"})
	f.seedRoleOn(t, "auth0|alice")
	id := f.authorizePage(t, url.Values{"audience": {permAudA}, "scope": {"openid"}})
	resp := f.exchange(t, f.pagePost(id, "Alice@Example.com", "Sup3r-secret!"))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))
	idc := jwtClaims(t, resp.IDToken)
	assert.Equal(t, "auth0|alice", idc["sub"])
	assert.Equal(t, "alice@example.com", idc["email"])
	assert.Equal(t, "Alice A", idc["name"])
	assert.Equal(t, []any{"read:x"}, jwtClaims(t, resp.AccessToken)["permissions"])
	assert.Equal(t, "Alice A", f.userinfo(t, resp.AccessToken)["name"])
	u := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	assert.Contains(t, u.Body.String(), `"logins_count":1`)
}

func TestLoginPageBlocked(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|bob","connection":"` + storeConn + `","email":"bob@example.com","password":"Sup3r-secret!","blocked":true}`)
	id := f.authorizePage(t, nil)
	w := f.pagePost(id, "bob@example.com", "Sup3r-secret!")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "user is blocked")
	assert.Empty(t, w.Header().Get("Location"))
}

func TestLoginPageUnstoredUnchanged(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	id := f.authorizePage(t, nil)
	resp := f.exchange(t, f.pagePost(id, "carol@example.com", "x"))
	assert.Equal(t, "carol@example.com", jwtClaims(t, resp.IDToken)["sub"])
}

func TestLoginPageOrganization(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.post(t, "/api/v2/organizations", `{"id":"org_abc","name":"acme"}`)
	f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
	r2 := f.post(t, "/api/v2/roles", `{"name":"OrgR"}`)
	f.post(t, "/api/v2/roles/"+r2+"/permissions", `{"permissions":[{"resource_server_identifier":"`+permAudA+`","permission_name":"read:x"}]}`)
	f.post(t, "/api/v2/organizations/org_abc/members/auth0%7Calice/roles", `{"roles":["`+r2+`"]}`)
	f.perms.Set(permAudA, []string{"per:audience"})
	id := f.authorizePage(t, url.Values{"audience": {permAudA}, "scope": {"openid"}, "organization": {"org_abc"}})
	resp := f.exchange(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"))
	ac := jwtClaims(t, resp.AccessToken)
	assert.Equal(t, "org_abc", ac["org_id"])
	assert.Equal(t, []any{"read:x"}, ac["permissions"])
}

func TestLoginPageThenMFA(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedRoleOn(t, "auth0|alice")
	f.perms.Set(permAudA, []string{"per:audience"})
	f.mfa.SetRequired(true)
	// The password grant challenges; the OTP step must mint the stored sub,
	// profile and permissions.
	w := postTokenForm(f.r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"},
		"password": {"Sup3r-secret!"}, "audience": {permAudA}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var ch mfaChallengeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	tok := ch.MFAToken
	resp := decodeToken(t, postTokenForm(f.r, mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}})))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))
	assert.Equal(t, []any{"read:x"}, jwtClaims(t, resp.AccessToken)["permissions"])
	assert.Equal(t, "Alice A", jwtClaims(t, resp.IDToken)["name"])
}

// seedRoleOn grants userID read:x on permAudA through a role.
func (f *storeFixture) seedRoleOn(t *testing.T, userID string) {
	t.Helper()
	role := f.post(t, "/api/v2/roles", `{"name":"R"}`)
	f.post(t, "/api/v2/roles/"+role+"/permissions", `{"permissions":[{"resource_server_identifier":"`+permAudA+`","permission_name":"read:x"}]}`)
	f.post(t, "/api/v2/users/"+url.PathEscape(userID)+"/roles", `{"roles":["`+role+`"]}`)
}

func TestActivateStoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedRoleOn(t, "auth0|alice")
	f.perms.Set(permAudA, []string{"per:audience"})
	dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}, "audience": {permAudA}, "scope": {"openid"}})
	w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code)
	state := stateOf(t, w)

	bad := postActivate(f.r, nil, url.Values{"state": {state}, "username": {"alice@example.com"}, "password": {"nope-nope"}, "action": {"default"}})
	assert.Equal(t, http.StatusOK, bad.Code)
	assert.Contains(t, bad.Body.String(), "Wrong email or password.")
	assert.Contains(t, bad.Body.String(), `value="alice@example.com"`)
	assert.NotContains(t, bad.Body.String(), "nope-nope")

	w = postActivate(f.r, nil, url.Values{"state": {state}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
	require.Contains(t, w.Body.String(), "Device Confirmation")
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
	require.Contains(t, w.Body.String(), "all set")

	resp := decodeToken(t, pollDevice(f.r, dc, "app"))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))
	assert.Equal(t, "auth0|alice", jwtClaims(t, resp.IDToken)["sub"])
	assert.Equal(t, "Alice A", jwtClaims(t, resp.IDToken)["name"])
	assert.Equal(t, []any{"read:x"}, jwtClaims(t, resp.AccessToken)["permissions"])
}

func TestActivateBlocked(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|bob","connection":"` + storeConn + `","email":"bob@example.com","blocked":true}`)
	_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"bob@example.com"}, "password": {"x"}, "action": {"default"}})
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "user is blocked")
}

// A typed name that equals a stored user_id is not a stored login: the
// password is not checked against that user, and nothing of the user leaks
// into the tokens.
func (f *storeFixture) requireNotStoredAlice(t *testing.T, resp tokenResponse) {
	t.Helper()
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken)) // The typed name itself.
	assert.NotContains(t, jwtClaims(t, resp.AccessToken), "permissions")
	idc := jwtClaims(t, resp.IDToken)
	assert.NotEqual(t, "Alice A", idc["name"])
}

func TestLoginPageUserIDTypedIsNotStored(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedRoleOn(t, "auth0|alice")
	id := f.authorizePage(t, url.Values{"audience": {permAudA}, "scope": {"openid"}})
	w := f.pagePost(id, "auth0|alice", "wrong-password")
	resp := f.exchange(t, w)
	f.requireNotStoredAlice(t, resp)
	// Nor does a refresh of that login turn into the stored user.
	assert.NotContains(t, f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "").Body.String(), `"logins_count":1`)
}

func TestActivateUserIDTypedIsNotStored(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedRoleOn(t, "auth0|alice")
	dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}, "audience": {permAudA}, "scope": {"openid"}})
	w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"auth0|alice"}, "password": {"wrong-password"}, "action": {"default"}})
	require.Contains(t, w.Body.String(), "Device Confirmation")
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
	require.Contains(t, w.Body.String(), "all set")
	f.requireNotStoredAlice(t, decodeToken(t, pollDevice(f.r, dc, "app")))
}

func TestPasswordGrantUserIDTypedIsNotStored(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedRoleOn(t, "auth0|alice")
	for _, grant := range []string{"password", realmGrant} {
		realm := ""
		if grant == realmGrant {
			realm = storeConn
		}
		form := url.Values{
			"grant_type": {grant}, "client_id": {"demo"}, "username": {"auth0|alice"}, "password": {"wrong-password"},
			"audience": {permAudA}, "scope": {"openid offline_access"}, "realm": {realm},
		}
		resp := decodeToken(t, postTokenForm(f.r, form))
		f.requireNotStoredAlice(t, resp)
		// The login gets no stored profile or roles, but a refresh decides
		// eligibility from the store by subject: blocking the stored user
		// refuses it, and unblocking lets it through, still unstored.
		f.serve(http.MethodPatch, "/api/v2/users/auth0%7Calice", `{"blocked":true}`)
		w := refreshWith(f.r, resp.RefreshToken, nil)
		require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		f.serve(http.MethodPatch, "/api/v2/users/auth0%7Calice", `{"blocked":false}`)
		w = refreshWith(f.r, resp.RefreshToken, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		f.requireNotStoredAlice(t, decodeToken(t, w))
	}
}
