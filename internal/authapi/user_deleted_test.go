package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

// deletedFixture mounts the Auth API with real stores and a UserDeleted hook
// the test flips. The hook runs after each credential is saved, so flipping it
// before the request is the same state as a delete that landed between the
// request resolving its user and saving: ForgetSubject found nothing, and only
// the recheck can catch it.
type deletedFixture struct {
	r        chi.Router
	sessions *session.Store
	pkce     *pkce.Store
	mfa      *mfa.Store
	gone     atomic.Bool
	checks   atomic.Int32
}

func newDeletedFixture(t *testing.T, strict bool) *deletedFixture {
	t.Helper()
	ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	require.NoError(t, err)
	f := &deletedFixture{sessions: session.NewStore(), pkce: pkce.NewStore(), mfa: mfa.NewStore()}
	f.r = chi.NewRouter()
	Mount(Deps{
		Router: f.r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: zerolog.Nop(), Sessions: f.sessions, PKCE: f.pkce, MFA: f.mfa, TokenEndpointStrict: strict,
		UserDeleted: func(string) bool { f.checks.Add(1); return f.gone.Load() },
	})
	return f
}

func (f *deletedFixture) token(form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

func requireGrantRefused(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"invalid_grant"`)
	assert.NotContains(t, w.Body.String(), "access_token")
	assert.NotContains(t, w.Body.String(), "refresh_token")
}

func deletedPasswordForm() url.Values {
	return url.Values{
		"grant_type": {"password"}, "client_id": {"app"}, "username": {"auth0|u1"},
		"password": {"pw"}, "scope": {"openid offline_access"},
	}
}

func TestUserDeletedAfterSave_PasswordGrant(t *testing.T) {
	for _, strict := range []bool{false, true} {
		f := newDeletedFixture(t, strict)
		require.Equal(t, http.StatusOK, f.token(deletedPasswordForm()).Code, "user exists: issues normally")
		f.gone.Store(true)
		requireGrantRefused(t, f.token(deletedPasswordForm()))
	}
}

func TestUserDeletedAfterSave_RefreshRotation(t *testing.T) {
	f := newDeletedFixture(t, true)
	w := f.token(deletedPasswordForm())
	require.Equal(t, http.StatusOK, w.Code)
	rt := jsonField(t, w, "refresh_token")
	f.gone.Store(true)
	requireGrantRefused(t, f.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}))
}

func TestUserDeletedAfterSave_MFAChallenge(t *testing.T) {
	f := newDeletedFixture(t, false)
	f.mfa.SetRequired(true)
	f.gone.Store(true)
	w := f.token(deletedPasswordForm())
	requireGrantRefused(t, w)
	assert.NotContains(t, w.Body.String(), "mfa_token")
}

func TestUserDeletedAfterSave_AuthorizationCode(t *testing.T) {
	f := newDeletedFixture(t, false)
	f.gone.Store(true)
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s&login_hint=auth0%7Cu1", nil))
	loc := location(t, w)
	assert.Empty(t, loc.Query().Get("code"))
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, "s", loc.Query().Get("state"))
}

func TestUserDeletedAfterSave_DeviceCode(t *testing.T) {
	f := newDeletedFixture(t, false)
	f.gone.Store(true)
	req := httptest.NewRequest(http.MethodPost, "/oauth/device/code", strings.NewReader("client_id=app"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	assert.NotContains(t, w.Body.String(), "device_code")
}

// A user never stored (hook false) keeps the mock's accept-any-subject
// behaviour on every path.
func TestUserDeletedAfterSave_NeverDeletedUnaffected(t *testing.T) {
	f := newDeletedFixture(t, false)
	assert.Equal(t, http.StatusOK, f.token(deletedPasswordForm()).Code)
	assert.Positive(t, f.checks.Load(), "the recheck ran")
}

// forgetDeleted drops every kind of credential saved for the subject and
// leaves other subjects alone.
func TestForgetDeletedDropsEveryCredential(t *testing.T) {
	f := newDeletedFixture(t, false)
	h := &TokenHandler{Sessions: f.sessions, Devices: f.sessions, PKCE: f.pkce, MFA: f.mfa, UserDeleted: func(s string) bool { return s == "auth0|u1" }}
	devs := map[string]string{}
	for _, sub := range []string{"auth0|u1", "auth0|u2"} {
		f.sessions.RememberRefresh("rt-"+sub, session.Grant{Subject: sub})
		f.pkce.Put("code-"+sub, pkce.Entry{LoginHint: sub, ClientID: "app"})
		devs[sub] = f.sessions.StartDevice(session.Device{ClientID: "app", Subject: sub, Status: session.DeviceApproved, Expires: time.Now().Add(time.Hour)}).DeviceCode
	}
	f.mfa.Issue(mfa.Context{Subject: "auth0|u1", ClientID: "app"})

	assert.False(t, h.forgetDeleted("auth0|u2"))
	require.True(t, h.forgetDeleted("auth0|u1"))

	_, ok := f.sessions.Refresh("rt-auth0|u1")
	assert.False(t, ok)
	assert.True(t, f.sessions.RefreshForgotten("rt-auth0|u1"))
	assert.True(t, f.pkce.Forgotten("code-auth0|u1"))
	_, res := f.sessions.PollDevice(devs["auth0|u1"], "app", time.Now())
	assert.Equal(t, session.PollUnknown, res)

	_, ok = f.sessions.Refresh("rt-auth0|u2")
	assert.True(t, ok)
	_, ok = f.pkce.Consume("code-auth0|u2")
	assert.True(t, ok)
	_, res = f.sessions.PollDevice(devs["auth0|u2"], "app", time.Now())
	assert.Equal(t, session.PollApproved, res)
}

func jsonField(t *testing.T, w *httptest.ResponseRecorder, key string) string {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m))
	v, _ := m[key].(string)
	require.NotEmpty(t, v, w.Body.String())
	return v
}

// Every grant that puts a user's sub in a token response must refuse a user
// deleted by then, even when it saves no credential (strict mode without
// offline_access), because the check sits on the shared response path, not on
// the credential save. The user is flipped to deleted after any setup request,
// just before the grant under test.
func TestUserDeletedBeforeResponse_EveryUserGrant(t *testing.T) {
	cases := []struct {
		name string
		desc string
		run  func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder
	}{
		{"password", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			f.gone.Store(true)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			return f.token(form)
		}},
		{"password-realm", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			f.gone.Store(true)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			form.Set("grant_type", "http://auth0.com/oauth/grant-type/password-realm")
			form.Set("realm", "Username-Password-Authentication")
			return f.token(form)
		}},
		{"passwordless-otp", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			f.gone.Store(true)
			return f.token(url.Values{"grant_type": {grantPasswordlessOTP}, "client_id": {"app"}, "realm": {"email"}, "username": {"a@example.com"}, "otp": {"000000"}, "scope": {"openid"}})
		}},
		{"token-exchange", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			f.gone.Store(true)
			return f.token(exchangeForm("user-123", nil))
		}},
		{"authorization_code", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			f.r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
				"/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope=openid&login_hint=auth0%7Cu1", nil))
			code := location(t, w).Query().Get("code")
			require.NotEmpty(t, code)
			f.gone.Store(true)
			return f.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"}})
		}},
		{"device_code", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/oauth/device/code", strings.NewReader("client_id=app&scope=openid"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			f.r.ServeHTTP(w, req)
			dc := jsonField(t, w, "device_code")
			f.gone.Store(true)
			return f.token(url.Values{"grant_type": {grantDeviceCode}, "client_id": {"app"}, "device_code": {dc}})
		}},
		{"refresh_token", errUnknownRefreshToken, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			form := deletedPasswordForm()
			form.Set("scope", "openid offline_access")
			rt := jsonField(t, f.token(form), "refresh_token")
			f.gone.Store(true)
			return f.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}})
		}},
		{"mfa-otp", errWrongCredentials, func(t *testing.T, f *deletedFixture) *httptest.ResponseRecorder {
			f.mfa.SetRequired(true)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			tok := jsonField(t, f.token(form), "mfa_token")
			f.gone.Store(true)
			return f.token(mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}}))
		}},
	}
	for _, strict := range []bool{false, true} {
		for _, c := range cases {
			t.Run(c.name+"/strict="+strconv.FormatBool(strict), func(t *testing.T) {
				f := newDeletedFixture(t, strict)
				w := c.run(t, f)
				require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
				var body struct {
					Error            string `json:"error"`
					ErrorDescription string `json:"error_description"`
				}
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
				assert.Equal(t, "invalid_grant", body.Error)
				assert.Equal(t, c.desc, body.ErrorDescription)
				assert.NotContains(t, w.Body.String(), "access_token")
			})
		}
	}
}
