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
	"github.com/sergiught/auth0-mock/internal/testkit"
)

// genFixture mounts the Auth API with real stores and a UserGeneration hook
// the test drives. Every subject shares one generation: 0 is a subject never
// stored. Vanish makes the next lookup see the user and then delete it, which
// is a delete landing between a request resolving its user and its response.
type genFixture struct {
	r        chi.Router
	sessions *session.Store
	pkce     *pkce.Store
	mfa      *mfa.Store
	gen      atomic.Uint64
	vanish   atomic.Bool
}

func newGenFixture(t *testing.T, strict bool, tweak ...func(*Deps)) *genFixture {
	t.Helper()
	ks := testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	f := &genFixture{sessions: session.NewStore(), pkce: pkce.NewStore(), mfa: mfa.NewStore()}
	f.r = chi.NewRouter()
	d := Deps{
		Router: f.r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: zerolog.Nop(), Sessions: f.sessions, PKCE: f.pkce, MFA: f.mfa, TokenEndpointStrict: strict,
		UserGeneration: func(string) (uint64, bool) {
			g := f.gen.Load()
			if f.vanish.CompareAndSwap(true, false) {
				f.gen.Store(0)
			}
			return g, g != 0
		},
	}
	for _, fn := range tweak {
		fn(&d)
	}
	Mount(d)
	return f
}

func (f *genFixture) token(form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

func (f *genFixture) get(path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

func (f *genFixture) deviceCode() *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/device/code", strings.NewReader("client_id=app&scope=openid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

func deletedPasswordForm() url.Values {
	return url.Values{
		"grant_type": {"password"}, "client_id": {"app"}, "username": {"auth0|u1"},
		"password": {"pw"}, "scope": {"openid offline_access"},
	}
}

func jsonField(t *testing.T, w *httptest.ResponseRecorder, key string) string {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m))
	v, _ := m[key].(string)
	require.NotEmpty(t, v, w.Body.String())
	return v
}

// genMode is what happens to the stored user between issuing a credential
// and using it.
type genMode struct {
	name  string
	start uint64 // The generation when the test starts.
	act   func(f *genFixture)
	// RefusesResolved reports whether a grant that resolves its user in the
	// request (a password-style login) is refused. A deleted id is just an
	// unstored subject again, and a recreated one a new user, so only a delete
	// landing during the request refuses it.
	refusesResolved bool
	// RefusesIssued reports whether a credential issued before act is refused.
	refusesIssued bool
}

var genModes = []genMode{
	{name: "never-stored", start: 0, act: func(*genFixture) {}},
	{name: "deleted", start: 1, act: func(f *genFixture) { f.gen.Store(0) }, refusesIssued: true},
	{name: "recreated", start: 1, act: func(f *genFixture) { f.gen.Store(2) }, refusesIssued: true},
	{name: "deleted-during-request", start: 1, act: func(f *genFixture) { f.vanish.Store(true) }, refusesResolved: true, refusesIssued: true},
}

// Every /oauth/token grant that puts a user's sub in a response, under each
// genMode: a credential issued for a stored user is refused once the user is
// deleted or created again, a delete landing during the request refuses even
// a grant that saves no credential (strict mode without offline_access), and
// a subject never stored is unaffected. Refusals keep each grant's error text.
func TestUserDeletedBeforeResponse_EveryUserGrant(t *testing.T) {
	cases := []struct {
		name     string
		desc     string
		resolves bool // The user is resolved by the request itself.
		// Ok checks a grant that is not refused; nil means it returns tokens.
		ok  func(t *testing.T, w *httptest.ResponseRecorder)
		run func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder
	}{
		{name: "password", desc: errWrongCredentials, resolves: true, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			act(f)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			return f.token(form)
		}},
		{name: "password-realm", desc: errWrongCredentials, resolves: true, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			act(f)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			form.Set("grant_type", "http://auth0.com/oauth/grant-type/password-realm")
			form.Set("realm", "Username-Password-Authentication")
			return f.token(form)
		}},
		{name: "passwordless-otp", desc: errWrongCredentials, resolves: true, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			act(f)
			return f.token(url.Values{"grant_type": {grantPasswordlessOTP}, "client_id": {"app"}, "realm": {"email"}, "username": {"a@example.com"}, "otp": {"000000"}, "scope": {"openid"}})
		}},
		{name: "token-exchange", desc: errWrongCredentials, resolves: true, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			act(f)
			return f.token(exchangeForm("user-123", nil))
		}},
		{name: "mfa-challenge", desc: errWrongCredentials, resolves: true, ok: func(t *testing.T, w *httptest.ResponseRecorder) {
			assert.Equal(t, "mfa_required", jsonField(t, w, "error"))
			jsonField(t, w, "mfa_token")
		}, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			f.mfa.SetRequired(true)
			act(f)
			return f.token(deletedPasswordForm())
		}},
		{name: "authorization_code", desc: errWrongCredentials, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			code := location(t, f.get("/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope=openid&login_hint=auth0%7Cu1")).Query().Get("code")
			require.NotEmpty(t, code)
			act(f)
			return f.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"}})
		}},
		{name: "device_code", desc: errWrongCredentials, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			dc := jsonField(t, f.deviceCode(), "device_code")
			act(f)
			return f.token(url.Values{"grant_type": {grantDeviceCode}, "client_id": {"app"}, "device_code": {dc}})
		}},
		{name: "refresh_token", desc: errUnknownRefreshToken, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			rt := jsonField(t, f.token(deletedPasswordForm()), "refresh_token")
			act(f)
			return f.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}})
		}},
		{name: "mfa-otp", desc: errWrongCredentials, run: func(t *testing.T, f *genFixture, act func(*genFixture)) *httptest.ResponseRecorder {
			f.mfa.SetRequired(true)
			form := deletedPasswordForm()
			form.Set("scope", "openid")
			tok := jsonField(t, f.token(form), "mfa_token")
			act(f)
			return f.token(mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}}))
		}},
	}
	for _, m := range genModes {
		for _, strict := range []bool{false, true} {
			for _, c := range cases {
				t.Run(m.name+"/"+c.name+"/strict="+strconv.FormatBool(strict), func(t *testing.T) {
					f := newGenFixture(t, strict)
					f.gen.Store(m.start)
					w := c.run(t, f, m.act)
					refused := m.refusesIssued
					if c.resolves {
						refused = m.refusesResolved
					}
					if !refused {
						if c.ok != nil {
							c.ok(t, w)
							return
						}
						require.Equal(t, http.StatusOK, w.Code, w.Body.String())
						jsonField(t, w, "access_token")
						return
					}
					require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
					var body struct {
						Error            string `json:"error"`
						ErrorDescription string `json:"error_description"`
					}
					require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
					assert.Equal(t, "invalid_grant", body.Error)
					assert.Equal(t, c.desc, body.ErrorDescription)
					assert.NotContains(t, w.Body.String(), "access_token")
					assert.NotContains(t, w.Body.String(), "refresh_token")
					assert.NotContains(t, w.Body.String(), "mfa_token")
				})
			}
		}
	}
}

// /authorize refuses with access_denied when the user it resolved is deleted
// before the redirect; a login_hint naming a deleted or recreated id is just
// a login for that subject now.
func TestUserDeletedBeforeResponse_Authorize(t *testing.T) {
	for _, m := range genModes {
		t.Run(m.name, func(t *testing.T) {
			f := newGenFixture(t, false)
			f.gen.Store(m.start)
			m.act(f)
			loc := location(t, f.get("/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&state=s&login_hint=auth0%7Cu1"))
			assert.Equal(t, "s", loc.Query().Get("state"))
			if !m.refusesResolved {
				assert.NotEmpty(t, loc.Query().Get("code"))
				return
			}
			assert.Empty(t, loc.Query().Get("code"))
			assert.Equal(t, "access_denied", loc.Query().Get("error"))
			assert.Equal(t, errWrongCredentials, loc.Query().Get("error_description"))
		})
	}
}

// The device authorization request refuses with access_denied when the user
// it resolved is deleted before the response.
func TestUserDeletedBeforeResponse_DeviceAuthorization(t *testing.T) {
	for _, m := range genModes {
		t.Run(m.name, func(t *testing.T) {
			f := newGenFixture(t, false)
			f.gen.Store(m.start)
			m.act(f)
			w := f.deviceCode()
			if !m.refusesResolved {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				return
			}
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Equal(t, "access_denied", jsonField(t, w, "error"))
			assert.NotContains(t, w.Body.String(), "device_code")
		})
	}
}

// A login session started for a stored user is not reused once the user is
// deleted or created again: prompt=none finds no session.
func TestUserDeleted_SessionNotReused(t *testing.T) {
	for _, m := range genModes {
		if m.name == "deleted-during-request" {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			f := newGenFixture(t, false)
			f.gen.Store(m.start)
			w := f.get("/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&login_hint=auth0%7Cu1")
			require.NotEmpty(t, location(t, w).Query().Get("code"))
			cookies := w.Result().Cookies()
			require.NotEmpty(t, cookies)
			m.act(f)
			loc := location(t, f.get("/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&prompt=none", cookies...))
			if !m.refusesIssued {
				assert.NotEmpty(t, loc.Query().Get("code"))
				return
			}
			assert.Empty(t, loc.Query().Get("code"))
			assert.Equal(t, "login_required", loc.Query().Get("error"))
		})
	}
}

// An opaque access token issued for a stored user stops working at /userinfo
// once the user is deleted or created again.
func TestUserDeleted_OpaqueAccessToken(t *testing.T) {
	for _, m := range genModes {
		if m.name == "deleted-during-request" {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			f := newGenFixture(t, false, func(d *Deps) { d.DefaultAudience = "" })
			f.gen.Store(m.start)
			at := jsonField(t, f.token(deletedPasswordForm()), "access_token")
			require.NotContains(t, at, ".", "opaque")
			m.act(f)
			req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+at)
			w := httptest.NewRecorder()
			f.r.ServeHTTP(w, req)
			if !m.refusesIssued {
				assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
				return
			}
			assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		})
	}
}

// A refresh token or code of a deleted user stays refused after its entry is
// freed and many more are issued and freed after it: validity keeps no
// history that can be evicted, and the lenient endpoint does not treat the
// freed value as one it never issued.
func TestUserDeleted_RefusedAfterManyMoreRevoked(t *testing.T) {
	const many = 10001
	for _, strict := range []bool{false, true} {
		t.Run("strict="+strconv.FormatBool(strict), func(t *testing.T) {
			f := newGenFixture(t, strict)
			f.gen.Store(1)
			rt := jsonField(t, f.token(deletedPasswordForm()), "refresh_token")
			code := location(t, f.get("/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope=openid&login_hint=auth0%7Cu1")).Query().Get("code")
			require.NotEmpty(t, code)

			// The delete frees u1's entries, then many more users come and go.
			f.gen.Store(0)
			f.sessions.ForgetSubject("auth0|u1", 1)
			f.pkce.ForgetSubject("auth0|u1", 1)
			for i := range many {
				sub := "auth0|other" + strconv.Itoa(i)
				f.sessions.RememberRefresh(newToken(true), session.Grant{Subject: sub, ClientID: "app", Gen: 1})
				f.pkce.Put(newToken(true), pkce.Entry{LoginHint: sub, ClientID: "app", Gen: 1})
				f.sessions.ForgetSubject(sub, 1)
				f.pkce.ForgetSubject(sub, 1)
			}

			w := f.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}})
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Equal(t, errUnknownRefreshToken, jsonField(t, w, "error_description"))

			w = f.token(url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"}})
			require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
			assert.Equal(t, errInvalidAuthCode, jsonField(t, w, "error_description"))
		})
	}
}
