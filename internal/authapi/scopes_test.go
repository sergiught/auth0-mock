package authapi

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

// standardScope is what a password login is widened to.
const standardScope = "openid profile email address phone"

// scopedKeys are the profile claims the scope tests look for.
var scopedKeys = []string{"email", "email_verified", "name", "nickname", "picture"}

// newScopeFixture is a router with no default audience, so a login gets an
// opaque access token unless it asks for an audience.
func newScopeFixture(t *testing.T, strict bool) claimsFixture {
	t.Helper()
	f := claimsFixture{
		r: chi.NewRouter(),
		ks: testkit.KeySet(t, jwks.Config{
			Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour,
		}),
		store: claims.NewStore(), mfa: mfa.NewStore(),
	}
	Mount(Deps{
		Router: f.r, Keys: f.ks, Issuer: "https://mock/", Log: zerolog.Nop(), Sessions: session.NewStore(),
		Claims: f.store, MFA: f.mfa, TokenEndpointStrict: strict,
	})
	return f
}

func codeLogin(t *testing.T, r chi.Router, extra url.Values) map[string]any {
	t.Helper()
	return rawBody(t, r, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"demo"}, "redirect_uri": {"https://app/cb"},
		"code": {authorizeCode(t, r, extra)},
	})
}

// idClaims returns the claims of the id_token in a token response.
func idClaims(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	id, _ := body["id_token"].(string)
	require.NotEmpty(t, id)
	return jwtClaims(t, id)
}

func assertKeys(t *testing.T, got map[string]any, want []string) {
	t.Helper()
	for _, k := range scopedKeys {
		if slices.Contains(want, k) {
			assert.Contains(t, got, k)
		} else {
			assert.NotContains(t, got, k)
		}
	}
}

func TestStrictScopes_IDToken(t *testing.T) {
	for _, tc := range []struct {
		scope string
		want  []string
	}{
		{"openid", nil},
		{"openid email", []string{"email", "email_verified"}},
		{"openid profile", []string{"name", "nickname", "picture"}},
		{"openid profile email", scopedKeys},
		{"profile email", nil},
	} {
		for name, audience := range map[string]string{"jwt": "https://api/", "opaque": ""} {
			t.Run(tc.scope+" "+name, func(t *testing.T) {
				f := newScopeFixture(t, true)
				body := codeLogin(t, f.r, url.Values{"scope": {tc.scope}, "audience": {audience}})
				access, _ := body["access_token"].(string)
				info := getUserinfo(t, f.r, access)
				if !strings.Contains(tc.scope, "openid") {
					assert.NotContains(t, body, "id_token")
					assert.Empty(t, info)
					return
				}
				assertKeys(t, idClaims(t, body), tc.want)
				assertKeys(t, info, tc.want)
				assert.NotEmpty(t, info["sub"])
			})
		}
	}
}

func TestStrictScopes_Password(t *testing.T) {
	grants := map[string]url.Values{
		"password":       {},
		"password-realm": {"grant_type": {grantPasswordRealm}, "realm": {"db"}},
	}
	for name, grant := range grants {
		form := func(scope string) url.Values {
			v := userPasswordForm("alice@example.com")
			maps.Copy(v, grant)
			v.Set("scope", scope)
			return v
		}
		for _, scope := range []string{"openid", ""} {
			widened := func(t *testing.T, f claimsFixture, body map[string]any) {
				t.Helper()
				assert.Equal(t, standardScope, body["scope"])
				assert.NotContains(t, body, "refresh_token")
				assertKeys(t, idClaims(t, body), scopedKeys)
				access, _ := body["access_token"].(string)
				assert.Equal(t, standardScope, jwtClaims(t, access)["scope"])
				assertKeys(t, getUserinfo(t, f.r, access), scopedKeys)
			}
			t.Run(name+" scope="+scope, func(t *testing.T) {
				f := newScopeFixture(t, true)
				widened(t, f, rawBody(t, f.r, form(scope)))
			})
			t.Run(name+" mfa scope="+scope, func(t *testing.T) {
				f := newScopeFixture(t, true)
				f.mfa.SetRequired(true)
				token := challengeToken(t, f.r, form(scope))
				widened(t, f, rawBody(t, f.r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}})))
			})
		}
		t.Run(name+" openid offline_access", func(t *testing.T) {
			f := newScopeFixture(t, true)
			body := rawBody(t, f.r, form("openid offline_access"))
			assert.Equal(t, "openid offline_access", body["scope"])
			assertKeys(t, idClaims(t, body), nil)
		})
		t.Run(name+" no openid", func(t *testing.T) {
			f := newScopeFixture(t, true)
			body := rawBody(t, f.r, form("read:things"))
			assert.Equal(t, "read:things", body["scope"])
			assert.NotContains(t, body, "id_token")
		})
	}
}

func TestStrictScopes_Phone(t *testing.T) {
	for scope, want := range map[string]bool{"openid phone": true, "openid": false} {
		t.Run(scope, func(t *testing.T) {
			f := newScopeFixture(t, true)
			body := rawBody(t, f.r, passwordlessForm(url.Values{
				"realm": {"sms"}, "username": {"+15551234567"}, "scope": {scope},
			}))
			access, _ := body["access_token"].(string)
			for _, got := range []map[string]any{idClaims(t, body), getUserinfo(t, f.r, access)} {
				for _, k := range []string{"phone_number", "phone_number_verified"} {
					_, ok := got[k]
					assert.Equal(t, want, ok, k)
				}
			}
		})
	}
}

func TestStrictScopes_OtherGrants(t *testing.T) {
	for name, login := range map[string]func(*testing.T, claimsFixture) tokenResponse{
		"device_code": func(t *testing.T, f claimsFixture) tokenResponse {
			dc, _ := startDevice(t, f.r, url.Values{"client_id": {"app"}, "scope": {"openid email"}})
			return decodeToken(t, pollDevice(f.r, dc, "app"))
		},
		"passwordless": func(t *testing.T, f claimsFixture) tokenResponse {
			return decodeToken(t, postTokenForm(f.r, passwordlessForm(url.Values{"scope": {"openid email"}})))
		},
		"token-exchange": func(t *testing.T, f claimsFixture) tokenResponse {
			return decodeToken(t, postTokenForm(f.r, exchangeForm("user-123", url.Values{"scope": {"openid email"}})))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newScopeFixture(t, true)
			resp := login(t, f)
			want := []string{"email", "email_verified"}
			assertKeys(t, jwtClaims(t, resp.IDToken), want)
			assertKeys(t, getUserinfo(t, f.r, resp.AccessToken), want)
		})
	}
}

func TestStrictScopes_RefreshNarrower(t *testing.T) {
	const full = "openid profile email offline_access"
	refresh := func(t *testing.T, f claimsFixture, rt, scope string) tokenResponse {
		t.Helper()
		return decodeToken(t, refreshWith(f.r, rt, url.Values{"scope": {scope}}))
	}
	t.Run("narrow then full", func(t *testing.T) {
		f := newScopeFixture(t, true)
		first := passwordLogin(t, f.r, url.Values{"scope": {full}})
		narrow := refresh(t, f, first.RefreshToken, "openid")
		assert.NotContains(t, jwtClaims(t, narrow.IDToken), "email")
		assert.Equal(t, "openid", narrow.Scope)
		assertKeys(t, getUserinfo(t, f.r, narrow.AccessToken), nil)
		wide := refresh(t, f, narrow.RefreshToken, full)
		assert.Equal(t, "alice@example.com", jwtClaims(t, wide.IDToken)["email"])
		assertKeys(t, getUserinfo(t, f.r, wide.AccessToken), scopedKeys)
	})
	t.Run("without openid", func(t *testing.T) {
		f := newScopeFixture(t, true)
		first := passwordLogin(t, f.r, url.Values{"scope": {full}})
		got := refresh(t, f, first.RefreshToken, "email")
		assert.Equal(t, "email", got.Scope)
		assert.Empty(t, got.IDToken)
		assert.Empty(t, getUserinfo(t, f.r, got.AccessToken))
	})
	t.Run("login without an audience", func(t *testing.T) {
		f := newScopeFixture(t, true)
		first := passwordLogin(t, f.r, url.Values{"audience": {""}, "scope": {full}})
		got := refresh(t, f, first.RefreshToken, "openid email read:x")
		assert.Equal(t, "openid email", got.Scope)
		want := []string{"email", "email_verified"}
		assertKeys(t, jwtClaims(t, got.IDToken), want)
		assertKeys(t, getUserinfo(t, f.r, got.AccessToken), want)
	})
	t.Run("narrow then none", func(t *testing.T) {
		f := newScopeFixture(t, true)
		first := passwordLogin(t, f.r, url.Values{"scope": {full}})
		narrow := refresh(t, f, first.RefreshToken, "openid")
		next := refresh(t, f, narrow.RefreshToken, "")
		assert.Equal(t, full, next.Scope)
		assert.Equal(t, "alice@example.com", jwtClaims(t, next.IDToken)["email"])
	})
}

func TestStrictScopes_RefreshWider(t *testing.T) {
	for _, tc := range []struct{ name, login, refresh, want string }{
		{"profile and email", "openid offline_access", "openid profile email", "openid"},
		{"openid", "offline_access read:x", "openid email read:x", "read:x"},
		{"only extra scopes", "offline_access", "openid profile email address phone", ""},
		{"an API scope", "openid offline_access read:x", "openid read:x write:x", "openid read:x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newScopeFixture(t, true)
			first := passwordLogin(t, f.r, url.Values{"scope": {tc.login}})
			got := decodeToken(t, refreshWith(f.r, first.RefreshToken, url.Values{"scope": {tc.refresh}}))
			assert.Equal(t, tc.want, got.Scope)
			access, _ := jwtClaims(t, got.AccessToken)["scope"].(string)
			assert.Equal(t, tc.want, access)
			info := getUserinfo(t, f.r, got.AccessToken)
			assertKeys(t, info, nil)
			if strings.Contains(tc.login, "openid") {
				assertKeys(t, jwtClaims(t, got.IDToken), nil)
			} else {
				assert.Empty(t, got.IDToken)
				assert.Empty(t, info)
			}
			next := decodeToken(t, refreshWith(f.r, got.RefreshToken, nil))
			assert.Equal(t, tc.login, next.Scope)
		})
	}
}

func TestStrictScopes_RefreshAudience(t *testing.T) {
	const login = "openid offline_access read:x"
	for _, tc := range []struct{ name, audience, scope, want string }{
		{"other, API scope", "https://other/", "read:y", "read:y"},
		{"other, more user scopes", "https://other/", "openid email read:y", "openid read:y"},
		{"other, no scope", "https://other/", "", "openid offline_access"},
		{"the login's, API scope", "https://api/", "openid read:y", "openid"},
		{"the login's, no scope", "https://api/", "", login},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newScopeFixture(t, true)
			first := passwordLogin(t, f.r, url.Values{"scope": {login}})
			got := decodeToken(t, refreshWith(f.r, first.RefreshToken, url.Values{
				"audience": {tc.audience}, "scope": {tc.scope},
			}))
			assert.Equal(t, tc.want, got.Scope)
			access := jwtClaims(t, got.AccessToken)
			assert.Equal(t, []any{tc.audience}, access["aud"])
			assert.Equal(t, tc.want, access["scope"])
			openid := strings.Contains(tc.want, "openid")
			assert.Equal(t, openid, got.IDToken != "")
			assert.Equal(t, openid, len(getUserinfo(t, f.r, got.AccessToken)) > 0)

			next := jwtClaims(t, decodeToken(t, refreshWith(f.r, got.RefreshToken, nil)).AccessToken)
			assert.Equal(t, []any{"https://api/"}, next["aud"])
			assert.Equal(t, login, next["scope"])
		})
	}
}

func TestDiscovery_PhoneScopeInStrictMode(t *testing.T) {
	for strict, want := range map[bool][]any{
		false: {"openid", "profile", "email", "offline_access"},
		true:  {"openid", "profile", "email", "offline_access", "phone"},
	} {
		for _, issuer := range []string{"https://mock/", "auto"} {
			r := chi.NewRouter()
			Mount(Deps{
				Router: r, Keys: testkit.KeySet(t, jwks.Config{Issuer: issuer, AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour}),
				Issuer: issuer, Log: zerolog.Nop(), TokenEndpointStrict: strict,
			})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
			var doc map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
			assert.Equal(t, want, doc["scopes_supported"], "strict %v, issuer %s", strict, issuer)
		}
	}
}

func TestStrictScopes_SetClaimsStay(t *testing.T) {
	f := newScopeFixture(t, true)
	f.store.SetIDToken(map[string]any{"email": "set@example.com", "role": "admin"})
	f.store.SetUser("alice@example.com", claims.UserClaims{IDToken: map[string]any{"tier": "gold"}})
	body := codeLogin(t, f.r, url.Values{"scope": {"openid"}, "login_hint": {"alice@example.com"}})
	access, _ := body["access_token"].(string)
	for _, got := range []map[string]any{idClaims(t, body), getUserinfo(t, f.r, access)} {
		assert.Equal(t, "set@example.com", got["email"])
		assert.Equal(t, "admin", got["role"])
		assert.Equal(t, "gold", got["tier"])
		assert.NotContains(t, got, "name")
	}
}

func TestStrictScopes_UserinfoWithoutOpenID(t *testing.T) {
	f := newScopeFixture(t, true)
	f.store.SetIDToken(map[string]any{"role": "admin"})
	f.store.SetUser("alice@example.com", claims.UserClaims{IDToken: map[string]any{"tier": "gold"}})
	for name, body := range map[string]map[string]any{
		"login": codeLogin(t, f.r, url.Values{"scope": {"profile email"}, "login_hint": {"alice@example.com"}}),
		"client_credentials": rawBody(t, f.r, url.Values{
			"grant_type": {"client_credentials"}, "client_id": {"demo"}, "client_secret": {"s"}, "audience": {"https://api/"},
		}),
	} {
		t.Run(name, func(t *testing.T) {
			access, _ := body["access_token"].(string)
			assert.Empty(t, getUserinfo(t, f.r, access))
		})
	}
}

func TestStrictScopes_AuthorizeIDToken(t *testing.T) {
	f := newScopeFixture(t, true)
	frag := fragmentOf(t, f.r, implicitBase+"nonce=n&response_type=id_token")
	id := jwtClaims(t, frag.Get("id_token"))
	assert.NotEmpty(t, id["sub"])
	assert.Equal(t, "n", id["nonce"])
	assert.NotContains(t, id, "email")

	frag = fragmentOf(t, f.r, implicitBase+"nonce=n&response_type=id_token&scope=email")
	assertKeys(t, jwtClaims(t, frag.Get("id_token")), []string{"email", "email_verified"})
}

func TestStrictScopes_ReplacedScopeClaim(t *testing.T) {
	f := newScopeFixture(t, true)
	f.store.Set(map[string]any{"scope": "openid email"})
	resp := passwordLogin(t, f.r, url.Values{"scope": {"openid profile"}})
	assertKeys(t, jwtClaims(t, resp.IDToken), []string{"name", "nickname", "picture"})
	assertKeys(t, getUserinfo(t, f.r, resp.AccessToken), []string{"email", "email_verified"})
}

func TestStrictScopes_UpdatedAt(t *testing.T) {
	for scope, want := range map[string]bool{"openid profile": true, "openid email": false} {
		t.Run(scope, func(t *testing.T) {
			f := newStoreFixtureStrict(t, true)
			f.create(storedProfileUser)
			resp := decodeToken(t, postTokenForm(f.r, url.Values{
				"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"},
				"password": {"Sup3r-secret!"}, "scope": {scope},
			}))
			for _, got := range []map[string]any{jwtClaims(t, resp.IDToken), f.userinfo(t, resp.AccessToken)} {
				_, ok := got["updated_at"]
				assert.Equal(t, want, ok)
			}
		})
	}
}

func TestLenientScopes(t *testing.T) {
	f := newScopeFixture(t, false)
	body := codeLogin(t, f.r, url.Values{})
	assertKeys(t, idClaims(t, body), scopedKeys)
	assert.Equal(t, "openid", passwordLogin(t, f.r, url.Values{"scope": {"openid"}}).Scope)
}

func TestLenientScopes_RefreshNarrower(t *testing.T) {
	f := newScopeFixture(t, false)
	first := passwordLogin(t, f.r, url.Values{"scope": {"openid email"}})
	narrow := decodeToken(t, refreshWith(f.r, first.RefreshToken, url.Values{"scope": {"openid"}}))
	next := decodeToken(t, refreshWith(f.r, narrow.RefreshToken, nil))
	assert.Equal(t, "openid", next.Scope)
}

func TestLenientScopes_RefreshWider(t *testing.T) {
	f := newScopeFixture(t, false)
	first := passwordLogin(t, f.r, url.Values{"scope": {"openid"}})
	wide := decodeToken(t, refreshWith(f.r, first.RefreshToken, url.Values{"scope": {"openid email"}}))
	assert.Equal(t, "openid email", wide.Scope)
}
