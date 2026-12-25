package authapi

import (
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

type claimsFixture struct {
	r        chi.Router
	ks       *jwks.KeySet
	store    *claims.Store
	mappings *claims.MappingStore
	mfa      *mfa.Store
}

// newClaimsFixture builds a router as newOrgRouter does, plus claim mappings
// and MFA.
func newClaimsFixture(t *testing.T, loginPage bool, defaultAudience string) claimsFixture {
	t.Helper()
	f := claimsFixture{
		r: chi.NewRouter(),
		ks: testkit.KeySet(t, jwks.Config{
			Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour,
		}),
		store: claims.NewStore(), mappings: claims.NewMappingStore(), mfa: mfa.NewStore(),
	}
	Mount(Deps{
		Router: f.r, Keys: f.ks, Issuer: "https://mock/", DefaultAudience: defaultAudience,
		Log: zerolog.Nop(), PKCE: pkce.NewStore(), Sessions: session.NewStore(), LoginPage: loginPage,
		Claims: f.store, ClaimMappings: f.mappings, MFA: f.mfa,
	})
	return f
}

func passwordGrant(t *testing.T, r chi.Router, user string) tokenResponse {
	t.Helper()
	return passwordLogin(t, r, url.Values{"username": {user}})
}

func TestIDTokenClaims_EveryGrant(t *testing.T) {
	for name, login := range map[string]func(*testing.T, claimsFixture) tokenResponse{
		"authorization_code": func(t *testing.T, f claimsFixture) tokenResponse {
			return decodeToken(t, exchangeCode(f.r, authorizeCode(t, f.r, url.Values{"audience": {"https://api/"}}), ""))
		},
		"device_code": func(t *testing.T, f claimsFixture) tokenResponse {
			dc, _ := startDevice(t, f.r, url.Values{"client_id": {"app"}, "scope": {"openid"}, "audience": {"https://api/"}})
			return decodeToken(t, pollDevice(f.r, dc, "app"))
		},
		"password": func(t *testing.T, f claimsFixture) tokenResponse {
			return passwordGrant(t, f.r, "alice@example.com")
		},
		"password-realm": func(t *testing.T, f claimsFixture) tokenResponse {
			return passwordLogin(t, f.r, url.Values{
				"grant_type": {"http://auth0.com/oauth/grant-type/password-realm"}, "realm": {"db"},
			})
		},
		"passwordless": func(t *testing.T, f claimsFixture) tokenResponse {
			return decodeToken(t, postTokenForm(f.r, passwordlessForm(nil)))
		},
		"mfa-otp": func(t *testing.T, f claimsFixture) tokenResponse {
			_, err := f.mfa.SetUser("alice@example.com", mfa.UserConfig{
				Required: boolPtr(true), Authenticators: []mfa.AuthenticatorConfig{{Type: mfa.TypeOTP}},
			})
			require.NoError(t, err)
			token := challengeToken(t, f.r, userPasswordForm("alice@example.com"))
			return decodeToken(t, postTokenForm(f.r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}})))
		},
		"token-exchange": func(t *testing.T, f claimsFixture) tokenResponse {
			return decodeToken(t, postTokenForm(f.r, exchangeForm("user-123", nil)))
		},
		"refresh_token": func(t *testing.T, f claimsFixture) tokenResponse {
			first := passwordGrant(t, f.r, "alice@example.com")
			return decodeToken(t, refreshWith(f.r, first.RefreshToken, nil))
		},
		"authorize id_token": func(t *testing.T, f claimsFixture) tokenResponse {
			frag := fragmentOf(t, f.r, implicitBase+"nonce=n&response_type=id_token")
			return tokenResponse{IDToken: frag.Get("id_token")}
		},
		"authorize id_token token": func(t *testing.T, f claimsFixture) tokenResponse {
			frag := fragmentOf(t, f.r, implicitBase+"nonce=n&response_type=id_token%20token&audience=https%3A%2F%2Fapi%2F")
			return tokenResponse{IDToken: frag.Get("id_token"), AccessToken: frag.Get("access_token")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClaimsFixture(t, false, "https://mock/api/v2/")
			f.store.SetIDToken(map[string]any{"role": "all"})
			id := jwtClaims(t, login(t, f).IDToken)
			assert.Equal(t, "all", id["role"])

			sub, _ := id["sub"].(string)
			f.store.SetUser(sub, claims.UserClaims{
				IDToken: map[string]any{"role": "one"}, AccessToken: map[string]any{"tier": "gold"},
			})
			resp := login(t, f)
			assert.Equal(t, "one", jwtClaims(t, resp.IDToken)["role"])
			if resp.AccessToken != "" {
				access := jwtClaims(t, resp.AccessToken)
				assert.Equal(t, "gold", access["tier"])
				assert.NotContains(t, access, "role")
			}

			// The sub entry goes, as it would win over the email one.
			email, _ := id["email"].(string)
			require.NotEmpty(t, email)
			require.True(t, f.store.DeleteUser(sub))
			f.store.SetUser(email, claims.UserClaims{
				IDToken: map[string]any{"role": "by-email"}, AccessToken: map[string]any{"tier": "silver"},
			})
			resp = login(t, f)
			assert.Equal(t, "by-email", jwtClaims(t, resp.IDToken)["role"])
			if resp.AccessToken != "" {
				assert.Equal(t, "silver", jwtClaims(t, resp.AccessToken)["tier"])
			}
		})
	}
}

// janeClaims are the claims the lookup tests set for one user.
func janeClaims() claims.UserClaims {
	return claims.UserClaims{IDToken: map[string]any{"role": "jane"}, AccessToken: map[string]any{"tier": "gold"}}
}

func requireJaneClaims(t *testing.T, resp tokenResponse) {
	t.Helper()
	assert.Equal(t, "jane", jwtClaims(t, resp.IDToken)["role"])
	assert.Equal(t, "gold", jwtClaims(t, resp.AccessToken)["tier"])
}

func TestUserClaims_ByEmailIgnoringCase(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		f := newClaimsFixture(t, false, "https://mock/api/v2/")
		f.store.SetUser("jane@example.com", janeClaims())
		requireJaneClaims(t, passwordGrant(t, f.r, "Jane@Example.com"))
	})
	t.Run("external connection", func(t *testing.T) {
		f := newClaimsFixture(t, true, "https://mock/api/v2/")
		f.store.SetUser("jane@example.com", janeClaims())
		id := startSocial(t, f.r, google, nil)
		code := location(t, postSocial(f.r, id, google, "Jane@Example.com")).Query().Get("code")
		resp := decodeToken(t, postTokenForm(f.r, url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code},
			"redirect_uri": {"https://app/cb"}, "code_verifier": {pkceVerifier},
		}))
		require.NotContains(t, jwtClaims(t, resp.IDToken)["sub"], "@")
		requireJaneClaims(t, resp)
		assert.Equal(t, "jane", getUserinfo(t, f.r, resp.AccessToken)["role"])
	})
}

func TestUserClaims_ByPhone(t *testing.T) {
	for name, audience := range map[string]string{"jwt access token": "https://api/", "opaque access token": ""} {
		t.Run(name, func(t *testing.T) {
			f := newClaimsFixture(t, false, "")
			f.store.SetUser("+15551234567", janeClaims())
			resp := decodeToken(t, postTokenForm(f.r, passwordlessForm(url.Values{
				"realm": {"sms"}, "username": {"+15551234567"}, "audience": {audience},
			})))
			assert.Equal(t, "jane", jwtClaims(t, resp.IDToken)["role"])
			if audience != "" {
				assert.Equal(t, "gold", jwtClaims(t, resp.AccessToken)["tier"])
			}
			// /userinfo finds the user by the remembered phone number.
			assert.Equal(t, "jane", getUserinfo(t, f.r, resp.AccessToken)["role"])
		})
	}
}

func TestUserClaims_OtherUserAndMachine(t *testing.T) {
	f := newClaimsFixture(t, false, "https://mock/api/v2/")
	f.store.SetUser("jane@example.com", janeClaims())

	bob := passwordGrant(t, f.r, "bob@example.com")
	assert.NotContains(t, jwtClaims(t, bob.IDToken), "role")
	assert.NotContains(t, jwtClaims(t, bob.AccessToken), "tier")

	_, machine := postClientCredentials(t, f.r, f.ks, url.Values{"audience": {"https://api/"}})
	assert.NotContains(t, machine.Extra, "tier")
	assert.NotContains(t, machine.Extra, "role")
}

func TestAccessTokenClaims_Order(t *testing.T) {
	f := newClaimsFixture(t, false, "https://mock/api/v2/")
	f.store.Set(map[string]any{"a": "global", "b": "global", "c": "global"})
	f.store.SetUser("alice@example.com", claims.UserClaims{AccessToken: map[string]any{"b": "user", "c": "user"}})
	f.mappings.Set(map[string]string{"resource": "c"})

	access := jwtClaims(t, passwordLogin(t, f.r, url.Values{"resource": {"param"}}).AccessToken)
	assert.Equal(t, "global", access["a"])
	assert.Equal(t, "user", access["b"])
	assert.Equal(t, "param", access["c"])
}

func TestIDTokenClaims_ReplaceOwn(t *testing.T) {
	f := newClaimsFixture(t, false, "https://mock/api/v2/")
	f.store.SetIDToken(map[string]any{"nonce": "wrong", "aud": "other-app", "sub": "other-user", "exp": 1})

	code := authorizeCode(t, f.r, url.Values{"nonce": {"n-1"}})
	// Decoded without verifying: the token is expired on purpose.
	id := jwtClaims(t, decodeToken(t, exchangeCode(f.r, code, "")).IDToken)
	assert.Equal(t, "wrong", id["nonce"])
	assert.Equal(t, "other-app", id["aud"])
	assert.Equal(t, "other-user", id["sub"])
	assert.EqualValues(t, 1, id["exp"])
}

func TestIDTokenClaims_SigningFails(t *testing.T) {
	for name, login := range map[string]func(*testing.T, claimsFixture) *httptest.ResponseRecorder{
		"code": func(t *testing.T, f claimsFixture) *httptest.ResponseRecorder {
			return exchangeCode(f.r, authorizeCode(t, f.r, nil), "")
		},
		"mfa-otp": func(t *testing.T, f claimsFixture) *httptest.ResponseRecorder {
			f.mfa.SetRequired(true)
			token := challengeToken(t, f.r, userPasswordForm("alice@example.com"))
			return postTokenForm(f.r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newClaimsFixture(t, false, "https://mock/api/v2/")
			// JSON cannot hold a channel, so only the id_token cannot be signed.
			f.store.SetIDToken(map[string]any{"bad": make(chan int)})
			w := login(t, f)
			assert.Equal(t, 500, w.Code)
			assert.Contains(t, w.Body.String(), "server_error")
		})
	}
}

func TestIDTokenClaims_DoNotStick(t *testing.T) {
	f := newClaimsFixture(t, false, "https://mock/api/v2/")
	f.store.SetIDToken(map[string]any{"email": "set@example.com"})
	login := passwordGrant(t, f.r, "alice@example.com")
	assert.Equal(t, "set@example.com", jwtClaims(t, login.IDToken)["email"])

	f.store.ClearIDToken()
	// Before the refresh, which would store the profile again.
	assert.Equal(t, "alice@example.com", getUserinfo(t, f.r, login.AccessToken)["email"])
	refreshed := decodeToken(t, refreshWith(f.r, login.RefreshToken, nil))
	assert.Equal(t, "alice@example.com", jwtClaims(t, refreshed.IDToken)["email"])
	assert.Equal(t, "alice@example.com", getUserinfo(t, f.r, refreshed.AccessToken)["email"])

	f.store.SetIDToken(map[string]any{"role": "later"})
	again := decodeToken(t, refreshWith(f.r, refreshed.RefreshToken, nil))
	assert.Equal(t, "later", jwtClaims(t, again.IDToken)["role"])
}

func TestUserinfo_IDTokenClaims(t *testing.T) {
	set := map[string]any{
		"role": "admin", "email": "set@example.com", "sub": "evil", "nonce": "n", "aud": "x", "azp": "y",
	}

	t.Run("jwt access token", func(t *testing.T) {
		f := newClaimsFixture(t, false, "https://mock/api/v2/")
		f.store.Set(map[string]any{"role": "global"})
		f.store.SetIDToken(set)
		body := getUserinfo(t, f.r, passwordGrant(t, f.r, "alice@example.com").AccessToken)
		assert.Equal(t, "admin", body["role"])
		assert.Equal(t, "set@example.com", body["email"])
		assert.Equal(t, "alice@example.com", body["sub"])
		assert.Equal(t, "demo", body["azp"])
		assert.NotContains(t, body, "nonce")
		assert.NotEqual(t, "x", body["aud"])
	})

	t.Run("opaque access token", func(t *testing.T) {
		f := newClaimsFixture(t, false, "")
		f.store.SetIDToken(set)
		resp := passwordLogin(t, f.r, url.Values{"audience": {""}})
		body := getUserinfo(t, f.r, resp.AccessToken)
		assert.Equal(t, "admin", body["role"])
		assert.Equal(t, "set@example.com", body["email"])
		assert.Equal(t, "alice@example.com", body["sub"])
		for _, k := range []string{"nonce", "aud", "azp"} {
			assert.NotContains(t, body, k)
		}
	})

	t.Run("every token field", func(t *testing.T) {
		f := newClaimsFixture(t, false, "")
		// The fields the design names, listed here so that one removed from
		// tokenFields is noticed.
		fields := []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp", "auth_time", "acr", "amr", "at_hash", "c_hash", "sid"}
		all := map[string]any{"role": "admin"}
		for _, k := range fields {
			all[k] = "sentinel"
		}
		f.store.SetIDToken(all)
		resp := passwordLogin(t, f.r, url.Values{"audience": {""}})
		body := getUserinfo(t, f.r, resp.AccessToken)
		assert.Equal(t, "admin", body["role"])
		for _, k := range fields {
			assert.NotEqual(t, "sentinel", body[k], k)
		}
	})

	t.Run("client_credentials token", func(t *testing.T) {
		f := newClaimsFixture(t, false, "https://mock/api/v2/")
		f.store.SetIDToken(set)
		resp, _ := postClientCredentials(t, f.r, f.ks, url.Values{"audience": {"https://api/"}})
		body := getUserinfo(t, f.r, resp.AccessToken)
		assert.NotContains(t, body, "role")
		assert.NotContains(t, body, "email")
	})
}
