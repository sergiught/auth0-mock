package authapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func TestStoredClientSecretAtTokenEndpoint(t *testing.T) {
	f := newStoreFixture(t)
	w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	post := func(r http.Handler, basic string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basic != "" {
			req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(basic)))
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}
	cc := func(kv ...string) url.Values {
		v := url.Values{"grant_type": {"client_credentials"}, "audience": {"https://mock/api/v2/"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	denied := `{"error":"access_denied","error_description":"Unauthorized"}`

	tests := []struct {
		name  string
		basic string
		form  url.Values
		code  int
	}{
		{"right body secret", "", cc("client_id", "c1", "client_secret", "s3"), http.StatusOK},
		{"wrong body secret", "", cc("client_id", "c1", "client_secret", "nope"), http.StatusUnauthorized},
		{"no secret", "", cc("client_id", "c1"), http.StatusUnauthorized},
		{"basic secret", "c1:s3", cc(), http.StatusOK},
		{"body wins over basic", "c1:s3", cc("client_secret", "nope"), http.StatusUnauthorized},
		{"any grant type", "", url.Values{"grant_type": {"password"}, "client_id": {"c1"}, "client_secret": {"nope"}, "username": {"a"}, "password": {"b"}}, http.StatusUnauthorized},
		{"never stored client", "", cc("client_id", "demo", "client_secret", "x"), http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := post(f.r, tt.basic, tt.form)
			require.Equal(t, tt.code, rec.Code, rec.Body.String())
			if tt.code == http.StatusUnauthorized {
				assert.JSONEq(t, denied, rec.Body.String())
			}
		})
	}

	t.Run("store off", func(t *testing.T) {
		ks := testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
		r := chi.NewRouter()
		Mount(Deps{Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/", Log: zerolog.Nop()})
		rec := post(r, "", cc("client_id", "c1", "client_secret", "nope"))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

// TestStoredClientSecretOfBoundClient checks that a grant redeeming an
// artifact bound to a stored client authenticates that client, even when the
// request names another client or none.
func TestStoredClientSecretOfBoundClient(t *testing.T) {
	denied := `{"error":"access_denied","error_description":"Unauthorized"}`
	for _, strict := range []bool{false, true} {
		name := "non-strict"
		if strict {
			name = "strict"
		}
		setup := func(t *testing.T) *storeFixture {
			t.Helper()
			f := newStoreFixtureStrict(t, strict)
			w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			return f
		}
		t.Run(name+" refresh without client", func(t *testing.T) {
			f := setup(t)
			f.sessions.RememberRefresh("rt-c1", session.Grant{Subject: "alice", ClientID: "c1", Audience: "https://api/", Scope: "openid"})
			form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt-c1"}}
			w := postTokenForm(f.r, form)
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
			assert.JSONEq(t, denied, w.Body.String())

			// The refusal left the single-use token alone.
			form.Set("client_id", "c1")
			form.Set("client_secret", "s3")
			w = postTokenForm(f.r, form)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
		t.Run(name+" refresh of a never-stored client", func(t *testing.T) {
			f := setup(t)
			f.sessions.RememberRefresh("rt-demo", session.Grant{Subject: "alice", ClientID: "demo", Audience: "https://api/", Scope: "openid"})
			w := postTokenForm(f.r, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt-demo"}})
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
	}

	t.Run("refresh of a deleted client", func(t *testing.T) {
		f := newStoreFixtureStrict(t, true)
		w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		f.sessions.RememberRefresh("rt-c1", session.Grant{Subject: "alice", ClientID: "c1", Audience: "https://api/"})
		w = f.serve(http.MethodDelete, "/api/v2/clients/c1", "")
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		w = postTokenForm(f.r, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt-c1"}})
		assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	})

	t.Run("mfa token bound to a stored client", func(t *testing.T) {
		f := newStoreFixture(t)
		w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		tok := f.mfa.Issue(mfa.Context{ClientID: "c1", Audience: "https://api/", Scope: "openid", Subject: "alice"})
		// The form names client_id demo, not c1.
		form := mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}})
		w = postTokenForm(f.r, form)
		require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		assert.JSONEq(t, denied, w.Body.String())

		// The refusal left the mfa_token alone.
		form.Set("client_id", "c1")
		form.Set("client_secret", "s3")
		w = postTokenForm(f.r, form)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	t.Run("mfa token bound to a never-stored client", func(t *testing.T) {
		f := newStoreFixture(t)
		tok := f.mfa.Issue(mfa.Context{ClientID: "demo", Audience: "https://api/", Scope: "openid", Subject: "alice"})
		w := postTokenForm(f.r, mfaGrantForm(grantMFAOTP, tok, url.Values{"otp": {mfa.AcceptedOTP}}))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	t.Run("code bound to a stored client", func(t *testing.T) {
		f := newStoreFixture(t)
		w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		f.pkce.Put("code-c1", pkce.Entry{ClientID: "c1"})
		form := url.Values{"grant_type": {"authorization_code"}, "code": {"code-c1"}, "client_id": {"demo"}}
		w = postTokenForm(f.r, form)
		require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())

		// The refusal left the code alone.
		form.Set("client_id", "c1")
		form.Set("client_secret", "s3")
		w = postTokenForm(f.r, form)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})
}

// TestBoundClientAuthenticatedBeforeStateChanges checks that a request failing
// client authentication neither revokes a refresh chain nor spends a code.
func TestBoundClientAuthenticatedBeforeStateChanges(t *testing.T) {
	setup := func(t *testing.T) *storeFixture {
		t.Helper()
		f := newStoreFixtureStrict(t, true)
		w := f.serve(http.MethodPost, "/api/v2/clients", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		return f
	}
	authed := func(form url.Values) url.Values {
		form.Set("client_id", "c1")
		form.Set("client_secret", "s3")
		return form
	}

	t.Run("secretless replay of a used refresh token", func(t *testing.T) {
		f := setup(t)
		f.sessions.RememberRefresh("rt1", session.Grant{Subject: "alice", ClientID: "c1", Audience: "https://api/", Scope: "openid"})
		w := postTokenForm(f.r, authed(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1"}}))
		rt2 := decodeToken(t, w).RefreshToken
		require.NotEmpty(t, rt2)

		w = postTokenForm(f.r, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1"}})
		require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())

		// The chain survived, so the current token still works.
		w = postTokenForm(f.r, authed(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt2}}))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	})

	for _, tc := range []struct{ name, verifier string }{
		{"strict code as another client", ""},
		{"strict code as another client with a wrong verifier", "wrong-verifier"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			f.pkce.Put("code-c1", pkce.Entry{ClientID: "c1"})
			form := url.Values{"grant_type": {"authorization_code"}, "code": {"code-c1"}, "client_id": {"demo"}}
			if tc.verifier != "" {
				form.Set("code_verifier", tc.verifier)
			}
			w := postTokenForm(f.r, form)
			require.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())

			w = postTokenForm(f.r, authed(url.Values{"grant_type": {"authorization_code"}, "code": {"code-c1"}}))
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		})
	}
}
