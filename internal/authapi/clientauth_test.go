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
		ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
		require.NoError(t, err)
		r := chi.NewRouter()
		Mount(Deps{Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/", Log: zerolog.Nop()})
		rec := post(r, "", cc("client_id", "c1", "client_secret", "nope"))
		assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}
