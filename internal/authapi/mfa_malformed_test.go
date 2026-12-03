package authapi

import (
	"fmt"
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
)

// malformedEnv is one router the MFA endpoints run in (store on, store off,
// MFA not configured) with a live mfa_token and a consumed one.
type malformedEnv struct {
	r     chi.Router
	valid string
	used  string
}

func malformedEnvs(t *testing.T) map[string]malformedEnv {
	t.Helper()
	envs := map[string]malformedEnv{}

	now := time.Unix(1000, 0)
	for _, mgmt := range []bool{true, false} {
		name := "store-off"
		var ms *mfa.Store
		var r chi.Router
		if mgmt {
			name = "store-on"
			f := newStoreFixture(t)
			ms, r = f.mfa, f.r
		} else {
			ms = mfa.NewStore(mfa.WithNow(func() time.Time { return now }))
			ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
			require.NoError(t, err)
			r = chi.NewRouter()
			Mount(Deps{
				Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
				Log: zerolog.Nop(), MFA: ms,
			})
		}
		ctx := mfa.Context{ClientID: "demo", Audience: "https://mock/api/v2/", Subject: "auth0|bob", Login: "bob"}
		used := ms.Issue(ctx)
		_, ok := ms.Consume(used)
		require.True(t, ok)
		envs[name] = malformedEnv{r: r, valid: ms.Issue(ctx), used: used}
	}

	// MFA not configured: every endpoint must refuse politely.
	ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	require.NoError(t, err)
	r := chi.NewRouter()
	Mount(Deps{Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/", Log: zerolog.Nop()})
	envs["mfa-off"] = malformedEnv{r: r, valid: "some-token", used: "used-token"}
	return envs
}

// serveNoPanic runs the request and reports a panic as a test failure.
func serveNoPanic(t *testing.T, r chi.Router, req *http.Request) (w *httptest.ResponseRecorder) {
	t.Helper()
	w = httptest.NewRecorder()
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("handler panicked: %v", p)
		}
	}()
	r.ServeHTTP(w, req)
	return w
}

// malformedCase is one request to an MFA endpoint, built for a given token.
type malformedCase struct {
	name  string
	build func(token string) *http.Request
}

func formRequest(path, token, tokenField string, form url.Values) *http.Request {
	if token != "" {
		form.Set(tokenField, token)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func jsonRequest(path, body, bearerToken string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	return req
}

// withGrant adds grant_type and client_id to a JSON object body; any other
// shape is sent as is.
func withGrant(body, grant string) string {
	if !strings.HasPrefix(body, "{") || !strings.HasSuffix(body, "}") {
		return body
	}
	return `{"grant_type":"` + grant + `","client_id":"demo",` + strings.TrimPrefix(body, "{")
}

// malformedCases lists every malformed request for every MFA endpoint.
func malformedCases() []malformedCase {
	oddJSON := []string{
		``, `{`, `[]`, `null`, `"x"`, `{"mfa_token":5}`, `{"mfa_token":["a"]}`, `{"mfa_token":{"a":1}}`,
		`{"otp":123456,"mfa_token":"x"}`, `{"oob_code":[1],"binding_code":{},"mfa_token":"x"}`,
		`{"recovery_code":false,"mfa_token":"x"}`, `{"challenge_type":5}`, `{"authenticator_id":[]}`,
		`{"authenticator_types":5}`, `{"authenticator_types":[1]}`, `{"authenticator_types":["oob"],"oob_channels":{"a":1}}`,
		`{"authenticator_types":["oob"],"oob_channels":["sms"],"phone_number":5}`,
		`{"authenticator_types":["oob"],"oob_channels":["email"],"email":[1]}`,
		`{"authenticator_types":[],"oob_channels":[]}`,
	}
	forms := map[string]string{"empty-body": "", "garbage": "%zz=", "bad-types": "challenge_type=sms&authenticator_id=x"}
	var cases []malformedCase
	for _, grant := range []string{"mfa-otp", "mfa-oob", "mfa-recovery-code"} {
		gt := "http://auth0.com/oauth/grant-type/" + grant
		for name, body := range forms {
			cases = append(cases, malformedCase{grant + "/form-" + name, func(token string) *http.Request {
				form, _ := url.ParseQuery(body)
				form.Set("grant_type", gt)
				form.Set("client_id", "demo")
				return formRequest("/oauth/token", token, "mfa_token", form)
			}})
		}
		for i, body := range oddJSON {
			cases = append(cases, malformedCase{fmt.Sprintf("%s/json-%d", grant, i), func(string) *http.Request {
				return jsonRequest("/oauth/token", withGrant(body, gt), "")
			}})
		}
	}
	for name, body := range forms {
		cases = append(cases,
			malformedCase{"challenge/form-" + name, func(token string) *http.Request {
				form, _ := url.ParseQuery(body)
				return formRequest("/mfa/challenge", token, "mfa_token", form)
			}},
			malformedCase{"associate/form-" + name, func(token string) *http.Request {
				form, _ := url.ParseQuery(body)
				req := formRequest("/mfa/associate", "", "", form)
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				return req
			}})
	}
	for i, body := range oddJSON {
		cases = append(cases,
			malformedCase{fmt.Sprintf("challenge/json-%d", i), func(token string) *http.Request {
				if strings.HasPrefix(body, "{") && token != "" && !strings.Contains(body, "mfa_token") {
					return jsonRequest("/mfa/challenge", `{"mfa_token":"`+token+`",`+strings.TrimPrefix(body, "{"), "")
				}
				return jsonRequest("/mfa/challenge", body, "")
			}},
			malformedCase{fmt.Sprintf("associate/json-%d", i), func(token string) *http.Request {
				return jsonRequest("/mfa/associate", body, token)
			}})
	}
	return cases
}

// TestMFAEndpointsMalformedInput sends every malformed input to every MFA
// endpoint with each kind of token: none may panic or answer 5xx, and each
// refusal must be an Auth0-shaped 4xx with an error code.
func TestMFAEndpointsMalformedInput(t *testing.T) {
	cases := malformedCases()
	for envName, env := range malformedEnvs(t) {
		tokens := map[string]string{"none": "", "empty": " ", "unknown": "no-such-token", "used": env.used, "valid": env.valid}
		for kind, token := range tokens {
			for _, c := range cases {
				t.Run(envName+"/"+kind+"/"+c.name, func(t *testing.T) {
					req := c.build(token)
					w := serveNoPanic(t, env.r, req)
					if w.Code < 400 {
						// A live token with an acceptable body may succeed; a
						// missing, unknown or spent one never may.
						assert.Equal(t, "valid", kind, "invalid token accepted: %d %s", w.Code, w.Body.String())
						return
					}
					assert.Less(t, w.Code, 500, "%s %s: %s", req.Method, req.URL.Path, w.Body.String())
					assert.Contains(t, w.Body.String(), `"error"`, "not Auth0-shaped")
				})
			}
		}
	}
}

// TestMFAHandlersWithoutTokenHandler builds the handlers the way a caller
// that skips Mount would: no TokenHandler. The documented "may be nil" must
// hold for a real token and an unknown one.
func TestMFAHandlersWithoutTokenHandler(t *testing.T) {
	ms := mfa.NewStore()
	token := ms.Issue(mfa.Context{ClientID: "demo", Audience: "a", Subject: "auth0|bob"})
	assoc := &MFAAssociateHandler{MFA: ms}
	chal := &MFAChallengeHandler{MFA: ms}

	for _, tok := range []string{token, "unknown"} {
		req := httptest.NewRequest(http.MethodPost, "/mfa/associate", strings.NewReader(`{"authenticator_types":["otp"]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		require.NotPanics(t, func() { assoc.ServeHTTP(w, req) }, "associate")
		assert.Less(t, w.Code, 500)

		req = httptest.NewRequest(http.MethodPost, "/mfa/challenge", strings.NewReader("mfa_token="+tok))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w = httptest.NewRecorder()
		require.NotPanics(t, func() { chal.ServeHTTP(w, req) }, "challenge")
		assert.Less(t, w.Code, 500)
	}
}
