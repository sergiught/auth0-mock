package admin0

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/faults"
)

func faultsDeps() Deps {
	d := newDeps()
	d.Faults = faults.NewStore()
	return d
}

func doFaults(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestFaults_CreateListDeleteClear(t *testing.T) {
	d := faultsDeps()
	h := newRouter(d)

	w := doFaults(h, http.MethodGet, "/admin0/faults", "")
	require.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"rules":[]}`, w.Body.String())

	w = doFaults(h, http.MethodPost, "/admin0/faults",
		`{"method":"post","path":"/oauth/token","match":{"grant_type":"refresh_token"},`+
			`"status":429,"headers":{"Retry-After":"1"},"body":{"error":"slow_down"},"delay":"1ms","times":1}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var first faults.Rule
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &first))
	assert.NotEmpty(t, first.ID)
	assert.Equal(t, faults.Rule{
		ID: first.ID, Method: "POST", Path: "/oauth/token",
		Match:  map[string]string{"grant_type": "refresh_token"},
		Status: 429, Headers: map[string]string{"Retry-After": "1"},
		Body: json.RawMessage(`{"error":"slow_down"}`), Delay: "1ms", Times: 1,
	}, first)

	w = doFaults(h, http.MethodPost, "/admin0/faults", `{"path":"/.well-known/jwks.json","drop":true}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	require.Len(t, d.Faults.List(), 2)

	w = doFaults(h, http.MethodGet, "/admin0/faults", "")
	var listed struct {
		Rules []faults.Rule `json:"rules"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listed))
	require.Len(t, listed.Rules, 2)
	assert.Equal(t, first.ID, listed.Rules[0].ID)

	w = doFaults(h, http.MethodDelete, "/admin0/faults/"+first.ID, "")
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Len(t, d.Faults.List(), 1)
	w = doFaults(h, http.MethodDelete, "/admin0/faults/unknown", "")
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Len(t, d.Faults.List(), 1)

	w = doFaults(h, http.MethodDelete, "/admin0/faults", "")
	require.Equal(t, http.StatusNoContent, w.Code)
	assert.Empty(t, d.Faults.List())
}

func TestPostFault_Rejects(t *testing.T) {
	serves := func(method, path string) bool {
		return path == "/oauth/token" && (method == "" || strings.EqualFold(method, "POST"))
	}
	tests := []struct{ name, body, code, msg string }{
		{"unknown field", `{"path":"/oauth/token","statuss":500}`, "invalid_body", `decode body: json: unknown field "statuss"`},
		{"id", `{"id":"x","path":"/oauth/token","status":500}`, "invalid_body", `decode body: json: unknown field "id"`},
		{"malformed json", `{"path":`, "invalid_body", "decode body: unexpected EOF"},
		{"text after the object", `{"path":"/oauth/token","status":503},"times":1}`, "invalid_body", "decode body: unexpected data after the JSON object"},
		{"no action", `{"path":"/oauth/token"}`, "invalid_body", "set at least one of status, delay and drop"},
		{"admin root", `{"path":"/admin0","status":500}`, "invalid_path", "admin routes cannot be made to fail"},
		{"admin route", `{"path":"/admin0/reset","status":500}`, "invalid_path", "admin routes cannot be made to fail"},
		{
			"unserved path", `{"method":"post","path":"/oauth/tokens","status":500}`,
			"invalid_path", "the mock does not serve POST /oauth/tokens",
		},
		{"unserved path, any method", `{"path":"/oauth/tokens","status":500}`, "invalid_path", "the mock does not serve /oauth/tokens"},
		{
			"unknown method", `{"method":"PSOT","path":"/oauth/token","status":500}`,
			"invalid_path", "the mock does not serve PSOT /oauth/token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := faultsDeps()
			d.Serves = serves
			w := doFaults(newRouter(d), http.MethodPost, "/admin0/faults", tt.body)

			require.Equal(t, http.StatusBadRequest, w.Code)
			var got struct {
				Message   string `json:"message"`
				ErrorCode string `json:"errorCode"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
			assert.Equal(t, tt.code, got.ErrorCode)
			assert.Equal(t, tt.msg, got.Message)
			assert.Empty(t, d.Faults.List())
		})
	}
}

// Without Serves every path is accepted, and without Faults the routes still
// work.
func TestFaults_MountDefaults(t *testing.T) {
	h := newRouter(newDeps())
	w := doFaults(h, http.MethodPost, "/admin0/faults", `{"path":"/anything","status":500}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	w = doFaults(h, http.MethodGet, "/admin0/faults", "")
	assert.Contains(t, w.Body.String(), "/anything")
}
