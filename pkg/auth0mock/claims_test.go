package auth0mock_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/pkg/auth0mock"
)

func TestClaims_Get_PopulatedMap(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"https://example.com/role":"admin","tenant":"acme"}`))
	}

	got, err := c.Claims.Get(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "admin", got["https://example.com/role"])
	assert.Equal(t, "acme", got["tenant"])

	call := rec.last(t)
	assert.Equal(t, http.MethodGet, call.Method)
	assert.Equal(t, "/admin0/claims", call.Path)
}

func TestClaims_Get_EmptyMap(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`null`))
	}

	got, err := c.Claims.Get(t.Context())
	require.NoError(t, err)
	// Nil → empty map per the SDK contract; callers shouldn't have to
	// nil-check before iterating.
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestClaims_Set_WireShape(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.Set(t.Context(), map[string]any{
		"https://example.com/role": "admin",
		"tenant":                   "acme",
	}))

	call := rec.last(t)
	assert.Equal(t, http.MethodPut, call.Method)
	assert.Equal(t, "/admin0/claims", call.Path)
	assert.Equal(t, "application/json", call.ContentType)

	var got map[string]any
	require.NoError(t, json.Unmarshal(call.Body, &got))
	assert.Equal(t, "admin", got["https://example.com/role"])
	assert.Equal(t, "acme", got["tenant"])
}

func TestClaims_Set_NilSendsEmptyObject(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.Set(t.Context(), nil))

	// A nil map would JSON-encode to `null` — but the server's PUT
	// handler decodes into `map[string]any` and would silently no-op.
	// Worse, a real-world bug here is hard to notice. Sending `{}`
	// makes the wipe explicit and matches Clear's semantics.
	assert.JSONEq(t, `{}`, string(rec.last(t).Body))
}

func TestClaims_Clear(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.Clear(t.Context()))

	call := rec.last(t)
	assert.Equal(t, http.MethodDelete, call.Method)
	assert.Equal(t, "/admin0/claims", call.Path)
	assert.Empty(t, call.Body)
}

func TestIDTokenClaims_Get(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"role":"admin"}`))
	}

	got, err := c.Claims.IDToken.Get(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"role": "admin"}, got)

	call := rec.last(t)
	assert.Equal(t, http.MethodGet, call.Method)
	assert.Equal(t, "/admin0/claims/id-token", call.Path)
}

func TestIDTokenClaims_Get_EmptyMap(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`null`))
	}

	got, err := c.Claims.IDToken.Get(t.Context())
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestIDTokenClaims_Get_ServerError(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"statusCode":500,"error":"Internal Server Error","message":"boom"}`))
	}

	got, err := c.Claims.IDToken.Get(t.Context())
	var apiErr *auth0mock.APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	assert.Nil(t, got)
}

func TestIDTokenClaims_Set(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		claims map[string]any
		body   string
	}{
		"claims": {map[string]any{"role": "admin"}, `{"role":"admin"}`},
		"nil":    {nil, `{}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec, c := newStub(t)
			require.NoError(t, c.Claims.IDToken.Set(t.Context(), tc.claims))

			call := rec.last(t)
			assert.Equal(t, http.MethodPut, call.Method)
			assert.Equal(t, "/admin0/claims/id-token", call.Path)
			assert.JSONEq(t, tc.body, string(call.Body))
		})
	}
}

func TestIDTokenClaims_Clear(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.IDToken.Clear(t.Context()))

	call := rec.last(t)
	assert.Equal(t, http.MethodDelete, call.Method)
	assert.Equal(t, "/admin0/claims/id-token", call.Path)
}

func TestClaims_SetUser(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.SetUser(t.Context(), "oidc|a/b", auth0mock.UserClaims{
		User:        "ignored",
		IDToken:     map[string]any{"role": "admin"},
		AccessToken: map[string]any{"tier": "gold"},
	}))

	call := rec.last(t)
	assert.Equal(t, http.MethodPut, call.Method)
	assert.Equal(t, "/admin0/claims/users/oidc%7Ca%2Fb", call.RawPath)
	assert.JSONEq(t, `{"id_token":{"role":"admin"},"access_token":{"tier":"gold"}}`, string(call.Body))
}

func TestClaims_GetUser(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"user":"oidc|a/b","id_token":{"role":"admin"}}`))
	}

	got, err := c.Claims.GetUser(t.Context(), "oidc|a/b")
	require.NoError(t, err)
	assert.Equal(t, auth0mock.UserClaims{User: "oidc|a/b", IDToken: map[string]any{"role": "admin"}}, got)

	call := rec.last(t)
	assert.Equal(t, http.MethodGet, call.Method)
	assert.Equal(t, "/admin0/claims/users/oidc%7Ca%2Fb", call.RawPath)
}

func TestClaims_GetUser_Missing(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"statusCode":404,"errorCode":"unknown_user"}`))
	}

	_, err := c.Claims.GetUser(t.Context(), "nobody")
	var apiErr *auth0mock.APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusNotFound, apiErr.StatusCode)
}

func TestClaims_DeleteUser(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	require.NoError(t, c.Claims.DeleteUser(t.Context(), "oidc|a/b"))

	call := rec.last(t)
	assert.Equal(t, http.MethodDelete, call.Method)
	assert.Equal(t, "/admin0/claims/users/oidc%7Ca%2Fb", call.RawPath)
}

func TestClaims_ListUsers(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"user":"jane@example.com","access_token":{"tier":"gold"}}]`))
	}

	got, err := c.Claims.ListUsers(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []auth0mock.UserClaims{{User: "jane@example.com", AccessToken: map[string]any{"tier": "gold"}}}, got)

	call := rec.last(t)
	assert.Equal(t, http.MethodGet, call.Method)
	assert.Equal(t, "/admin0/claims/users", call.Path)
}

func TestClaims_ListUsers_ServerError(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"statusCode":500,"error":"Internal Server Error","message":"boom"}`))
	}

	got, err := c.Claims.ListUsers(t.Context())
	var apiErr *auth0mock.APIError
	require.True(t, errors.As(err, &apiErr))
	assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
	assert.Nil(t, got)
}
