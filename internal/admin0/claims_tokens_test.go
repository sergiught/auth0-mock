package admin0

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/sergiught/auth0-mock/internal/claims"
)

func TestIDTokenClaims_PutGetDelete(t *testing.T) {
	d := newDeps()
	require.Equal(t, 204, doMFAUsers(t, d, "PUT", "/admin0/claims/id-token", `{"role":"admin"}`).Code)

	get := doMFAUsers(t, d, "GET", "/admin0/claims/id-token", "")
	require.Equal(t, 200, get.Code)
	assert.JSONEq(t, `{"role":"admin"}`, get.Body.String())
	assert.JSONEq(t, `{}`, doMFAUsers(t, d, "GET", "/admin0/claims", "").Body.String())

	assert.Equal(t, 204, doMFAUsers(t, d, "DELETE", "/admin0/claims/id-token", "").Code)
	assert.JSONEq(t, `{}`, doMFAUsers(t, d, "GET", "/admin0/claims/id-token", "").Body.String())
}

func TestClaimsUsers_PutGetDelete(t *testing.T) {
	d := newDeps()
	const path = "/admin0/claims/users/auth0%7C1"
	put := doMFAUsers(t, d, "PUT", path, `{"id_token":{"role":"admin"},"access_token":{"tier":"gold"}}`)
	require.Equal(t, 204, put.Code, put.Body.String())

	get := doMFAUsers(t, d, "GET", path, "")
	require.Equal(t, 200, get.Code)
	assert.JSONEq(t, `{"user":"auth0|1","id_token":{"role":"admin"},"access_token":{"tier":"gold"}}`, get.Body.String())

	assert.Equal(t, 204, doMFAUsers(t, d, "DELETE", path, "").Code)

	for _, method := range []string{"GET", "DELETE"} {
		w := doMFAUsers(t, d, method, path, "")
		assert.Equal(t, 404, w.Code, method)
		assert.Equal(t, "unknown_user", gjson.Get(w.Body.String(), "errorCode").String(), method)
		assert.Equal(t, "no claims for user auth0|1", gjson.Get(w.Body.String(), "message").String(), method)
	}
}

func TestClaimsUsers_EscapedSlash(t *testing.T) {
	d := newDeps()
	const path = "/admin0/claims/users/oidc%7Ca%2Fb"
	require.Equal(t, 204, doMFAUsers(t, d, "PUT", path, `{"id_token":{"role":"admin"}}`).Code)
	_, ok := d.Claims.GetUser("oidc|a/b")
	assert.True(t, ok)

	get := doMFAUsers(t, d, "GET", path, "")
	require.Equal(t, 200, get.Code)
	assert.JSONEq(t, `{"user":"oidc|a/b","id_token":{"role":"admin"}}`, get.Body.String())

	assert.Equal(t, 204, doMFAUsers(t, d, "DELETE", path, "").Code)
	assert.Empty(t, d.Claims.Users())
}

func TestClaimsUsers_MalformedEscapeIs400(t *testing.T) {
	router := newRouter(newDeps())
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		// NewRequest refuses a bad escape, so point the raw path at it afterwards.
		req := httptest.NewRequest(method, "/admin0/claims/users/x", strings.NewReader(`{}`))
		req.URL.Path = "/admin0/claims/users/%zz"
		req.URL.RawPath = "/admin0/claims/users/%zz"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		assert.Equal(t, 400, w.Code, method)
		assert.Contains(t, w.Body.String(), "invalid user: ", method)
	}
}

func TestClaimsUsers_List(t *testing.T) {
	d := newDeps()
	assert.JSONEq(t, `[]`, doMFAUsers(t, d, "GET", "/admin0/claims/users", "").Body.String())

	for _, u := range []string{"bob", "alice"} {
		require.Equal(t, 204, doMFAUsers(t, d, "PUT", "/admin0/claims/users/"+u, `{"id_token":{"name":"`+u+`"}}`).Code)
	}
	w := doMFAUsers(t, d, "GET", "/admin0/claims/users", "")
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, `[{"user":"alice","id_token":{"name":"alice"}},{"user":"bob","id_token":{"name":"bob"}}]`, w.Body.String())
}

func TestClaimsUsers_BadBody(t *testing.T) {
	for _, body := range []string{`{"idtoken":{}}`, `{"id_token":"x"}`, `not-json`} {
		t.Run(body, func(t *testing.T) {
			d := newDeps()
			w := doMFAUsers(t, d, "PUT", "/admin0/claims/users/alice", body)
			assert.Equal(t, 400, w.Code)
			assert.Equal(t, "invalid_body", gjson.Get(w.Body.String(), "errorCode").String())
			assert.Empty(t, d.Claims.Users())
		})
	}
}

func TestReset_ClearsIDTokenAndUserClaims(t *testing.T) {
	d := newDeps()
	d.Claims.SetIDToken(map[string]any{"role": "admin"})
	d.Claims.SetUser("alice", claims.UserClaims{IDToken: map[string]any{"role": "admin"}})
	require.Equal(t, 204, doMFAUsers(t, d, "POST", "/admin0/reset", "").Code)
	assert.Empty(t, d.Claims.IDToken())
	assert.Empty(t, d.Claims.Users())
}
