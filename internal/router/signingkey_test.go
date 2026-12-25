package router_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rotate(t *testing.T, h http.Handler, ns, body string) {
	t.Helper()
	rec := nsDo(t, h, http.MethodPost, "/admin0/signing-key/rotate", ns, body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func jwksBody(t *testing.T, h http.Handler, ns string) string {
	t.Helper()
	rec := nsDo(t, h, http.MethodGet, "/.well-known/jwks.json", ns, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return rec.Body.String()
}

func jwksKids(t *testing.T, h http.Handler, ns string) []string {
	t.Helper()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(jwksBody(t, h, ns)), &set))
	kids := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func TestSigningKey_RotateRevokeReset(t *testing.T) {
	t.Parallel()
	h := newNamespaceRouter(t, 0, "")
	atStart := jwksBody(t, h, "")
	tok := nsToken(t, h, "")
	status := func(path string) int {
		return nsDo(t, h, http.MethodGet, path, "", "", "Authorization", "Bearer "+tok).Code
	}

	rotate(t, h, "", "")
	assert.Len(t, jwksKids(t, h, ""), 2)
	assert.Equal(t, http.StatusOK, status("/userinfo"))

	rotate(t, h, "", `{"revokePrevious":true}`)
	assert.Len(t, jwksKids(t, h, ""), 1)
	assert.Equal(t, http.StatusUnauthorized, status("/userinfo"))
	assert.Equal(t, http.StatusUnauthorized, status("/api/v2/users"))

	require.Equal(t, http.StatusNoContent, nsDo(t, h, http.MethodPost, "/admin0/reset", "", "").Code)
	assert.Equal(t, atStart, jwksBody(t, h, ""))
	assert.Equal(t, http.StatusOK, status("/userinfo"))
}
