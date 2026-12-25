package router_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// curl and fetch send a | as it is. The %2F next to it must stay part of the ID.
func TestRouter_EscapedSlashNextToARawCharacter(t *testing.T) {
	for _, ns := range []string{"", "one"} {
		t.Run("namespace "+ns, func(t *testing.T) {
			h := newFaultRouter(t, nil)
			bearer := "Bearer " + nsToken(t, h, ns)
			add := func(body string) {
				t.Helper()
				rec := nsDo(t, h, http.MethodPost, "/admin0/expectations", ns, body)
				require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
			}
			add(`{"method":"GET","path":"/api/v2/users/auth0|a/roles","response":{"status":200,"body":[]}}`)
			add(`{"method":"GET","path":"/api/v2/users/{id}","response":{"status":200,"template":true,"body":{"user_id":"{{path.id}}"}}}`)

			rec := nsDo(t, h, http.MethodGet, "/api/v2/users/auth0|a%2Froles", ns, "", "Authorization", bearer)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `{"user_id":"auth0|a/roles"}`, rec.Body.String())

			rec = nsDo(t, h, http.MethodGet, "/api/v2/users/auth0|a/roles", ns, "", "Authorization", bearer)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.JSONEq(t, `[]`, rec.Body.String())
		})
	}
}
