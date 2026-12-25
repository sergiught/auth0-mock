package mgmtapi

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/sergiught/auth0-mock/internal/matches"
)

// GET /users/x%2Froles asks for the user whose ID is "x/roles". It is not
// GET /users/x/roles, which lists the roles of the user "x".
func TestStubDoesNotAnswerForAnIDWithASlash(t *testing.T) {
	e := newTmplEnv(t, true)
	e.register(t, matches.Registration{Method: "GET", Path: "/api/v2/users/x/roles",
		Response: matches.ResponseDef{Status: 200, Body: json.RawMessage(`[]`)}})

	w := e.do("GET", "/api/v2/users/x%2Froles", "")
	require.Equal(t, 404, w.Code, w.Body.String())
	assert.Equal(t, "no_match", gjson.Get(w.Body.String(), "errorCode").String())
	assert.Contains(t, w.Body.String(), "/api/v2/users/x%2Froles")

	require.Equal(t, 200, e.do("GET", "/api/v2/users/x/roles", "").Code)
}

func TestStubPathMayBeEscaped(t *testing.T) {
	tests := []struct{ name, stub, call string }{
		{"slash in the ID", "/api/v2/resource-servers/https%3A%2F%2Fapi.example.com", "/api/v2/resource-servers/https%3A%2F%2Fapi.example.com"},
		{"slash in the ID, rest unescaped", "/api/v2/resource-servers/https:%2F%2Fapi.example.com", "/api/v2/resource-servers/https%3A%2F%2Fapi.example.com"},
		{"lower-case escape", "/api/v2/resource-servers/a%2fb", "/api/v2/resource-servers/a%2Fb"},
		{"escaped stub, unescaped call", "/api/v2/resource-servers/a%7Cb", "/api/v2/resource-servers/a|b"},
		{"unescaped stub, escaped call", "/api/v2/resource-servers/a|b", "/api/v2/resource-servers/a%7Cb"},
		{"percent in the ID", "/api/v2/resource-servers/100%25", "/api/v2/resource-servers/100%25"},
		{"bare percent in the stub", "/api/v2/resource-servers/100%", "/api/v2/resource-servers/100%25"},
		{"bare percent next to an escape", "/api/v2/resource-servers/a%2Fb%", "/api/v2/resource-servers/a%2Fb%25"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTmplEnv(t, true)
			e.register(t, matches.Registration{Method: "GET", Path: tt.stub,
				Response: matches.ResponseDef{Status: 200, Body: json.RawMessage(`{"name":"stubbed"}`)}})

			w := e.do("GET", tt.call, "")
			require.Equal(t, 200, w.Code, w.Body.String())
			assert.JSONEq(t, `{"name":"stubbed"}`, w.Body.String())
		})
	}
}
