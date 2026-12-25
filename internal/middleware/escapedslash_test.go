package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEscapedSlash(t *testing.T) {
	tests := []struct{ name, target, escaped string }{
		{"raw character next to an escaped slash", "/users/auth0|a%2Fb/roles", "/users/auth0%7Ca%2Fb/roles"},
		{"lower-case escape", "/users/auth0|a%2fb", "/users/auth0%7Ca%2fb"},
		{"other escapes stay as sent", "/users/auth0|a%2Fb/%72oles", "/users/auth0%7Ca%2Fb/%72oles"},
		{"non-ASCII and braces", "/users/é{a}%2Fb", "/users/%C3%A9%7Ba%7D%2Fb"},
		{"already escaped", "/users/auth0%7Ca%2Fb", "/users/auth0%7Ca%2Fb"},
		{"no escaped slash", "/users/auth0|a/roles", "/users/auth0%7Ca/roles"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tt.target, nil)
			before := *r.URL
			var got string
			EscapedSlash(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.URL.EscapedPath()
			})).ServeHTTP(httptest.NewRecorder(), r)
			assert.Equal(t, tt.escaped, got)
			assert.Equal(t, before, *r.URL, "the caller's request must not change")
		})
	}
}
