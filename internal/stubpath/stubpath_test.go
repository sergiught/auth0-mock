package stubpath

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCanonical(t *testing.T) {
	for path, want := range map[string]string{
		"/users/auth0|1":     "/users/auth0|1",
		"/users/auth0%7C1":   "/users/auth0|1",
		"/users/auth0%7c1":   "/users/auth0|1",
		"/users/x%2froles":   "/users/x%2Froles",
		"/users/x/roles":     "/users/x/roles",
		"/users/100%":        "/users/100%25",
		"/users/100%25":      "/users/100%25",
		"/users/%7Bid%7D":    "/users/%7Bid%7D",
		"/users/{id}":        "/users/{id}",
		"/users/{id}/%72ole": "/users/{id}/%72ole",
	} {
		assert.Equal(t, want, Canonical(path), path)
		assert.Equal(t, want, Canonical(want), "canonical paths stay as they are")
	}
}
