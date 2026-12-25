package faults

import (
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
)

func ok(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

// testRoutes registers a few of the mock's routes, one group of them behind a
// subrouter, and answers the rest as the mock does.
func testRoutes(r chi.Router, h http.HandlerFunc) {
	r.Post("/oauth/token", h)
	r.Route("/api/v2", func(r chi.Router) {
		r.Post("/users", h)
		r.Get("/users/{id}", h)
	})
	r.NotFound(http.NotFound)
}

func TestServes(t *testing.T) {
	r := chi.NewRouter()
	testRoutes(r, ok)

	tests := []struct {
		method string
		path   string
		want   bool
	}{
		{"", "/oauth/token", true},
		{"POST", "/oauth/token", true},
		{"post", "/oauth/token", true},
		{"GET", "/oauth/token", false},
		{"BREW", "/oauth/token", false},
		{"", "/oauth/tokens", false},
		{"", "/api/v2/users/auth0|x", true},
		{"", "/api/v2/users/{id}", true},
		{"GET", "/api/v2/users/{id}", true},
		{"POST", "/api/v2/users/{id}", false},
		{"", "/api/v2/users/{user}", false},
		{"", "/api/v2/{thing}", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, Serves(r, tt.method, tt.path), "%q %s", tt.method, tt.path)
	}
}
