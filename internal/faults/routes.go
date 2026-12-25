package faults

import (
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
)

// anyMethods are the methods tried for a rule that names none.
var anyMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

// Serves reports whether routes has path for method ("" = any method). A path
// with "{" must equal a route pattern; any other path must be routed to a
// handler.
func Serves(routes chi.Routes, method, path string) bool {
	methods := anyMethods
	if method != "" {
		methods = []string{strings.ToUpper(method)}
	}
	return slices.ContainsFunc(methods, func(m string) bool {
		pattern := routes.Find(chi.NewRouteContext(), m, path)
		if strings.Contains(path, "{") {
			return pattern == path
		}
		return pattern != ""
	})
}

// routePattern returns the pattern chi routes the request to, or "" when no
// route serves it. Like chi's own routing, it looks up RawPath when set.
func routePattern(routes chi.Routes, r *http.Request) string {
	path := r.URL.RawPath
	if path == "" {
		path = r.URL.Path
	}
	return routes.Find(chi.NewRouteContext(), r.Method, path)
}
