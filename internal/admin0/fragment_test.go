package admin0_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/admin0"
	"github.com/sergiught/auth0-mock/internal/spec"
)

func TestAdmin0FragmentDescribesEveryMountedRoute(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromData(admin0.Fragment)
	require.NoError(t, err)
	require.NoError(t, doc.Validate(t.Context()))
	// {method, path, expected tag} — admin0 is split into Claims / Permissions
	// / MFA / Expectations so the docs sidebar group→tag nesting is meaningful.
	want := [][3]string{
		{"POST", "/admin0/reset", "Expectations"},
		{"POST", "/admin0/expectations", "Expectations"},
		{"GET", "/admin0/expectations", "Expectations"},
		{"DELETE", "/admin0/expectations", "Expectations"},
		{"GET", "/admin0/claims", "Claims"},
		{"PUT", "/admin0/claims", "Claims"},
		{"DELETE", "/admin0/claims", "Claims"},
		{"GET", "/admin0/permissions", "Permissions"},
		{"DELETE", "/admin0/permissions", "Permissions"},
		{"GET", "/admin0/permissions/{audience}", "Permissions"},
		{"PUT", "/admin0/permissions/{audience}", "Permissions"},
		{"DELETE", "/admin0/permissions/{audience}", "Permissions"},
		{"GET", "/admin0/mfa-required", "MFA"},
		{"PUT", "/admin0/mfa-required", "MFA"},
		{"GET", "/admin0/mfa/users", "MFA"},
		{"GET", "/admin0/mfa/users/{user}", "MFA"},
		{"PUT", "/admin0/mfa/users/{user}", "MFA"},
		{"DELETE", "/admin0/mfa/users/{user}", "MFA"},
		{"POST", "/admin0/events/expire", "Event Producer"},
		{"GET", "/admin0/traffic", "Traffic"},
		{"GET", "/admin0/traffic/stream", "Traffic"},
		{"DELETE", "/admin0/traffic", "Traffic"},
	}
	for _, mp := range want {
		method, path, tag := mp[0], mp[1], mp[2]
		item := doc.Paths.Value(path)
		require.NotNilf(t, item, "missing path %s", path)
		op := item.GetOperation(method)
		require.NotNilf(t, op, "%s %s missing", method, path)
		assert.Containsf(t, op.Tags, tag, "%s %s missing tag %s", method, path, tag)
	}

	// Walk the real router too, so a new route cannot be left out of the spec.
	// Events and Validator are set because the events routes need them.
	r := chi.NewRouter()
	admin0.Mount(r, admin0.Deps{Validator: &spec.Validator{}, Events: &captureHub{}})
	require.NoError(t, chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		path := strings.Replace(route, "/permissions/*", "/permissions/{audience}", 1)
		item := doc.Paths.Value(path)
		if assert.NotNilf(t, item, "missing path %s", path) {
			assert.NotNilf(t, item.GetOperation(method), "%s %s missing", method, path)
		}
		return nil
	}))
}
