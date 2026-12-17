package auth0mock_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/pkg/auth0mock"
)

func TestGetters_SurfaceServerErrorsAsAPIError(t *testing.T) {
	t.Parallel()
	for name, call := range map[string]func(context.Context, *auth0mock.Client) error{
		"claims get": func(ctx context.Context, c *auth0mock.Client) error { _, err := c.Claims.Get(ctx); return err },
		"clock get":  func(ctx context.Context, c *auth0mock.Client) error { _, err := c.Clock.Get(ctx); return err },
		"mfa get":    func(ctx context.Context, c *auth0mock.Client) error { _, err := c.MFA.Get(ctx); return err },
		"mfa users":  func(ctx context.Context, c *auth0mock.Client) error { _, err := c.MFA.ListUsers(ctx); return err },
		"permissions all": func(ctx context.Context, c *auth0mock.Client) error {
			_, err := c.Permissions.All(ctx)
			return err
		},
		"permissions get": func(ctx context.Context, c *auth0mock.Client) error {
			_, err := c.Permissions.Get(ctx, "https://api")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec, c := newStub(t)
			rec.respond = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"statusCode":500,"error":"Internal Server Error","message":"it broke","errorCode":"boom"}`))
			}

			err := call(t.Context(), c)
			require.Error(t, err)
			var apiErr *auth0mock.APIError
			require.True(t, errors.As(err, &apiErr))
			assert.Equal(t, http.StatusInternalServerError, apiErr.StatusCode)
			assert.Equal(t, "boom", apiErr.ErrorCode)
		})
	}
}

func TestClockGet_RejectsUnparseableTimestamp(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"now":"yesterday"}`))
	}

	_, err := c.Clock.Get(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "yesterday")
}

func TestGetters_NullBodiesBecomeEmptyValues(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`null`))
	}

	claims, err := c.Claims.Get(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string]any{}, claims)

	perms, err := c.Permissions.All(t.Context())
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{}, perms)

	scopes, err := c.Permissions.Get(t.Context(), "https://api")
	require.NoError(t, err)
	assert.Empty(t, scopes)
	assert.NotNil(t, scopes)
}

func TestNamespace_Errors(t *testing.T) {
	t.Parallel()
	_, c := newStub(t)

	_, err := c.Namespace("bad id!")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `auth0mock: Namespace: invalid id "bad id!"`)

	ns, err := c.Namespace("team-a")
	require.NoError(t, err)
	_, err = ns.Namespace("nested")
	assert.EqualError(t, err, `auth0mock: Namespace: client is already scoped to namespace "team-a"`)

	assert.EqualError(t, c.DeleteNamespace(t.Context()), "auth0mock: DeleteNamespace: client is not namespaced")
}

func TestExpireEventsBefore_RequiresCursor(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)

	n, err := c.Events.ExpireEventsBefore(t.Context(), "")
	assert.Equal(t, 0, n)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ExpireEventsBefore: cursor is required")
	rec.mu.Lock()
	defer rec.mu.Unlock()
	assert.Empty(t, rec.calls, "no request is sent")
}

func TestClient_CancelledContextFailsBeforeSending(t *testing.T) {
	t.Parallel()
	_, c := newStub(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := c.MFA.Get(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
}
