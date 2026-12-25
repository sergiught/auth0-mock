package router_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/router"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

const refreshGrant = "grant_type=refresh_token&client_id=c&client_secret=s&refresh_token=r"

func newFaultRouter(t *testing.T, tweak func(*router.Deps)) http.Handler {
	t.Helper()
	return newNamespaceRouterWith(t, 4, "", func(d *router.Deps) {
		d.Traffic = traffic.New(50)
		if tweak != nil {
			tweak(d)
		}
	})
}

func addFault(t *testing.T, h http.Handler, ns, rule string) {
	t.Helper()
	rec := nsDo(t, h, http.MethodPost, "/admin0/faults", ns, rule)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

// trafficFor returns the recorded entries for path.
func trafficFor(t *testing.T, h http.Handler, path string) []traffic.Entry {
	t.Helper()
	rec := nsDo(t, h, http.MethodGet, "/admin0/traffic", "", "")
	require.Equal(t, http.StatusOK, rec.Code)
	var out struct {
		Entries []traffic.Entry `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	var found []traffic.Entry
	for _, e := range out.Entries {
		if e.Path == path {
			found = append(found, e)
		}
	}
	return found
}

func TestRouter_FaultFailsOnceThenWorks(t *testing.T) {
	h := newFaultRouter(t, nil)
	addFault(t, h, "", `{"path":"/oauth/token","match":{"grant_type":"refresh_token"},`+
		`"status":429,"headers":{"Retry-After":"1"},"body":{"error":"too_many_requests"},"times":1}`)

	// Another grant does not match.
	nsToken(t, h, "")

	rec := nsDo(t, h, http.MethodPost, "/oauth/token", "", refreshGrant, "Origin", "http://localhost:3000")
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Equal(t, "http://localhost:3000", rec.Header().Get("Access-Control-Allow-Origin"))
	assert.JSONEq(t, `{"error":"too_many_requests"}`, rec.Body.String())

	rec = nsDo(t, h, http.MethodPost, "/oauth/token", "", refreshGrant)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	entries := trafficFor(t, h, "/oauth/token")
	require.Len(t, entries, 3)
	assert.Equal(t, "refresh_token", entries[1].GrantType)
	assert.Equal(t, "fault", entries[1].Outcome)
	assert.Equal(t, http.StatusTooManyRequests, entries[1].Status)
	assert.Empty(t, entries[2].Outcome)
}

func TestRouter_FaultDelaysThenAnswers(t *testing.T) {
	h := newFaultRouter(t, nil)
	addFault(t, h, "", `{"path":"/oauth/token","delay":"100ms"}`)

	start := time.Now()
	nsToken(t, h, "")
	assert.GreaterOrEqual(t, time.Since(start), 100*time.Millisecond)
}

func TestRouter_FaultDropsConnection(t *testing.T) {
	h := newFaultRouter(t, nil)
	addFault(t, h, "", `{"path":"/.well-known/jwks.json","drop":true}`)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/.well-known/jwks.json", http.NoBody)
	require.NoError(t, err)
	res, err := srv.Client().Do(req)
	if err == nil {
		require.NoError(t, res.Body.Close())
	}
	require.Error(t, err)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		entries := trafficFor(t, h, "/.well-known/jwks.json")
		// The client may try an idempotent request again.
		if assert.NotEmpty(c, entries) {
			assert.Equal(c, 0, entries[0].Status)
			assert.Equal(c, "fault", entries[0].Outcome)
		}
	}, time.Second, 10*time.Millisecond)
}

func TestRouter_FaultRunsBeforeAuthentication(t *testing.T) {
	h := newFaultRouter(t, nil)
	addFault(t, h, "", `{"path":"/userinfo","status":503}`)
	addFault(t, h, "", `{"path":"/api/v2/users/{id}","status":500}`)

	rec := nsDo(t, h, http.MethodGet, "/userinfo", "", "")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	rec = nsDo(t, h, http.MethodGet, "/api/v2/users/abc", "", "")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

	rec = nsDo(t, h, http.MethodGet, "/admin0/journal", "", "")
	var out struct {
		Entries []struct {
			Operation string `json:"operation"`
			Outcome   string `json:"outcome"`
		} `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Len(t, out.Entries, 1)
	assert.Equal(t, "fault", out.Entries[0].Outcome)
	assert.Equal(t, "/api/v2/users/{id}", out.Entries[0].Operation)
}

func TestRouter_FaultPathChecks(t *testing.T) {
	h := newFaultRouter(t, nil)
	tests := []struct{ rule, msg string }{
		{`{"method":"post","path":"/oauth/tokens","status":500}`, "the mock does not serve POST /oauth/tokens"},
		{`{"method":"PSOT","path":"/oauth/token","status":500}`, "the mock does not serve PSOT /oauth/token"},
		{`{"path":"/admin0","status":500}`, "admin routes cannot be made to fail"},
		{`{"path":"/admin0/reset","status":500}`, "admin routes cannot be made to fail"},
	}
	for _, tt := range tests {
		rec := nsDo(t, h, http.MethodPost, "/admin0/faults", "", tt.rule)
		assert.Equal(t, http.StatusBadRequest, rec.Code, tt.rule)
		assert.Contains(t, rec.Body.String(), tt.msg, tt.rule)
		assert.Contains(t, rec.Body.String(), "invalid_path", tt.rule)
	}

	addFault(t, h, "", `{"path":"/healthz","status":500}`)
	rec := nsDo(t, h, http.MethodGet, "/admin0/faults", "", "")
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "/healthz")
}

func TestRouter_ResetClearsFaults(t *testing.T) {
	h := newFaultRouter(t, nil)
	addFault(t, h, "", `{"path":"/oauth/token","status":500}`)

	rec := nsDo(t, h, http.MethodPost, "/admin0/reset", "", "")
	require.Equal(t, http.StatusNoContent, rec.Code)

	nsToken(t, h, "")
	rec = nsDo(t, h, http.MethodGet, "/admin0/faults", "", "")
	assert.JSONEq(t, `{"rules":[]}`, rec.Body.String())
}

func TestRouter_FaultKeepsPasswordOutOfLogs(t *testing.T) {
	h := newFaultRouter(t, func(d *router.Deps) {
		d.MgmtEngine = mgmtstore.NewEngine(d.Spec, d.Validator)
		d.Mgmt = d.MgmtEngine.NewStore(d.Clock.Now)
	})
	addFault(t, h, "", `{"method":"POST","path":"/api/v2/users","status":500}`)

	const password = "Sup3r-Secret-Pa55"
	rec := nsDo(t, h, http.MethodPost, "/api/v2/users", "",
		`{"email":"a@example.com","connection":"Username-Password-Authentication","password":"`+password+`"}`,
		"Content-Type", "application/json")
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	for _, path := range []string{"/admin0/journal", "/admin0/traffic"} {
		rec = nsDo(t, h, http.MethodGet, path, "", "")
		body := rec.Body.String()
		assert.Contains(t, body, "a@example.com", path)
		assert.False(t, strings.Contains(body, password), "%s shows the password", path)
	}
}
