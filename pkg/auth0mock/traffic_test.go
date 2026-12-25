package auth0mock_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/router"
	"github.com/sergiught/auth0-mock/internal/testkit"
	"github.com/sergiught/auth0-mock/internal/traffic"
	"github.com/sergiught/auth0-mock/pkg/auth0mock"
)

// clientCredentials is a client_credentials token request for the Management API.
var clientCredentials = url.Values{
	"grant_type": {"client_credentials"}, "client_id": {"c"}, "client_secret": {"s"}, "audience": {"https://mock/api/v2/"},
}

// newTrafficServer runs the real router with namespaces enabled and a traffic
// log of the given size.
func newTrafficServer(t *testing.T, size int) (*httptest.Server, *auth0mock.Client) {
	t.Helper()
	const issuer = "https://mock/"
	openapiSpec, validator := testkit.Management(t)
	clk := clock.NewControlled()
	ks := testkit.KeySet(t, jwks.Config{Issuer: issuer, AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now})
	h, err := router.New(router.Deps{
		Log: zerolog.Nop(), Store: matches.NewStore(), Claims: claims.NewStore(), ClaimMappings: claims.NewMappingStore(),
		Permissions: permissions.NewStore(), PKCE: pkce.NewStore(pkce.WithNow(clk.Now)), MFA: mfa.NewStore(mfa.WithNow(clk.Now)),
		Keys: ks, Spec: openapiSpec, Validator: validator, Clock: clk,
		Issuer: issuer, DefaultAudience: issuer + "api/v2/",
		Journal: journal.New(10), Traffic: traffic.New(size), EventsReplayBuffer: 10, NamespaceMax: 4,
	})
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)
	return srv, c
}

// postToken calls /oauth/token and returns the refresh token, if one came back.
func postToken(t *testing.T, base string, form url.Values) string {
	t.Helper()
	resp, err := http.PostForm(base+"/oauth/token", form)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out.RefreshToken
}

func TestTrafficListCountsRefreshes(t *testing.T) {
	t.Parallel()
	srv, c := newTrafficServer(t, 10)

	refresh := postToken(t, srv.URL, url.Values{
		"grant_type": {"password"}, "client_id": {"app"}, "username": {"jane@example.com"},
		"password": {"pw"}, "scope": {"openid offline_access"},
	})
	require.NotEmpty(t, refresh)
	postToken(t, srv.URL, url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {refresh}})

	got, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{GrantType: "refresh_token"})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, http.StatusOK, got[0].Status)
	assert.Equal(t, "/oauth/token", got[0].Path)
	assert.Equal(t, "app", got[0].ClientID)
	assert.Equal(t, "refresh_token", got[0].GrantType)
}

func TestTrafficListOwnNamespaceOnly(t *testing.T) {
	t.Parallel()
	srv, c := newTrafficServer(t, 10)
	ns, err := c.Namespace("a")
	require.NoError(t, err)

	postToken(t, srv.URL+"/ns/a", clientCredentials)
	postToken(t, srv.URL, clientCredentials)

	for _, client := range []*auth0mock.Client{c, ns} {
		got, err := client.Traffic.List(t.Context(), auth0mock.TrafficFilter{GrantType: "client_credentials"})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, client.NamespaceID(), got[0].Namespace)
		assert.Equal(t, "/oauth/token", got[0].Path)
	}
}

func TestTrafficListNamespaceFromTheBaseURL(t *testing.T) {
	t.Parallel()
	srv, _ := newTrafficServer(t, 10)
	c, err := auth0mock.NewClient(srv.URL + "/ns/a/")
	require.NoError(t, err)

	postToken(t, srv.URL+"/ns/a", clientCredentials)
	postToken(t, srv.URL, clientCredentials)

	got, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{})
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "a", got[0].Namespace)
	assert.Empty(t, c.NamespaceID())
}

func TestTrafficListSince(t *testing.T) {
	t.Parallel()
	srv, c := newTrafficServer(t, 10)
	postToken(t, srv.URL, clientCredentials)

	first, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{})
	require.NoError(t, err)
	require.Len(t, first, 1)
	since := auth0mock.TrafficFilter{Since: first[0].Seq}

	got, err := c.Traffic.List(t.Context(), since)
	require.NoError(t, err)
	assert.Empty(t, got)

	postToken(t, srv.URL, clientCredentials)
	got, err = c.Traffic.List(t.Context(), since)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Greater(t, got[0].Seq, first[0].Seq)
}

func TestTrafficListQueryString(t *testing.T) {
	t.Parallel()
	var raw atomic.Value
	raw.Store("")
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, r *http.Request) {
		raw.Store(r.URL.RawQuery)
		_, _ = w.Write([]byte(`{"size":10,"entries":[]}`))
	}

	_, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{
		Method: "POST", Path: "/oauth/token", GrantType: "password", ClientID: "app",
		Status: 429, Since: 7, Limit: 3,
	})
	require.NoError(t, err)
	assert.Equal(t,
		"clientId=app&grantType=password&limit=3&method=POST&namespace=&path=%2Foauth%2Ftoken&since=7&status=429",
		raw.Load())

	_, err = c.Traffic.List(t.Context(), auth0mock.TrafficFilter{})
	require.NoError(t, err)
	assert.Equal(t, "namespace=", raw.Load())
}

func TestTrafficListLogOff(t *testing.T) {
	t.Parallel()
	_, c := newTrafficServer(t, 0)

	_, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{})
	require.EqualError(t, err, "auth0mock: Traffic.List: the traffic log is off (TRAFFIC_LOG_SIZE=0)")
}

func TestTrafficListServerError(t *testing.T) {
	t.Parallel()
	_, c := newTrafficServer(t, 10)

	_, err := c.Traffic.List(t.Context(), auth0mock.TrafficFilter{Path: "oauth/token"})
	var apiErr *auth0mock.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
}

func TestTrafficClear(t *testing.T) {
	t.Parallel()
	srv, c := newTrafficServer(t, 10)
	ns, err := c.Namespace("a")
	require.NoError(t, err)
	postToken(t, srv.URL, clientCredentials)
	postToken(t, srv.URL+"/ns/a", clientCredentials)

	require.NoError(t, ns.Traffic.Clear(t.Context()))

	for _, client := range []*auth0mock.Client{c, ns} {
		got, err := client.Traffic.List(t.Context(), auth0mock.TrafficFilter{})
		require.NoError(t, err)
		assert.Empty(t, got)
	}
}

func TestTrafficEntryMatchesTheServer(t *testing.T) {
	t.Parallel()
	names := func(v any) []string {
		var out []string
		for _, f := range reflect.VisibleFields(reflect.TypeOf(v)) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			out = append(out, name)
		}
		return out
	}

	assert.ElementsMatch(t, names(traffic.Entry{}), names(auth0mock.TrafficEntry{}))
}

// A mock older than release 0.237.0 ignores the filters and answers with its
// whole log, which must not pass as a filtered one.
func TestTrafficListFilterIgnored(t *testing.T) {
	t.Parallel()
	const entry = `{"size":10,"entries":[{"method":"POST","path":"/oauth/token",` +
		`"grantType":"password","clientId":"app","status":200,"namespace":""}]}`
	for _, tc := range []struct {
		name    string
		ns      string
		filter  auth0mock.TrafficFilter
		ignored bool
		entry   string
	}{
		{name: "method", filter: auth0mock.TrafficFilter{Method: "GET"}, ignored: true},
		{name: "path", filter: auth0mock.TrafficFilter{Path: "/oauth/revoke"}, ignored: true},
		{name: "grant type", filter: auth0mock.TrafficFilter{GrantType: "refresh_token"}, ignored: true},
		{name: "client id", filter: auth0mock.TrafficFilter{ClientID: "other"}, ignored: true},
		{name: "status", filter: auth0mock.TrafficFilter{Status: 429}, ignored: true},
		{name: "namespace set", ns: "a", ignored: true},
		{name: "namespace empty", ignored: true, entry: `{"size":10,"entries":[{"namespace":"a"}]}`},
		{name: "method case", filter: auth0mock.TrafficFilter{Method: "post"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := entry
			if tc.entry != "" {
				body = tc.entry
			}
			rec, c := newStub(t)
			rec.respond = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
			if tc.ns != "" {
				var err error
				c, err = c.Namespace(tc.ns)
				require.NoError(t, err)
			}

			got, err := c.Traffic.List(t.Context(), tc.filter)
			if tc.ignored {
				require.EqualError(t, err, "auth0mock: Traffic.List: the mock ignored the filter; it needs release 0.237.0 or newer")
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, 1)
		})
	}
}
