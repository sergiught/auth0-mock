package auth0mocktest_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/router"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/pkg/auth0mock"
	"github.com/sergiught/auth0-mock/pkg/auth0mock/auth0mocktest"
)

const liveIssuer = "https://mock/"

// newLiveMock boots the real router on an httptest server and returns a
// client plus a bearer token the events endpoint accepts.
func newLiveMock(t *testing.T) (*auth0mock.Client, string) {
	t.Helper()
	openapiSpec, err := spec.Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	validator, err := spec.NewValidator(openapiSpec)
	require.NoError(t, err)
	clk := clock.NewControlled()
	ks, err := jwks.NewKeySet(jwks.Config{
		Issuer: liveIssuer, AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
	})
	require.NoError(t, err)
	h, err := router.New(router.Deps{
		Log: zerolog.Nop(), Store: matches.NewStore(), Claims: claims.NewStore(),
		ClaimMappings: claims.NewMappingStore(), Permissions: permissions.NewStore(),
		PKCE: pkce.NewStore(pkce.WithNow(clk.Now)), MFA: mfa.NewStore(mfa.WithNow(clk.Now)),
		Keys: ks, Spec: openapiSpec, Validator: validator, Clock: clk,
		Issuer: liveIssuer, DefaultAudience: liveIssuer + "api/v2/",
		Journal: journal.New(10), EventsReplayBuffer: 10,
	})
	require.NoError(t, err)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"c"}, "client_secret": {"s"},
		"audience": {liveIssuer + "api/v2/"},
	}
	resp, err := http.Post(srv.URL+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode())) //nolint:noctx // Test.
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&tok))

	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)
	return c, tok.AccessToken
}

// SubscribeEvents must return only once the subscription is registered,
// so a push issued straight after it is never lost. With the server fix
// in place but the client wait disabled, this 50-iteration test still
// failed in about 3 of 20 runs.
func TestSubscribeEvents_PushRightAfterSubscribeIsDelivered(t *testing.T) {
	t.Parallel()
	c, bearer := newLiveMock(t)

	for i := range 50 {
		stream := auth0mocktest.SubscribeEvents(t, c, bearer, "")
		offset := strconv.Itoa(i + 1)
		auth0mocktest.MustPush(t, c, `{"type":"offset-only","offset":"`+offset+`"}`)
		evt := stream.NextEvent(t, 2*time.Second)
		assert.Equal(t, offset, evt.ID, "iteration %d", i)
		stream.Close()
		auth0mocktest.WaitForActiveSubscribers(t, c, 0, 5*time.Second)
	}
}
