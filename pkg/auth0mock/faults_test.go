package auth0mock_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/pkg/auth0mock"
)

// tokenCall asks base for a client_credentials token and returns the answer's
// status and body.
func tokenCall(t *testing.T, base string) (int, string) {
	t.Helper()
	resp, err := http.Post(base+"/oauth/token", "application/x-www-form-urlencoded",
		strings.NewReader("grant_type=client_credentials&client_id=c&client_secret=s&audience=https://mock/api/v2/"))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func TestFaults_Add_FailsOnceThenWorks(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)

	got, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{
		Method: "post", Path: "/oauth/token", Match: map[string]string{"grant_type": "client_credentials"},
		Status: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "1"},
		Body: map[string]any{"error": "too_many_requests"}, Times: 1,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, got.ID)
	assert.Equal(t, http.MethodPost, got.Method)
	assert.Equal(t, "/oauth/token", got.Path)
	assert.Equal(t, map[string]string{"grant_type": "client_credentials"}, got.Match)
	assert.Equal(t, http.StatusTooManyRequests, got.Status)
	assert.Equal(t, map[string]string{"Retry-After": "1"}, got.Headers)
	assert.Equal(t, json.RawMessage(`{"error":"too_many_requests"}`), got.Body)
	assert.Equal(t, 1, got.Times)

	status, body := tokenCall(t, srv.URL)
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.JSONEq(t, `{"error":"too_many_requests"}`, body)
	status, _ = tokenCall(t, srv.URL)
	assert.Equal(t, http.StatusOK, status)
}

func TestFaults_DelayRoundTrips(t *testing.T) {
	t.Parallel()
	_, c := newNamespaceServer(t)

	added, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/oauth/token", Delay: 1500 * time.Millisecond})
	require.NoError(t, err)
	assert.Equal(t, 1500*time.Millisecond, added.Delay)

	rules, err := c.Faults.List(t.Context())
	require.NoError(t, err)
	require.Len(t, rules, 1)
	assert.Equal(t, added, rules[0])
}

func TestFaults_ListedRuleCanBeAddedAgain(t *testing.T) {
	t.Parallel()
	_, c := newNamespaceServer(t)

	// A number too large for a float64 shows that the body is not decoded on the way.
	const body = `{"n":12345678901234567890}`
	_, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{
		Path: "/oauth/token", Status: http.StatusServiceUnavailable, Body: json.RawMessage(body),
	})
	require.NoError(t, err)
	_, err = c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/userinfo", Drop: true})
	require.NoError(t, err)

	rules, err := c.Faults.List(t.Context())
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Nil(t, rules[1].Body, "a rule without a body must read back without one")
	for _, r := range rules {
		again, err := c.Faults.Add(t.Context(), r)
		require.NoError(t, err)
		assert.NotEqual(t, r.ID, again.ID)
		again.ID = r.ID
		assert.Equal(t, r, again)
	}
	assert.Equal(t, json.RawMessage(body), rules[0].Body)
}

func TestFaults_NamespaceRuleLeavesRootAlone(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)
	ns, err := c.Namespace("a")
	require.NoError(t, err)

	_, err = ns.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/oauth/token", Status: http.StatusInternalServerError})
	require.NoError(t, err)

	status, _ := tokenCall(t, srv.URL)
	assert.Equal(t, http.StatusOK, status)
	status, _ = tokenCall(t, ns.BaseURL())
	assert.Equal(t, http.StatusInternalServerError, status)
	rules, err := c.Faults.List(t.Context())
	require.NoError(t, err)
	assert.Empty(t, rules)
}

func TestFaults_Add_BadPath(t *testing.T) {
	t.Parallel()
	_, c := newNamespaceServer(t)

	got, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/oauth/tokens", Status: http.StatusInternalServerError})
	var apiErr *auth0mock.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
	assert.Equal(t, "invalid_path", apiErr.ErrorCode)
	assert.Zero(t, got)
}

func TestFaults_Add_UnmarshallableBody(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)

	_, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/oauth/token", Status: 500, Body: make(chan int)})
	var typeErr *json.UnsupportedTypeError
	require.ErrorAs(t, err, &typeErr)
	assert.Empty(t, rec.calls)
}

func TestFaults_DeleteClearAndReset(t *testing.T) {
	t.Parallel()
	_, c := newNamespaceServer(t)
	add := func() auth0mock.FaultRule {
		r, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/oauth/token", Status: 500})
		require.NoError(t, err)
		return r
	}
	ids := func() []string {
		rules, err := c.Faults.List(t.Context())
		require.NoError(t, err)
		out := []string{}
		for _, r := range rules {
			out = append(out, r.ID)
		}
		return out
	}

	first, second := add(), add()
	require.NoError(t, c.Faults.Delete(t.Context(), first.ID))
	assert.Equal(t, []string{second.ID}, ids())
	require.NoError(t, c.Faults.Delete(t.Context(), "unknown"))

	require.NoError(t, c.Faults.Clear(t.Context()))
	assert.Empty(t, ids())

	add()
	require.NoError(t, c.Reset(t.Context()))
	assert.Empty(t, ids())
}

func TestFaults_List_ServerError(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}

	rules, err := c.Faults.List(t.Context())
	var apiErr *auth0mock.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Nil(t, rules)
}

// TestFaults_Drop_GetCanBeSentAgain holds what the doc comment of
// FaultRule.Drop says about Go's http.Client.
func TestFaults_Drop_GetCanBeSentAgain(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)
	hc := srv.Client()
	get := func() (int, error) {
		resp, err := hc.Get(srv.URL + "/.well-known/jwks.json")
		if err != nil {
			return 0, err
		}
		defer func() { _ = resp.Body.Close() }()
		// Reading to the end hands the connection back for the next call.
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	dropOnce := func() {
		_, err := c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/.well-known/jwks.json", Drop: true, Times: 1})
		require.NoError(t, err)
	}

	dropOnce()
	_, err := get()
	require.ErrorIs(t, err, io.EOF, "a new connection is not retried")

	status, err := get()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	dropOnce()
	status, err = get()
	require.NoError(t, err, "a used connection is retried")
	assert.Equal(t, http.StatusOK, status)

	// The connection is used again, but a DELETE is not sent a second time.
	_, err = c.Faults.Add(t.Context(), auth0mock.FaultRule{Path: "/api/v2/users/{id}", Drop: true, Times: 1})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, srv.URL+"/api/v2/users/u1", http.NoBody)
	require.NoError(t, err)
	var reused bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	resp, err := hc.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	require.ErrorIs(t, err, io.EOF, "a DELETE is not retried")
	assert.True(t, reused, "the DELETE must go out on a used connection")
}

func TestFaultRule_JSON(t *testing.T) {
	t.Parallel()

	t.Run("leaves out the ID and empty fields", func(t *testing.T) {
		t.Parallel()
		got, err := json.Marshal(auth0mock.FaultRule{
			ID: "r1", Path: "/userinfo", Match: map[string]string{}, Headers: map[string]string{},
		})
		require.NoError(t, err)
		assert.Equal(t, `{"path":"/userinfo"}`, string(got))
	})

	t.Run("sends every field", func(t *testing.T) {
		t.Parallel()
		got, err := json.Marshal(auth0mock.FaultRule{
			Method: "GET", Path: "/userinfo", Match: map[string]string{"a": "b"}, Status: 503,
			Headers: map[string]string{"c": "d"}, Body: "down", Delay: 3 * time.Second, Drop: true, Times: 2,
		})
		require.NoError(t, err)
		assert.JSONEq(t, `{"method":"GET","path":"/userinfo","match":{"a":"b"},"status":503,`+
			`"headers":{"c":"d"},"body":"down","delay":"3s","drop":true,"times":2}`, string(got))
	})

	t.Run("reads the delay as it was sent", func(t *testing.T) {
		t.Parallel()
		var r auth0mock.FaultRule
		require.NoError(t, json.Unmarshal([]byte(`{"id":"r1","path":"/userinfo","delay":"1500ms"}`), &r))
		assert.Equal(t, auth0mock.FaultRule{ID: "r1", Path: "/userinfo", Delay: 1500 * time.Millisecond}, r)
	})

	t.Run("refuses a delay it cannot parse", func(t *testing.T) {
		t.Parallel()
		var r auth0mock.FaultRule
		err := json.Unmarshal([]byte(`{"path":"/userinfo","delay":"soon"}`), &r)
		require.ErrorContains(t, err, `"soon"`)
	})
}
