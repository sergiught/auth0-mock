package traffic_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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

	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/middleware"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

func ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

func serve(l *traffic.Log, namespaces bool, h http.HandlerFunc, method, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	l.Middleware(namespaces)(h).ServeHTTP(rec, req)

	return rec
}

func TestMiddleware_SkipsExcludedPaths(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		ns           bool
	}{
		{"GET", "/admin0/journal", false},
		{"HEAD", "/admin0/claims", false},
		{"GET", "/admin0/traffic", false},
		{"POST", "/admin0/traffic", false},
		{"DELETE", "/admin0/traffic", false},
		{"GET", "/admin0/traffic/stream", false},
		{"GET", "/", false},
		{"GET", "/ui", false},
		{"GET", "/ui/app.js", false},
		{"GET", "/docs", false},
		{"GET", "/docs/x", false},
		{"GET", "/healthz", false},
		{"GET", "/readyz", false},
		{"GET", "/openapi.json", false},
		{"GET", "/openapi.yaml", false},
		{"GET", "/favicon.ico", false},
		{"GET", "/ns/a/healthz", true},
	} {
		l := traffic.New(10)
		serve(l, tc.ns, ok, tc.method, tc.path, nil, nil)
		assert.Empty(t, l.List(traffic.Filter{}, 0, 0), "%s %s", tc.method, tc.path)
	}
}

func TestMiddleware_RecordsNonGetRoot(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, ok, "POST", "/", nil, nil)
	require.Len(t, l.List(traffic.Filter{}, 0, 0), 1)
}

func TestMiddleware_RawPath(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, ok, "GET", "/api/v2/users/a%2Fb", nil, nil)
	serve(l, false, ok, "GET", "/api/v2/users/plain", nil, nil)
	serve(l, true, ok, "GET", "/ns/t/api/v2/users/a%2Fb%3F", nil, nil)
	serve(l, true, ok, "GET", "/ns/t/api/v2/users/a%20b", nil, nil)

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 4)
	assert.Equal(t, "/api/v2/users/a/b", es[0].Path)
	assert.Equal(t, "/api/v2/users/a%2Fb", es[0].RawPath)
	assert.Empty(t, es[1].RawPath)
	assert.Equal(t, "/api/v2/users/a/b?", es[2].Path)
	assert.Equal(t, "/api/v2/users/a%2Fb%3F", es[2].RawPath)
	assert.Equal(t, "/api/v2/users/a%20b", es[3].RawPath)
}

func TestMiddleware_RecordsAdminWrites(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, ok, "POST", "/admin0/claims", nil, nil)
	serve(l, false, ok, "POST", "/admin0/reset", nil, nil)

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 2)
	assert.Equal(t, traffic.KindAdmin, es[1].Kind)
	assert.Equal(t, "reset", es[1].Label)
	assert.Empty(t, es[0].Label)
}

func TestMiddleware_Kind(t *testing.T) {
	for path, want := range map[string]traffic.Kind{
		"/api/v2/users":                     traffic.KindMgmt,
		"/oauth/token":                      traffic.KindAuth,
		"/authorize":                        traffic.KindAuth,
		"/userinfo":                         traffic.KindAuth,
		"/u/login":                          traffic.KindAuth,
		"/u/signup":                         traffic.KindAuth,
		"/activate":                         traffic.KindAuth,
		"/mfa/challenge":                    traffic.KindAuth,
		"/passwordless/start":               traffic.KindAuth,
		"/v2/logout":                        traffic.KindAuth,
		"/oidc/logout":                      traffic.KindAuth,
		"/dbconnections/signup":             traffic.KindAuth,
		"/.well-known/openid-configuration": traffic.KindAuth,
		"/.well-known/jwks.json":            traffic.KindAuth,
		"/nope":                             traffic.KindOther,
	} {
		l := traffic.New(10)
		serve(l, false, ok, "GET", path, nil, nil)

		es := l.List(traffic.Filter{}, 0, 0)
		require.Len(t, es, 1, path)
		assert.Equal(t, want, es[0].Kind, path)
	}

	l := traffic.New(10)
	serve(l, false, ok, "PUT", "/admin0/claims", nil, nil)
	assert.Equal(t, traffic.KindAdmin, l.List(traffic.Filter{}, 0, 0)[0].Kind)
}

func TestMiddleware_Namespace(t *testing.T) {
	l := traffic.New(10)
	serve(l, true, ok, "GET", "/x", nil, map[string]string{"X-Auth0-Mock-Namespace": "a"})
	serve(l, true, ok, "POST", "/ns/b/oauth/token", nil, nil)
	serve(l, false, ok, "GET", "/x", nil, map[string]string{"X-Auth0-Mock-Namespace": "a"})
	serve(l, true, ok, "GET", "/ns/bad!/x", nil, nil)

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 4)
	assert.Equal(t, "a", es[0].Namespace)
	assert.Equal(t, "b", es[1].Namespace)
	assert.Equal(t, "/oauth/token", es[1].Path)
	assert.Empty(t, es[2].Namespace)
	assert.Empty(t, es[3].Namespace)
	assert.Equal(t, "/ns/bad!/x", es[3].Path)
}

func TestMiddleware_ResponseUnchanged(t *testing.T) {
	body := strings.Repeat("a", 40<<10)
	h := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Custom", "v")
		w.Header().Set("Set-Cookie", "sid=secret")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(body))
	}

	l := traffic.New(10)
	rec := serve(l, false, h, "GET", "/x", nil, nil)
	assert.Equal(t, http.StatusTeapot, rec.Code)
	assert.Equal(t, body, rec.Body.String())
	assert.Equal(t, "v", rec.Header().Get("X-Custom"))
	assert.Equal(t, "sid=secret", rec.Header().Get("Set-Cookie"))

	e := l.List(traffic.Filter{}, 0, 0)[0]
	assert.True(t, e.ResponseBodyTruncated)
	assert.JSONEq(t, `"`+body[:traffic.MaxBody]+`"`, string(e.ResponseBody))
	assert.Equal(t, []string{"[REDACTED]"}, e.ResponseHeaders["Set-Cookie"])
	assert.Equal(t, http.StatusTeapot, e.Status)
}

func TestMiddleware_RequestBodyIdenticalToHandler(t *testing.T) {
	var got []byte

	h := func(_ http.ResponseWriter, r *http.Request) { got, _ = io.ReadAll(r.Body) }

	l := traffic.New(10)
	serve(l, false, h, "POST", "/x", strings.NewReader(`{"a":1}`), map[string]string{"Content-Type": "application/json"})
	assert.Equal(t, `{"a":1}`, string(got))
	assert.JSONEq(t, `{"a":1}`, string(l.List(traffic.Filter{}, 0, 0)[0].RequestBody))

	var rerr error

	limited := func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 10)
		_, rerr = io.ReadAll(r.Body)
	}

	serve(l, false, limited, "POST", "/x", strings.NewReader(strings.Repeat("z", 100)), nil)

	var mbe *http.MaxBytesError

	assert.True(t, errors.As(rerr, &mbe))
}

type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) {
	c.n += len(p)
	return 0, io.EOF
}

func TestMiddleware_DoesNotReadAhead(t *testing.T) {
	cr := &countingReader{}
	req := httptest.NewRequest("POST", "/x", io.NopCloser(cr))
	l := traffic.New(10)
	l.Middleware(false)(http.HandlerFunc(ok)).ServeHTTP(httptest.NewRecorder(), req)

	assert.Zero(t, cr.n)
	assert.Nil(t, l.List(traffic.Filter{}, 0, 0)[0].RequestBody)
}

func TestMiddleware_SSECommittedAtStart(t *testing.T) {
	l := traffic.New(10)
	release := make(chan struct{})

	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, http.NewResponseController(w).SetWriteDeadline(time.Time{}))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: 1\n\n"))
		w.(http.Flusher).Flush()
		<-release
	})
	srv := httptest.NewServer(l.Middleware(false)(h))

	defer srv.Close()
	defer close(release)

	resp, err := http.Get(srv.URL + "/api/v2/events") //nolint:noctx // Test.
	require.NoError(t, err)

	defer func() { _ = resp.Body.Close() }()

	buf := make([]byte, 9)
	_, err = io.ReadFull(resp.Body, buf)
	require.NoError(t, err)
	assert.Equal(t, "data: 1\n\n", string(buf))

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 1)
	assert.True(t, es[0].Streaming)
	assert.Equal(t, 200, es[0].Status)
	assert.Nil(t, es[0].ResponseBody)
}

func TestMiddleware_RedactsQueryAndHeaders(t *testing.T) {
	l := traffic.New(10)
	req := httptest.NewRequest("GET", "/authorize?client_secret=s&x=1", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("Cookie", "a=b")
	l.Middleware(false)(http.HandlerFunc(ok)).ServeHTTP(httptest.NewRecorder(), req)

	e := l.List(traffic.Filter{}, 0, 0)[0]
	assert.Equal(t, "[REDACTED]", e.Query.Get("client_secret"))
	assert.Equal(t, "1", e.Query.Get("x"))
	assert.Equal(t, []string{"[REDACTED]"}, e.RequestHeaders["Authorization"])
	assert.Equal(t, []string{"[REDACTED]"}, e.RequestHeaders["Cookie"])
	assert.Equal(t, "Bearer abc", req.Header.Get("Authorization"))
}

func TestMiddleware_MgmtOutcome(t *testing.T) {
	l := traffic.New(10)
	nm := []matches.NearMiss{{ExpectationID: "e", Method: "GET", Path: "/api/v2/x"}}

	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}, "GET", "/api/v2/x", nil, nil)
	serve(l, false, ok, "GET", "/api/v2/y", nil, nil)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		traffic.MarkOutcome(r.Context(), "matched", "e1", nil)
	}, "GET", "/oauth/token", nil, nil)

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 3)
	assert.Equal(t, "no_match", es[0].Outcome)
	assert.Equal(t, nm, es[0].NearMisses)
	assert.Equal(t, "rejected", es[1].Outcome)
	assert.Empty(t, es[2].Outcome)

	traffic.MarkOutcome(context.Background(), "x", "", nil) // No slot: no-op.
}

func TestMiddleware_Duration(t *testing.T) {
	l := traffic.New(10)
	before := time.Now()
	serve(l, false, func(w http.ResponseWriter, _ *http.Request) { time.Sleep(5 * time.Millisecond) }, "GET", "/x", nil, nil)

	e := l.List(traffic.Filter{}, 0, 0)[0]
	assert.Greater(t, e.DurationMs, 0.0)
	assert.False(t, e.Time.Before(before))
}

func TestMiddleware_NearMissesRedacted(t *testing.T) {
	l := traffic.New(10)
	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "body.password", Reason: "mismatch", Want: json.RawMessage(`"Want1"`), Got: json.RawMessage(`"RealSecret1"`)},
		{Field: "body.user", Reason: "mismatch", Got: json.RawMessage(`{"a":{"client_secret":"RealSecret2"},"b":1}`)},
		{Field: "body", Reason: "mismatch", Got: json.RawMessage(`"{\"client_secret\":\"RealSecret3\",\"x\":"`)},
		{Field: "body.name", Reason: "mismatch", Got: json.RawMessage(`"bob"`)},
	}}}
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}, "POST", "/api/v2/x", nil, nil)

	got := l.List(traffic.Filter{}, 0, 0)[0].NearMisses
	out, err := json.Marshal(got)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "RealSecret")
	assert.NotContains(t, string(out), "Want1")
	assert.Contains(t, string(out), `"bob"`)
	assert.Equal(t, `"[REDACTED]"`, string(got[0].Differences[0].Got))
	assert.Equal(t, `"RealSecret1"`, string(nm[0].Differences[0].Got), "original must not be mutated")
	assert.Contains(t, string(nm[0].Differences[1].Got), "RealSecret2")
}

func TestMiddleware_NearMissesRedactedNested(t *testing.T) {
	l := traffic.New(10)
	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "body", Reason: "mismatch", Got: json.RawMessage(`"{\"client_secret\":\"InnerSecret1\",\"x\":1}"`)},
		{Field: "body.password.x", Reason: "mismatch", Got: json.RawMessage(`"PathSecret2"`)},
	}}}
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}, "POST", "/api/v2/x", nil, nil)

	out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0].NearMisses)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "InnerSecret")
	assert.NotContains(t, string(out), "PathSecret")
	assert.Contains(t, string(out), "REDACTED")
}

func TestMiddleware_RedactsHeaderValuesNamingASecret(t *testing.T) {
	l := traffic.New(10)
	rec := serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/bye?password=SECRET")
		w.Header().Set("Content-Location", "https://app/cb?code=abc&state=s1")
		w.WriteHeader(http.StatusFound)
	}, "GET", "/v2/logout?returnTo=%2Fbye%3Fpassword%3DSECRET", nil, map[string]string{"Referer": "https://x/?client_secret=SECRET"})

	assert.Equal(t, "/bye?password=SECRET", rec.Header().Get("Location"), "delivered header is unchanged")

	e := l.List(traffic.Filter{}, 0, 0)[0]
	out, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.Equal(t, []string{"[REDACTED]"}, e.ResponseHeaders["Location"])
	assert.Equal(t, []string{"https://app/cb?code=abc&state=s1"}, e.ResponseHeaders["Content-Location"])
}

func TestMiddleware_NearMissesForWithheldQueryAndBody(t *testing.T) {
	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "query.q", Reason: "mismatch", Want: json.RawMessage(`"want"`), Got: json.RawMessage(`"TAILSECRET\"}"`)},
		{Field: "path", Reason: "mismatch", Want: json.RawMessage(`"/a"`), Got: json.RawMessage(`"/b"`)},
	}}}
	h := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)

		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}

	l := traffic.New(10)
	serve(l, false, h, "GET", "/api/v2/x?%7B%22password%22%3A%22prefix%26TAILSECRET%22%7D", nil, nil)

	e := l.List(traffic.Filter{}, 0, 0)[0]
	out, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "TAILSECRET")
	assert.NotContains(t, string(out), "prefix")
	assert.Equal(t, "query.q", e.NearMisses[0].Differences[0].Field)
	assert.Equal(t, `"/b"`, string(e.NearMisses[0].Differences[1].Got), "path stays")

	// A withheld (non-text) request body withholds body.* differences.
	nm = []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "body.user", Reason: "mismatch", Got: json.RawMessage(`"BodyLeak"`)},
	}}}
	l = traffic.New(10)
	serve(l, false, h, "POST", "/api/v2/x", strings.NewReader("\x00\x01binary"), map[string]string{"Content-Type": "application/octet-stream"})

	out, err = json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
	require.NoError(t, err)
	assert.NotContains(t, string(out), "BodyLeak")

	// A normal query near miss stays verbatim.
	nm = []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "query.q", Reason: "mismatch", Want: json.RawMessage(`"a"`), Got: json.RawMessage(`"b"`)},
	}}}
	l = traffic.New(10)
	serve(l, false, h, "GET", "/api/v2/x?q=b", nil, nil)
	assert.Equal(t, `"b"`, string(l.List(traffic.Filter{}, 0, 0)[0].NearMisses[0].Differences[0].Got))
}

func TestMiddleware_WithheldBodySkipsSummaryAndRootNearMisses(t *testing.T) {
	read := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(400)
	}

	l := traffic.New(10)
	serve(l, false, read, "POST", "/oauth/token", strings.NewReader(`{"password":"prefix&client_id=TAILSECRET"`),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})

	e := l.List(traffic.Filter{}, 0, 0)[0]
	out, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "TAILSECRET")
	assert.NotContains(t, string(out), "prefix")
	assert.Empty(t, e.ClientID)

	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "body", Reason: "mismatch", Want: json.RawMessage(`"want"`), Got: json.RawMessage(`"BodyLeak"`)},
		{Field: "query", Reason: "mismatch", Got: json.RawMessage(`"QueryLeak"`)},
	}}}
	big := strings.Repeat("a", traffic.MaxBody+10)
	l = traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}, "POST", "/api/v2/x?%7B%22password%22%3A%22x%26QueryLeak", strings.NewReader(big), map[string]string{"Content-Type": "text/plain"})

	out, err = json.Marshal(l.List(traffic.Filter{}, 0, 0)[0].NearMisses)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "BodyLeak")
	assert.NotContains(t, string(out), "QueryLeak")
	assert.Contains(t, string(out), `"field":"body"`)
}

func TestMiddleware_PlaceholderShowsOnlyTheMediaType(t *testing.T) {
	read := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}

	for _, ct := range []string{"application/json password=topsecret", "application/octet-stream; password=topsecret"} {
		for _, body := range []string{string([]byte{0, 1, 2, 3}), strings.Repeat("a", traffic.MaxBody+10)} {
			l := traffic.New(10)
			serve(l, false, read, "POST", "/x", strings.NewReader(body), map[string]string{"Content-Type": ct})

			out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
			require.NoError(t, err)
			assert.NotContains(t, string(out), "topsecret", ct)
		}
	}

	l := traffic.New(10)
	serve(l, false, read, "POST", "/x", strings.NewReader(string([]byte{0, 1, 2, 3})), map[string]string{"Content-Type": "application/octet-stream"})
	assert.JSONEq(t, `"[4 bytes, application/octet-stream]"`, string(l.List(traffic.Filter{}, 0, 0)[0].RequestBody))
}

func TestMiddleware_JSONArrayBodyIsNotParsedAsForm(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(400)
	}, "POST", "/oauth/token", strings.NewReader(`[{"password":"prefix&client_id=TAILSECRET"}]`),
		map[string]string{"Content-Type": "application/json"})

	e := l.List(traffic.Filter{}, 0, 0)[0]
	out, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "TAILSECRET")
	assert.Empty(t, e.ClientID)
}

func TestMiddleware_InnerJSONKeepsExactNumbers(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}, "POST", "/x", strings.NewReader(`{"data":"{\"id\":9007199254740993,\"password\":\"x\"}"}`),
		map[string]string{"Content-Type": "application/json"})

	out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
	require.NoError(t, err)
	assert.Contains(t, string(out), "9007199254740993")
	assert.NotContains(t, string(out), `\"x\"`)
}

func TestMiddleware_NearMissInnerJSONKeepsExactNumbers(t *testing.T) {
	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: "headers.X", Reason: "mismatch", Got: json.RawMessage(`"{\"id\":9007199254740993,\"password\":\"x\"}"`)},
	}}}

	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.WriteHeader(404)
	}, "GET", "/api/v2/x", nil, nil)

	out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0].NearMisses)
	require.NoError(t, err)
	assert.Contains(t, string(out), "9007199254740993")
	assert.NotContains(t, string(out), `\"x\"`)
}

func TestMiddleware_NearMissJSONStringsWithholdNestedURLs(t *testing.T) {
	const url = `https://app/cb?password=SECRET`

	for name, value := range map[string]string{
		"JSON string":   `{"redirect":"` + url + `"}`,
		"doubly nested": `{"a":"{\"redirect\":\"` + url + `\"}"}`,
	} {
		raw, err := json.Marshal(value)
		require.NoError(t, err)

		nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
			{Field: "headers.X-Debug", Reason: "mismatch", Want: raw, Got: raw},
		}}}

		l := traffic.New(10)
		serve(l, false, func(w http.ResponseWriter, r *http.Request) {
			traffic.MarkOutcome(r.Context(), "no_match", "", nm)
			w.WriteHeader(404)
		}, "GET", "/api/v2/x", nil, map[string]string{"X-Debug": value})

		out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET", name)
		assert.Contains(t, string(out), `"field":"headers.X-Debug"`, name)
	}
}

func TestMiddleware_PathsBelowSensitiveKeysAreRedacted(t *testing.T) {
	const field = "body.user_metadata.password.p@ss/wörd"

	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: field, Reason: "missing", Want: json.RawMessage(`true`)},
	}}}
	resp := `{"statusCode":404,"error":"Not Found","message":"no registered match POST /api/v2/users; closest stub differed on ` + field + `"}`

	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_, _ = w.Write([]byte(resp))
	}, "POST", "/api/v2/users", strings.NewReader(`{"user_metadata":{"password":{"p@ss/wörd":true}}}`),
		map[string]string{"Content-Type": "application/json"})

	e := l.List(traffic.Filter{}, 0, 0)[0]
	out, err := json.Marshal(e)
	require.NoError(t, err)

	assert.Contains(t, string(out), "password.[REDACTED]")
	assert.Equal(t, "body.user_metadata.password.[REDACTED]", e.NearMisses[0].Differences[0].Field)
	assert.NotContains(t, e.ErrorDescription, "p@ss")
	assert.NotContains(t, string(e.ResponseBody), "p@ss")
	for _, leak := range []string{"SECRET", "p@ss", "wörd", "@ss"} {
		assert.NotContains(t, string(out), leak)
	}
}

func TestMiddleware_SecretAssignmentsInPlainStringsAreRedacted(t *testing.T) {
	read := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(400)
	}

	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type","error_description":"grant_type https://app/cb?password=prefix,TAILSECRET is not supported"}`))
	}, "POST", "/oauth/token", strings.NewReader("grant_type="+url.QueryEscape("https://app/cb?password='SECRET'")),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})

	out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.NotContains(t, string(out), "TAILSECRET")

	l = traffic.New(10)
	serve(l, false, read, "POST", "/admin0/expectations",
		strings.NewReader(`{"request":{"method":"GET","path":"/api/v2/x"},"response":{"status":302,"headers":{"Location":"/bye?password=SECRET"}}}`),
		map[string]string{"Content-Type": "application/json"})

	out, err = json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.Contains(t, string(out), "/bye?password=[REDACTED]")
}

func TestMiddleware_WhitespaceLedKeyBelowSensitiveSegmentIsRedacted(t *testing.T) {
	const field = "body.user_metadata.password. SECRET"

	nm := []matches.NearMiss{{ExpectationID: "e", Differences: []matches.Difference{
		{Field: field, Reason: "missing", Want: json.RawMessage(`true`)},
	}}}
	resp := `{"statusCode":404,"error":"Not Found","message":"no registered match POST /api/v2/users; closest stub differed on ` + field + `"}`

	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		traffic.MarkOutcome(r.Context(), "no_match", "", nm)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_, _ = w.Write([]byte(resp))
	}, "POST", "/api/v2/users", strings.NewReader(`{"user_metadata":{"password":{" SECRET":true}}}`),
		map[string]string{"Content-Type": "application/json"})

	out, err := json.Marshal(l.List(traffic.Filter{}, 0, 0)[0])
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.Contains(t, string(out), "password.[REDACTED]")
}

func TestMiddleware_PaddedBasicAuthRecordsClientID(t *testing.T) {
	l := traffic.New(10)
	serve(l, false, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"t"}`))
	}, "POST", "/oauth/token", strings.NewReader("grant_type=client_credentials"),
		map[string]string{
			"Content-Type":  "application/x-www-form-urlencoded",
			"Authorization": "  basic   " + base64.StdEncoding.EncodeToString([]byte("my-client:pw")) + " ",
		})

	assert.Equal(t, "my-client", l.List(traffic.Filter{}, 0, 0)[0].ClientID)
}

// A client may decode a JSON answer without reading to the end of the body, so
// the entry has to be there before the last bytes are sent.
func TestMiddleware_LoggedBeforeTheAnswerIsSent(t *testing.T) {
	l := traffic.New(100)
	body := `{"data":"` + strings.Repeat("a", 10<<10) + `"}`
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})))
	defer srv.Close()

	for i := range 50 {
		resp, err := http.Get(srv.URL + "/x")
		require.NoError(t, err)

		var out map[string]string
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		got := len(l.List(traffic.Filter{}, 0, 0))
		require.NoError(t, resp.Body.Close())
		require.Equal(t, i+1, got)
	}
}

func TestMiddleware_LargeAnswerInPartsArrivesComplete(t *testing.T) {
	l := traffic.New(10)
	var want strings.Builder
	parts := make([]string, 5)
	for i := range parts {
		parts[i] = strings.Repeat(string(rune('a'+i)), traffic.MaxBody/2)
		want.WriteString(parts[i])
	}
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		for _, p := range parts {
			n, err := io.WriteString(w, p)
			assert.NoError(t, err)
			assert.Equal(t, len(p), n)
		}
	})))

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, want.String(), string(got))

	// Close waits for the handler, which logs a large answer after it returns.
	srv.Close()
	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 1)
	assert.True(t, es[0].ResponseBodyTruncated)
}

func TestMiddleware_FlushSendsHeldBytes(t *testing.T) {
	l := traffic.New(10)
	release := make(chan struct{})
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first ")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "second")
	})))
	defer srv.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/x", http.NoBody)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	first := make([]byte, len("first "))
	_, err = io.ReadFull(resp.Body, first)
	require.NoError(t, err)
	assert.Equal(t, "first ", string(first))

	close(release)
	rest, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, "second", string(rest))
}

func TestMiddleware_BodylessStatusRefusesBytes(t *testing.T) {
	l := traffic.New(10)
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		_, err := io.WriteString(w, "x")
		assert.ErrorIs(t, err, http.ErrBodyNotAllowed)
	})))

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	srv.Close()
	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 1)
	assert.Empty(t, es[0].ResponseBody)
}

// Held bytes must not leave the status and the headers open to later changes:
// the client gets what the entry says.
func TestMiddleware_StatusAndHeadersAreFinalAtTheFirstWrite(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"status after a write": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "a")
			w.WriteHeader(http.StatusInternalServerError)
		},
		"header after a write": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "a")
			w.Header().Set("X-Late", "1")
		},
		"panic after a partial write": middleware.Recovery(zerolog.Nop())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "a")
			panic("boom")
		})).ServeHTTP,
	} {
		t.Run(name, func(t *testing.T) {
			l := traffic.New(10)
			srv := httptest.NewServer(l.Middleware(false)(h))
			defer srv.Close()

			resp, err := http.Get(srv.URL + "/x")
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())

			es := l.List(traffic.Filter{}, 0, 0)
			require.Len(t, es, 1)
			assert.Equal(t, http.StatusOK, es[0].Status)
			assert.Equal(t, es[0].Status, resp.StatusCode)
			assert.Empty(t, es[0].ResponseHeaders.Get("X-Late"))
			assert.Empty(t, resp.Header.Get("X-Late"))
		})
	}
}

func TestMiddleware_RecordsTheBodyAfterAnInformationalStatus(t *testing.T) {
	l := traffic.New(10)
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		_, _ = io.WriteString(w, "a")
	})))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, "a", string(got))

	srv.Close()
	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 1)
	assert.JSONEq(t, `"a"`, string(es[0].ResponseBody))
}

func TestMiddleware_UnflushedEventStreamArrivesComplete(t *testing.T) {
	l := traffic.New(10)
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
	})))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, "data: one\n\n", string(got))
}

// The largest answer that is still held back.
func TestMiddleware_AnswerOfMaxBodyIsLoggedBeforeItIsRead(t *testing.T) {
	l := traffic.New(10)
	body := strings.Repeat("a", traffic.MaxBody)
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body))) // Lets the client finish before the handler returns.
		_, _ = io.WriteString(w, body)
	})))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	es := l.List(traffic.Filter{}, 0, 0)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, body, string(got))
	require.Len(t, es, 1)
	assert.False(t, es[0].ResponseBodyTruncated)
}

// A handler whose answer outgrows the hold must learn that the held part
// could not be sent.
func TestMiddleware_FailedSendReachesTheHandler(t *testing.T) {
	l := traffic.New(10)
	var first, second error
	h := l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1") // Net/http refuses more than this.
		_, first = io.WriteString(w, strings.Repeat("a", traffic.MaxBody))
		_, second = io.WriteString(w, "b")
	}))
	srv := httptest.NewServer(h)

	resp, err := http.Get(srv.URL + "/x")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	srv.Close() // Waits for the handler.

	require.NoError(t, first, "a held write has not reached net/http yet")
	require.ErrorIs(t, second, http.ErrContentLength)
	assert.Len(t, l.List(traffic.Filter{}, 0, 0), 1)
}

func TestMiddlewareRecordsADroppedRequest(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		mark          bool
	}{
		{name: "unmarked"},
		{name: "failure rule", outcome: "fault", mark: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := traffic.New(10)
			drop := func(_ http.ResponseWriter, r *http.Request) {
				if tc.mark {
					traffic.MarkOutcome(r.Context(), "fault", "", nil)
				}
				panic(http.ErrAbortHandler)
			}

			assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
				serve(l, false, drop, "POST", "/oauth/token", nil, nil)
			})
			es := l.List(traffic.Filter{}, 0, 0)
			require.Len(t, es, 1)
			assert.Zero(t, es[0].Status)
			assert.Equal(t, tc.outcome, es[0].Outcome)
		})
	}
}

func TestMiddleware_HeldBytesOfAnAbortedAnswerAreNotSent(t *testing.T) {
	l := traffic.New(10)
	srv := httptest.NewServer(l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("a", 10<<10))
		panic(http.ErrAbortHandler)
	})))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/x", "", nil)
	if err == nil {
		_ = resp.Body.Close()
	}

	require.ErrorIs(t, err, io.EOF)
	assert.Len(t, l.List(traffic.Filter{}, 0, 0), 1)
}
