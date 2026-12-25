package journal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

func newRouter(j *Journal) *chi.Mux {
	r := chi.NewRouter()
	r.Use(j.Middleware)
	r.Get("/api/v2/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		MarkMatched(r.Context(), "exp-1")
		w.WriteHeader(http.StatusOK)
	})
	r.Get("/api/v2/nomatch", func(w http.ResponseWriter, r *http.Request) {
		MarkNoMatch(r.Context(), []matches.NearMiss{{ExpectationID: "e", Method: "GET", Path: "/api/v2/nomatch"}})
		w.WriteHeader(http.StatusNotFound)
	})
	r.Get("/api/v2/unmarked", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	r.Post("/api/v2/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	})
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	return r
}

func do(h http.Handler, method, target string, body io.Reader, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMiddleware_RecordsMatched(t *testing.T) {
	j := New(10)
	do(newRouter(j), "GET", "/api/v2/users/42?x=1", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	e := es[0]
	assert.Equal(t, OutcomeMatched, e.Outcome)
	assert.Equal(t, "exp-1", e.ExpectationID)
	assert.Equal(t, "/api/v2/users/{id}", e.Operation)
	assert.Equal(t, "/api/v2/users/42", e.Path)
	assert.Equal(t, "GET", e.Method)
	assert.Equal(t, 200, e.Status)
	assert.Equal(t, "1", e.Query.Get("x"))
	assert.NotEmpty(t, e.ID)
	assert.False(t, e.ReceivedAt.IsZero())
}

func TestMiddleware_RecordsNoMatchWithNearMisses(t *testing.T) {
	j := New(10)
	do(newRouter(j), "GET", "/api/v2/nomatch", nil, nil)
	es := j.Unmatched(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, 404, es[0].Status)
	require.Len(t, es[0].NearMisses, 1)
	assert.Equal(t, "e", es[0].NearMisses[0].ExpectationID)
}

func TestMiddleware_UnmarkedIsRejected(t *testing.T) {
	j := New(10)
	do(newRouter(j), "GET", "/api/v2/unmarked", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, OutcomeRejected, es[0].Outcome)
	assert.Equal(t, 401, es[0].Status)
}

func TestMiddleware_UnknownRouteRejectedEmptyOperation(t *testing.T) {
	j := New(10)
	do(newRouter(j), "GET", "/api/v2/does-not-exist", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, OutcomeRejected, es[0].Outcome)
	assert.Equal(t, "", es[0].Operation)
}

func TestMiddleware_IgnoresNonAPIPaths(t *testing.T) {
	j := New(10)
	h := j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	do(h, "GET", "/admin0/x", nil, nil)
	do(h, "POST", "/oauth/token", nil, nil)
	assert.Empty(t, j.List(Filter{}))
}

func TestMiddleware_RedactsHeaders(t *testing.T) {
	j := New(10)
	do(newRouter(j), "GET", "/api/v2/users/1", nil, map[string]string{
		"Authorization": "Bearer secret", "Cookie": "a=b", "X-Other": "ok",
	})
	e := j.List(Filter{})[0]
	assert.Equal(t, []string{"[REDACTED]"}, e.Headers.Values("Authorization"))
	assert.Equal(t, []string{"[REDACTED]"}, e.Headers.Values("Cookie"))
	assert.Equal(t, []string{"ok"}, e.Headers.Values("X-Other"))
}

func TestMiddleware_BodyEncoding(t *testing.T) {
	j := New(10)
	h := newRouter(j)
	do(h, "POST", "/api/v2/echo", strings.NewReader(`{"a":1}`), nil)
	do(h, "POST", "/api/v2/echo", strings.NewReader(`a=b`), nil)
	do(h, "POST", "/api/v2/echo", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 3)
	assert.JSONEq(t, `{"a":1}`, string(es[0].Body))
	assert.JSONEq(t, `"a=b"`, string(es[1].Body))
	assert.Empty(t, es[2].Body)
	b, err := json.Marshal(es[2])
	require.NoError(t, err)
	assert.NotContains(t, string(b), `"body"`)
}

func TestMiddleware_BodyTruncated(t *testing.T) {
	j := New(10)
	body := `{"k":"` + strings.Repeat("x", 70000-8) + `"}`
	require.Len(t, body, 70000)
	var got int
	h := j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = len(b)
		w.WriteHeader(200)
	}))
	do(h, "POST", "/api/v2/x", strings.NewReader(body), nil)
	assert.Equal(t, 70000, got)
	e := j.List(Filter{})[0]
	assert.True(t, e.BodyTruncated)
	var s string
	require.NoError(t, json.Unmarshal(e.Body, &s))
	assert.Equal(t, body[:MaxStoredBody], s)
}

func TestMiddleware_OversizeBodyKeepsDownstreamError(t *testing.T) {
	j := New(10)
	var readErr error
	next := j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
		w.WriteHeader(400)
	}))
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 10)
		next.ServeHTTP(w, r)
	})
	do(wrapped, "POST", "/api/v2/x", bytes.NewReader([]byte(strings.Repeat("a", 100))), nil)
	var mbe *http.MaxBytesError
	require.True(t, errors.As(readErr, &mbe))
	assert.Len(t, j.List(Filter{}), 1)
}

func TestMiddleware_RecordsAtFirstWrite(t *testing.T) {
	j := New(10)
	release := make(chan struct{})
	started := make(chan struct{})
	srv := httptest.NewServer(j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		assert.NoError(t, http.NewResponseController(w).Flush())
		close(started)
		<-release
	})))
	defer srv.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := http.Get(srv.URL + "/api/v2/events")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	assert.Eventually(t, func() bool {
		es := j.List(Filter{})
		return len(es) == 1 && es[0].Status == 200
	}, 2*time.Second, 5*time.Millisecond)
	close(release)
	<-done
}

func TestMark_NoSlotIsNoop(t *testing.T) {
	MarkMatched(context.Background(), "x")
	MarkNoMatch(context.Background(), nil)
}

func TestMiddleware_NoWriteStillRecorded(t *testing.T) {
	j := New(10)
	h := j.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	do(h, "GET", "/api/v2/x", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, 200, es[0].Status)
}

func TestMiddleware_WriteHeaderWriteFlushSingleEntry(t *testing.T) {
	j := New(10)
	h := j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("x"))
		assert.NoError(t, http.NewResponseController(w).Flush())
	}))
	do(h, "POST", "/api/v2/x", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, 201, es[0].Status)
}

func TestJournalRedactsStoredPassword(t *testing.T) {
	j := New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	r.Post("/api/v2/stored", func(w http.ResponseWriter, r *http.Request) {
		MarkStored(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	r.Post("/api/v2/plain", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	raw := `{"email":"a@x.io","password":"p"}`
	do(r, "POST", "/api/v2/stored", strings.NewReader(raw), nil)
	do(r, "POST", "/api/v2/plain", strings.NewReader(raw), nil)
	do(r, "POST", "/api/v2/stored", strings.NewReader("email=a%40x.io&password=p%21&x=1"), nil)
	do(r, "POST", "/api/v2/stored?Password=q&x=1", strings.NewReader(`{"PASSWORD":"p"}`), nil)
	es := j.List(Filter{})
	require.Len(t, es, 4)
	assert.Equal(t, `{}`, string(es[3].Body), "a password key in any case is dropped")
	assert.NotContains(t, es[3].Query, "Password", "a password query key in any case is dropped")
	assert.Equal(t, `{"email":"a@x.io"}`, string(es[0].Body))
	assert.Equal(t, raw, string(es[1].Body), "unmarked entry keeps the body byte for byte")
	assert.JSONEq(t, `"[unparseable body withheld]"`, string(es[2].Body))
}

func TestJournalRedactsRejectedStoredWrite(t *testing.T) {
	j := New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	r.Post("/api/v2/x", func(w http.ResponseWriter, r *http.Request) {
		MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	})
	do(r, "POST", "/api/v2/x", strings.NewReader(`{"email":1,"password":"p"}`), nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, `{"email":1}`, string(es[0].Body))
	assert.Equal(t, OutcomeRejected, es[0].Outcome)
}

func TestRedactStoredBodyWithholdsUnparseableJSON(t *testing.T) {
	bad := `{"connection":"c","password":"s3cret-pw",`
	assert.Equal(t, UnparseableBodyPlaceholder, string(RedactStoredBody([]byte(bad))))
	assert.JSONEq(t, `{"a":1}`, string(RedactStoredBody([]byte(`{"a":1,"password":"p"}`))))
}

func TestJournalWithholdsMalformedStoredJSON(t *testing.T) {
	j := New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	r.Post("/api/v2/x", func(w http.ResponseWriter, r *http.Request) {
		MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	})
	do(r, "POST", "/api/v2/x", strings.NewReader(`{"connection":"c","password":"s3cret-pw",`), map[string]string{"Content-Type": "application/json"})
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.NotContains(t, string(es[0].Body), "s3cret-pw")
	assert.JSONEq(t, `"[unparseable body withheld]"`, string(es[0].Body))
}

func TestJournalRedactsRejectedArrayBody(t *testing.T) {
	j := New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	r.Post("/api/v2/x", func(w http.ResponseWriter, r *http.Request) {
		MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	})
	do(r, "POST", "/api/v2/x", strings.NewReader(`[{"password":"s3cret-pw"}]`), map[string]string{"Content-Type": "application/json"})
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.NotContains(t, string(es[0].Body), "s3cret-pw")
	assert.JSONEq(t, `[{}]`, string(es[0].Body))
	assert.Equal(t, UnparseableBodyPlaceholder, string(RedactStoredBody([]byte(`"s3cret-pw"`))))
}

// Only JSON is kept (with its password keys dropped); everything else,
// forms included, is withheld whole.
func TestRedactStoredBodyOnlyFiltersJSON(t *testing.T) {
	w := UnparseableBodyPlaceholder
	cases := []struct{ name, body, want string }{
		{"bare text", "s3cret-pw", w},
		{"bare key with equals", "s3cret-pw=", w},
		{"form password", "password=x", w},
		{"form pair", "a=b&password=x", w},
		{"form", "email=a%40x.io&password=x&n=1", w},
		{"semicolon", "a=1;password=x", w},
		{"whitespace only", "  \n", w},
		{"bare json string", `"s3cret-pw"`, w},
		{"truncated json", `{"password":"x",`, w},
		{"json", `{"a":1,"password":"x"}`, `{"a":1}`},
		{"nested json", `{"u":{"password":"x"},"l":[{"password":"x","b":2}]}`, `{"l":[{"b":2}],"u":{}}`},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, string(RedactStoredBody([]byte(tc.body))))
		})
	}
}

func TestMark_AlsoWritesTrafficOutcome(t *testing.T) {
	l := traffic.New(10)
	h := l.Middleware(false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		MarkStored(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	do(h, "GET", "/api/v2/users", nil, nil)

	es := l.List(traffic.Filter{}, 0, 0)
	require.Len(t, es, 1)
	assert.Equal(t, "stored", es[0].Outcome)
}

func TestRecorder_CommitsOnceOnFirstWriteAndPassesThrough(t *testing.T) {
	rec := httptest.NewRecorder()
	var statuses []int
	r := &recorder{ResponseWriter: rec, commit: func(s int) { statuses = append(statuses, s) }}

	n, err := r.Write([]byte("body"))
	require.NoError(t, err)
	assert.Equal(t, 4, n)
	_, err = r.Write([]byte("more"))
	require.NoError(t, err)
	r.Flush()

	assert.Equal(t, []int{http.StatusOK}, statuses, "commit fires once, as 200")
	assert.Equal(t, "bodymore", rec.Body.String())
	assert.True(t, rec.Flushed)
}

func TestRecorder_FlushFirstCommits200AndUnwrapReachesWriter(t *testing.T) {
	rec := httptest.NewRecorder()
	var statuses []int
	r := &recorder{ResponseWriter: rec, commit: func(s int) { statuses = append(statuses, s) }}

	require.NoError(t, http.NewResponseController(r).Flush())
	assert.Equal(t, []int{http.StatusOK}, statuses)
	assert.True(t, rec.Flushed)
	assert.Same(t, rec, r.Unwrap())

	r.WriteHeader(http.StatusTeapot)
	assert.Equal(t, []int{http.StatusOK}, statuses, "later header does not recommit")
}

func TestTrackStored_ReportsMarkStored(t *testing.T) {
	ctx, stored := TrackStored(context.Background())
	assert.False(t, stored())

	MarkStored(ctx)
	assert.True(t, stored())

	ctx2, stored2 := TrackStored(context.Background())
	MarkRedact(ctx2)
	assert.True(t, stored2())
}

func TestMiddlewareRecordsADroppedCall(t *testing.T) {
	j := New(10)
	h := j.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))

	assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
		do(h, "GET", "/api/v2/users", nil, nil)
	})
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Zero(t, es[0].Status)
}

func TestMarkFault(t *testing.T) {
	j := New(10)
	h := j.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		MarkFault(r.Context(), "/api/v2/users/{id}")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	do(h, "GET", "/api/v2/users/42", nil, nil)
	es := j.List(Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, OutcomeFault, es[0].Outcome)
	assert.Equal(t, "/api/v2/users/{id}", es[0].Operation)
	assert.Equal(t, http.StatusServiceUnavailable, es[0].Status)
}

func TestReadBody(t *testing.T) {
	t.Run("puts the body back", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("abc"))

		body, err := ReadBody(r)

		require.NoError(t, err)
		assert.Equal(t, "abc", string(body))
		again, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.Equal(t, "abc", string(again))
	})
	t.Run("no body", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Body = nil

		body, err := ReadBody(r)

		require.NoError(t, err)
		assert.Empty(t, body)
		assert.Nil(t, r.Body)
	})
	t.Run("replays a read error after the bytes", func(t *testing.T) {
		broken := errors.New("broken")
		r := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(broken)))

		body, err := ReadBody(r)

		require.ErrorIs(t, err, broken)
		assert.Equal(t, "abc", string(body))
		again, err := io.ReadAll(r.Body)
		require.ErrorIs(t, err, broken)
		assert.Equal(t, "abc", string(again))
	})
}
