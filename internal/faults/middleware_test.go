package faults

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/journal"
)

// served is a router with the middleware in front of one handler for every
// route, which records what reached it.
type served struct {
	http.Handler
	store *Store
	calls atomic.Int32
	body  string
	err   error
}

func newServed(rules ...Rule) *served {
	s := &served{store: NewStore()}
	for _, r := range rules {
		s.store.Add(r)
	}
	r := chi.NewRouter()
	r.Use(Middleware(s.store, r, false))
	testRoutes(r, func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		b, err := io.ReadAll(r.Body)
		s.body, s.err = string(b), err
		w.WriteHeader(http.StatusOK)
	})
	s.Handler = r
	return s
}

func (s *served) do(method, target, contentType string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func (s *served) token() *httptest.ResponseRecorder {
	return s.do(http.MethodPost, "/oauth/token", "", nil)
}

const (
	formType = "application/x-www-form-urlencoded"
	jsonType = "application/json"
)

func TestMiddlewareStatusHeadersBody(t *testing.T) {
	body := `{"error":"too_many_requests"}`
	s := newServed(Rule{
		Path:    "/oauth/token",
		Status:  429,
		Headers: map[string]string{"Retry-After": "1"},
		Body:    []byte(body),
		Times:   1,
	})

	rec := s.token()
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Equal(t, jsonType, rec.Header().Get("Content-Type"))
	assert.Equal(t, body, rec.Body.String())
	assert.Zero(t, s.calls.Load())

	assert.Equal(t, http.StatusOK, s.token().Code)
	assert.Equal(t, int32(1), s.calls.Load())
}

func TestMiddlewareKeepsOwnContentTypeAndAddsVary(t *testing.T) {
	s := newServed(Rule{
		Path:    "/oauth/token",
		Status:  400,
		Headers: map[string]string{"content-type": "text/plain", "vary": "Accept"},
		Body:    []byte(`"no"`),
	})

	rec := httptest.NewRecorder()
	rec.Header().Set("Vary", "Origin")
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/oauth/token", nil))

	assert.Equal(t, "text/plain", rec.Header().Get("Content-Type"))
	assert.Equal(t, []string{"Origin", "Accept"}, rec.Header().Values("Vary"))
}

func TestMiddlewareStatusWithoutBody(t *testing.T) {
	rec := newServed(Rule{Path: "/oauth/token", Status: 503}).token()

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Empty(t, rec.Body.String())
	assert.Empty(t, rec.Header().Get("Content-Type"))
}

func TestMiddlewareMatch(t *testing.T) {
	tests := []struct {
		name        string
		match       map[string]string
		target      string
		contentType string
		body        string
		want        int
	}{
		{"form field", map[string]string{"n": "3"}, "/oauth/token", formType + "; charset=utf-8", "n=3", 500},
		{"json string", map[string]string{"n": "3"}, "/oauth/token", jsonType, `{"n":"3"}`, 500},
		{"json number", map[string]string{"n": "3"}, "/oauth/token", jsonType, `{"n":3}`, 500},
		{"json boolean", map[string]string{"n": "true"}, "/oauth/token", jsonType, `{"n":true}`, 500},
		{"query value", map[string]string{"n": "3"}, "/oauth/token?n=3", "", "", 500},
		{"other value", map[string]string{"n": "3"}, "/oauth/token?n=4", jsonType, `{"n":4}`, 200},
		{"nested field", map[string]string{"n": "3"}, "/oauth/token", jsonType, `{"a":{"n":3}}`, 200},
		{"json null", map[string]string{"n": "null"}, "/oauth/token", jsonType, `{"n":null}`, 200},
		{"json array", map[string]string{"n": "3"}, "/oauth/token", jsonType, `[{"n":3}]`, 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newServed(Rule{Path: "/oauth/token", Status: 500, Match: tt.match})

			rec := s.do(http.MethodPost, tt.target, tt.contentType, strings.NewReader(tt.body))

			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

func TestMiddlewareKeepsTheBodyForTheHandler(t *testing.T) {
	const body = `{"n":3}`
	for name, rule := range map[string]Rule{
		"delay only":   {Path: "/oauth/token", Delay: "1ms"},
		"not matching": {Path: "/oauth/token", Status: 500, Match: map[string]string{"n": "4"}},
		"other path":   {Path: "/api/v2/users", Status: 500},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServed(rule)

			s.do(http.MethodPost, "/oauth/token", jsonType, strings.NewReader(body))

			assert.Equal(t, body, s.body)
			assert.NoError(t, s.err)
		})
	}
}

func TestMiddlewareKeepsTheReadErrorForTheHandler(t *testing.T) {
	s := newServed(Rule{Path: "/oauth/token", Delay: "1ms"})
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	rec := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(rec, io.NopCloser(strings.NewReader("123456789")), 4)

	s.ServeHTTP(rec, req)

	var tooLarge *http.MaxBytesError
	assert.ErrorAs(t, s.err, &tooLarge)
	assert.Equal(t, "1234", s.body)
}

func TestMiddlewareUnreadableBody(t *testing.T) {
	const cutOff = "grant_type=refresh_token&pad=123456789"
	for name, tt := range map[string]struct {
		match map[string]string
		want  int
		left  int
	}{
		"no match":    {nil, 503, 0},
		"query match": {map[string]string{"audience": "x"}, 503, 0},
		"body match":  {map[string]string{"grant_type": "refresh_token"}, 200, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServed(Rule{Path: "/oauth/token", Match: tt.match, Status: 503, Times: 1})
			req := httptest.NewRequest(http.MethodPost, "/oauth/token?audience=x", nil)
			req.Header.Set("Content-Type", formType)
			rec := httptest.NewRecorder()
			req.Body = http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(cutOff)), 30)

			s.ServeHTTP(rec, req)

			assert.Equal(t, tt.want, rec.Code)
			assert.Len(t, s.store.List(), tt.left)
		})
	}
}

// eofReader records that it was read to the end.
type eofReader struct {
	r   io.Reader
	eof bool
}

func (e *eofReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err == io.EOF {
		e.eof = true
	}
	return n, err
}

func TestMiddlewareReadsTheBodyBeforeAnswering(t *testing.T) {
	body := &eofReader{r: strings.NewReader("a=b")}

	rec := newServed(Rule{Path: "/oauth/token", Status: 500}).do(http.MethodPost, "/oauth/token", formType, body)

	assert.Equal(t, 500, rec.Code)
	assert.True(t, body.eof)
}

func TestMiddlewareDelay(t *testing.T) {
	s := newServed(Rule{Path: "/oauth/token", Delay: "50ms"})

	start := time.Now()
	rec := s.token()

	assert.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, int32(1), s.calls.Load())
}

func post(ctx context.Context, c *http.Client, url string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func TestMiddlewareDelayOutlivesTheWriteTimeout(t *testing.T) {
	srv := httptest.NewUnstartedServer(newServed(Rule{Path: "/oauth/token", Delay: "200ms"}))
	srv.Config.WriteTimeout = 50 * time.Millisecond
	srv.Start()
	defer srv.Close()

	res, err := post(t.Context(), srv.Client(), srv.URL+"/oauth/token", nil)

	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusOK, res.StatusCode)
}

func TestMiddlewareDelayStopsWhenTheClientLeaves(t *testing.T) {
	s := newServed(Rule{Path: "/oauth/token", Delay: "1m"})
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		s.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(50*time.Millisecond, cancel)
	// The server notices a client leaving only once the body is read.
	res, err := post(ctx, srv.Client(), srv.URL+"/oauth/token", strings.NewReader("a=b"))
	if err == nil {
		_ = res.Body.Close()
	}
	require.ErrorIs(t, err, context.Canceled)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the handler is still waiting")
	}
	assert.Zero(t, s.calls.Load())
}

func TestMiddlewareDrop(t *testing.T) {
	for name, http2 := range map[string]bool{"HTTP/1": false, "HTTP/2": true} {
		t.Run(name, func(t *testing.T) {
			s := newServed(Rule{Path: "/oauth/token", Drop: true})
			srv := httptest.NewUnstartedServer(s)
			if http2 {
				srv.EnableHTTP2 = true
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()

			res, err := post(t.Context(), srv.Client(), srv.URL+"/oauth/token", nil)
			if err == nil {
				_ = res.Body.Close()
			}

			require.Error(t, err)
			assert.Nil(t, res)
			assert.Zero(t, s.calls.Load())
			if http2 {
				assert.ErrorContains(t, err, "stream error")
			}
		})
	}
}

func TestMiddlewareTemplatePath(t *testing.T) {
	tests := []struct {
		rule   string
		target string
		want   int
	}{
		{"/api/v2/users/{id}", "/api/v2/users/auth0%7Cx", 500},
		{"/api/v2/users/{id}", "/api/v2/users/a%2Fb", 500},
		{"/api/v2/users/auth0|x", "/api/v2/users/auth0%7Cx", 500},
		{"/api/v2/users/auth0%7Cx", "/api/v2/users/auth0%7Cx", 500},
		{"/api/v2/users/a%2Fb", "/api/v2/users/a%2Fb", 500},
		{"/api/v2/users/auth0|a%2Fb", "/api/v2/users/auth0%7Ca%2Fb", 500},
		{"/api/v2/users/alice/roles", "/api/v2/users/alice%2Froles", 200},
		{"/api/v2/users/100%", "/api/v2/users/100%25", 500},
		{"/api/v2/users/auth0|x", "/api/v2/users/other", 200},
		{"/api/v2/users/{id}", "/api/v2/users", 405},
		{"/api/v2/users/alice", "/api/v2/users/%61lice", 500},
		{"/api/v2/users/alice", "/api/v2/%75sers/alice", 404},
		{"/oauth/token", "/oauth/token", 405},
	}
	for _, tt := range tests {
		t.Run(tt.rule+" "+tt.target, func(t *testing.T) {
			s := newServed(Rule{Path: tt.rule, Status: 500})

			rec := s.do(http.MethodGet, tt.target, "", nil)

			assert.Equal(t, tt.want, rec.Code)
		})
	}
}

func TestMiddlewareRedacts(t *testing.T) {
	const body = `{"email":"a@x.io","password":"s3cret-pw"}`
	for name, tt := range map[string]struct {
		redact bool
		want   string
	}{
		"redact":    {true, `{"email":"a@x.io"}`},
		"as it was": {false, body},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			s.Add(Rule{Path: "/api/v2/users", Status: 500})
			j := journal.New(10)
			r := chi.NewRouter()
			r.Use(j.Middleware, Middleware(s, r, tt.redact))
			testRoutes(r, ok)

			req := httptest.NewRequest(http.MethodPost, "/api/v2/users", strings.NewReader(body))
			r.ServeHTTP(httptest.NewRecorder(), req)

			es := j.List(journal.Filter{})
			require.Len(t, es, 1)
			assert.Equal(t, tt.want, string(es[0].Body))
			assert.Equal(t, journal.OutcomeFault, es[0].Outcome)
			assert.Equal(t, "/api/v2/users", es[0].Operation)
			assert.Equal(t, 500, es[0].Status)
		})
	}
}

// Only Management API bodies are redacted: a token form must stay readable in
// the DEBUG dump.
func TestMiddlewareFlagsOnlyManagementCallsForRedaction(t *testing.T) {
	for path, want := range map[string]bool{"/api/v2/users": true, "/oauth/token": false} {
		t.Run(path, func(t *testing.T) {
			s := NewStore()
			s.Add(Rule{Path: path, Status: 500})
			r := chi.NewRouter()
			r.Use(Middleware(s, r, true))
			testRoutes(r, ok)

			ctx, redacted := journal.TrackStored(t.Context())
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil))

			require.Equal(t, 500, rec.Code)
			assert.Equal(t, want, redacted())
		})
	}
}

func TestMiddlewareMarksNothingForADelayAlone(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/api/v2/users", Delay: "1ms"})
	j := journal.New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware, Middleware(s, r, true))
	testRoutes(r, ok)

	req := httptest.NewRequest(http.MethodPost, "/api/v2/users", strings.NewReader(`{"password":"p"}`))
	r.ServeHTTP(httptest.NewRecorder(), req)

	es := j.List(journal.Filter{})
	require.Len(t, es, 1)
	assert.NotEqual(t, journal.OutcomeFault, es[0].Outcome)
	assert.Equal(t, `{"password":"p"}`, string(es[0].Body))
}

func TestMiddlewareRecordsAClientThatLeftDuringTheDelay(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/api/v2/users", Delay: "1m"})
	j := journal.New(10)
	r := chi.NewRouter()
	r.Use(j.Middleware, Middleware(s, r, true))
	testRoutes(r, ok)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v2/users", strings.NewReader(`{"password":"p"}`))

	assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
		r.ServeHTTP(httptest.NewRecorder(), req)
	})

	es := j.List(journal.Filter{})
	require.Len(t, es, 1)
	assert.Equal(t, journal.OutcomeFault, es[0].Outcome)
	assert.Zero(t, es[0].Status)
	assert.Equal(t, `{}`, string(es[0].Body))
}
