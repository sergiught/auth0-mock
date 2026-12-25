package admin0_test

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/sergiught/auth0-mock/internal/admin0"
	"github.com/sergiught/auth0-mock/internal/traffic"
)

func seedTraffic(l *traffic.Log, n int) {
	for range n {
		l.Add(traffic.Entry{Method: http.MethodGet, Path: "/x", Status: 200})
	}
}

func newTrafficRouter(l *traffic.Log) chi.Router {
	r := chi.NewRouter()
	admin0.Mount(r, admin0.Deps{Traffic: l})
	return r
}

func getTraffic(r http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestListTraffic_ReturnsSizeAndEntries(t *testing.T) {
	l := traffic.New(1000)
	seedTraffic(l, 3)
	r := newTrafficRouter(l)

	rec := getTraffic(r, "/admin0/traffic")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, int64(1000), gjson.Get(rec.Body.String(), "size").Int())
	assert.Len(t, gjson.Get(rec.Body.String(), "entries").Array(), 3)

	rec = getTraffic(r, "/admin0/traffic?since=1&limit=1")
	require.Equal(t, http.StatusOK, rec.Code)
	entries := gjson.Get(rec.Body.String(), "entries").Array()
	require.Len(t, entries, 1)
	assert.Equal(t, int64(3), entries[0].Get("seq").Int())
}

func TestListTraffic_DisabledReturnsEmptyArray(t *testing.T) {
	rec := getTraffic(newTrafficRouter(traffic.New(0)), "/admin0/traffic")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"size":0,"entries":[]}`, rec.Body.String())
}

func TestListTraffic_BadQuery(t *testing.T) {
	r := newTrafficRouter(traffic.New(10))
	for _, q := range []string{"limit=-1", "limit=abc", "since=-1", "since=x"} {
		rec := getTraffic(r, "/admin0/traffic?"+q)
		assert.Equal(t, http.StatusBadRequest, rec.Code, q)
		assert.Equal(t, "invalid_query", gjson.Get(rec.Body.String(), "errorCode").String(), q)
	}
}

func TestDeleteTraffic_Clears(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 2)
	r := newTrafficRouter(l)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/admin0/traffic", nil))
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Empty(t, l.List(traffic.Filter{}, 0, 0))
}

// sseReader reads SSE frames from a response body.
type sseReader struct{ sc *bufio.Scanner }

func newSSEReader(body interface{ Read([]byte) (int, error) }) *sseReader {
	return &sseReader{sc: bufio.NewScanner(body)}
}

// next returns the next frame's lines (without the blank terminator).
func (s *sseReader) next() ([]string, bool) {
	var lines []string
	for s.sc.Scan() {
		if s.sc.Text() == "" {
			if len(lines) == 0 {
				continue
			}
			return lines, true
		}
		lines = append(lines, s.sc.Text())
	}
	return lines, false
}

func startStream(t *testing.T, l *traffic.Log, hb time.Duration, hdr map[string]string, query string) (http.Header, *sseReader, func()) {
	t.Helper()
	r := chi.NewRouter()
	r.Method(http.MethodGet, "/admin0/traffic/stream", &admin0.StreamTrafficHandler{Log: l, Heartbeat: hb})
	srv := httptest.NewServer(r)
	ctx, cancel := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin0/traffic/stream"+query, nil)
	require.NoError(t, err)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed by the returned stop func
	require.NoError(t, err)
	return resp.Header, newSSEReader(resp.Body), func() {
		cancel()
		_ = resp.Body.Close()
		srv.Close()
	}
}

func TestStreamTraffic_ReplaysFromLastEventID(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 3)
	header, rd, stop := startStream(t, l, 0, map[string]string{"Last-Event-ID": "1"}, "")
	defer stop()

	assert.Equal(t, "text/event-stream", header.Get("Content-Type"))
	assert.Equal(t, "no-cache", header.Get("Cache-Control"))
	assert.Equal(t, "no", header.Get("X-Accel-Buffering"))

	for _, seq := range []string{"2", "3"} {
		lines, ok := rd.next()
		require.True(t, ok)
		require.Len(t, lines, 3)
		assert.Equal(t, "id: "+l.Boot()+"-"+seq, lines[0])
		assert.Equal(t, "event: entry", lines[1])
		assert.True(t, strings.HasPrefix(lines[2], "data: {"))
		assert.Equal(t, seq, gjson.Get(strings.TrimPrefix(lines[2], "data: "), "seq").String())
	}
}

func TestStreamTraffic_QuerySinceAndBadValue(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 2)
	_, rd, stop := startStream(t, l, 0, nil, "?since=1")
	lines, ok := rd.next()
	stop()
	require.True(t, ok)
	assert.Equal(t, "id: "+l.Boot()+"-2", lines[0])

	r := newTrafficRouter(l)
	assert.Equal(t, http.StatusBadRequest, getTraffic(r, "/admin0/traffic/stream?since=x").Code)
	req := httptest.NewRequest(http.MethodGet, "/admin0/traffic/stream", nil)
	req.Header.Set("Last-Event-ID", "-3")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestStreamTraffic_LiveEntriesAndHeartbeat(t *testing.T) {
	l := traffic.New(10)
	_, rd, stop := startStream(t, l, 20*time.Millisecond, nil, "")
	defer stop()

	lines, ok := rd.next()
	require.True(t, ok)
	assert.Equal(t, []string{": ping"}, lines)

	seedTraffic(l, 1)
	for {
		lines, ok = rd.next()
		require.True(t, ok)
		if lines[0] != ": ping" {
			break
		}
	}
	assert.Equal(t, "id: "+l.Boot()+"-1", lines[0])
}

func TestStreamTraffic_NoDuplicateAtReplayBoundary(t *testing.T) {
	l := traffic.New(1000)
	seedTraffic(l, 5)
	_, rd, stop := startStream(t, l, time.Hour, map[string]string{"Last-Event-ID": "0"}, "")
	defer stop()
	seedTraffic(l, 5)

	var seen []string
	for range 10 {
		lines, ok := rd.next()
		require.True(t, ok)
		seen = append(seen, lines[0])
	}
	var want []string
	for i := 1; i <= 10; i++ {
		want = append(want, "id: "+l.Boot()+"-"+strconv.Itoa(i))
	}
	assert.Equal(t, want, seen)
}

func TestStreamTraffic_StopsOnDisconnect(t *testing.T) {
	l := traffic.New(10)
	_, rd, stop := startStream(t, l, 10*time.Millisecond, nil, "")
	_, ok := rd.next()
	require.True(t, ok)
	stop()

	// After disconnect the handler must unsubscribe: a flood of entries
	// must not leave a subscriber behind (Add would otherwise drop it, so
	// verify via a fresh subscriber count is not exposed; instead assert
	// the log still accepts entries without blocking).
	done := make(chan struct{})
	go func() {
		seedTraffic(l, 200)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Add blocked after stream disconnect")
	}
}

func TestStreamTraffic_StaleLastEventIDReplaysAll(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 2)
	_, rd, stop := startStream(t, l, 0, map[string]string{"Last-Event-ID": "500"}, "")
	defer stop()

	for _, seq := range []string{"1", "2"} {
		lines, ok := rd.next()
		require.True(t, ok)
		assert.Equal(t, "id: "+l.Boot()+"-"+seq, lines[0])
	}
}

// deadlineWriter is a ResponseWriter that records write deadlines and fails
// every write after the first deadline set.
type deadlineWriter struct {
	hdr       http.Header
	deadlines []time.Time
	failAt    int // Fail writes once this many deadlines are recorded; 0 never.
	failWrite bool
}

func (d *deadlineWriter) Header() http.Header { return d.hdr }
func (d *deadlineWriter) WriteHeader(int)     {}
func (d *deadlineWriter) Flush()              {}
func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	if d.failAt > 0 && len(d.deadlines) >= d.failAt {
		d.failWrite = true
	}

	return nil
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	if d.failWrite {
		return 0, errors.New("write timeout")
	}

	return len(p), nil
}

func TestStreamTraffic_BoundsWritesAndEndsOnError(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 3)

	w := &deadlineWriter{hdr: http.Header{}, failAt: 2}
	h := &admin0.StreamTrafficHandler{Log: l, Heartbeat: time.Hour, WriteTimeout: time.Minute}
	r := httptest.NewRequest(http.MethodGet, "/admin0/traffic/stream?since=0", nil)

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, r)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end after a write error")
	}

	require.GreaterOrEqual(t, len(w.deadlines), 2)
	assert.True(t, w.deadlines[0].IsZero()) // The first call lifts the server deadline.
	assert.False(t, w.deadlines[1].IsZero())
	assert.WithinDuration(t, time.Now().Add(time.Minute), w.deadlines[1], 5*time.Second)
}

func TestStreamTraffic_ClearsDeadlineAfterEachFlush(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 2)

	w := &deadlineWriter{hdr: http.Header{}}
	h := &admin0.StreamTrafficHandler{Log: l, Heartbeat: 5 * time.Millisecond, WriteTimeout: time.Minute}
	ctx, cancel := context.WithCancel(t.Context())
	r := httptest.NewRequest(http.MethodGet, "/admin0/traffic/stream?since=0", nil).WithContext(ctx)

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, r)
		close(done)
	}()

	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	// Lift, then (set, clear) for each frame and heartbeat.
	require.GreaterOrEqual(t, len(w.deadlines), 5)
	assert.True(t, w.deadlines[0].IsZero())

	for i := 1; i+1 < len(w.deadlines); i += 2 {
		assert.False(t, w.deadlines[i].IsZero(), "deadline %d should be set", i)
		assert.True(t, w.deadlines[i+1].IsZero(), "deadline %d should be cleared", i+1)
	}
}

func TestStreamTraffic_BootIDResume(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 3)

	first := func(hdr string) string {
		_, rd, stop := startStream(t, l, 0, map[string]string{"Last-Event-ID": hdr}, "")
		defer stop()

		lines, ok := rd.next()
		require.True(t, ok)

		return lines[0]
	}

	assert.Equal(t, "id: "+l.Boot()+"-1", first("deadbeef-2"), "different boot replays everything")
	assert.Equal(t, "id: "+l.Boot()+"-3", first(l.Boot()+"-2"), "same boot resumes")
	assert.Equal(t, "id: "+l.Boot()+"-3", first("2"), "plain number still works")

	r := newTrafficRouter(l)
	for _, id := range []string{"abc-", "x-y", "-3"} {
		req := httptest.NewRequest(http.MethodGet, "/admin0/traffic/stream", nil)
		req.Header.Set("Last-Event-ID", id)

		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		assert.Equal(t, http.StatusBadRequest, w.Code, id)
	}
}

func TestTraffic_StrictQueryParams(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 3)
	r := newTrafficRouter(l)

	for _, tc := range []struct {
		query string
		code  int
	}{
		{"?since=5%zz", http.StatusBadRequest},
		{"?limit=%zz", http.StatusBadRequest},
		{"?since=1&since=abc", http.StatusBadRequest},
		{"?limit=1&limit=2", http.StatusBadRequest},
		{"", http.StatusOK},
		{"?since=1&limit=1", http.StatusOK},
	} {
		assert.Equal(t, tc.code, getTraffic(r, "/admin0/traffic"+tc.query).Code, "list "+tc.query)

		if tc.code == http.StatusBadRequest && !strings.Contains(tc.query, "limit") {
			assert.Equal(t, tc.code, getTraffic(r, "/admin0/traffic/stream"+tc.query).Code, "stream "+tc.query)
		}
	}
}

func TestStreamTraffic_EndsWhenLogCloses(t *testing.T) {
	l := traffic.New(10)
	_, rd, stop := startStream(t, l, time.Hour, nil, "")
	defer stop()

	l.Close()

	done := make(chan struct{})
	go func() {
		for {
			if _, ok := rd.next(); !ok {
				close(done)
				return
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream stayed open after Close")
	}
}

// blockedFlushWriter blocks on Flush until its write deadline passes, or
// forever when none is set.
type blockedFlushWriter struct {
	hdr      http.Header
	mu       sync.Mutex
	deadline time.Time
}

func (b *blockedFlushWriter) Header() http.Header         { return b.hdr }
func (b *blockedFlushWriter) WriteHeader(int)             {}
func (b *blockedFlushWriter) Write(p []byte) (int, error) { return len(p), nil }

func (b *blockedFlushWriter) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.deadline = t

	return nil
}

func (b *blockedFlushWriter) FlushError() error {
	b.mu.Lock()
	d := b.deadline
	b.mu.Unlock()

	if d.IsZero() {
		select {}
	}

	time.Sleep(time.Until(d))

	return errors.New("write timeout")
}

func TestStreamTraffic_InitialFlushIsBoundedByWriteDeadline(t *testing.T) {
	l := traffic.New(10)
	w := &blockedFlushWriter{hdr: http.Header{}}
	h := &admin0.StreamTrafficHandler{Log: l, Heartbeat: time.Hour, WriteTimeout: 50 * time.Millisecond}
	r := httptest.NewRequest(http.MethodGet, "/admin0/traffic/stream", nil)

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(w, r)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler stayed blocked on the initial flush")
	}
}

// scriptedWriter is a ResponseWriter for driving the stream into its
// writer-failure branches. Write deadline calls are numbered from 1: the
// first lifts the server deadline, the second bounds the initial flush, the
// third clears it after that flush, and each frame or heartbeat then adds a
// set and a clear (so the first frame or heartbeat is call 4).
type scriptedWriter struct {
	hdr        http.Header
	mu         sync.Mutex
	calls      int
	code       int
	body       strings.Builder
	deadlineAt int            // Return an error from this deadline call; 0 never.
	failWrites bool           // Fail every body write.
	onDeadline func(call int) // Runs on each deadline call, before it returns.
	onWrite    func()         // Runs at the start of each body write.
}

func newScriptedWriter() *scriptedWriter { return &scriptedWriter{hdr: http.Header{}} }

func (s *scriptedWriter) Header() http.Header { return s.hdr }
func (s *scriptedWriter) WriteHeader(c int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.code = c
}
func (s *scriptedWriter) Flush() {}
func (s *scriptedWriter) SetWriteDeadline(time.Time) error {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	if s.onDeadline != nil {
		s.onDeadline(n)
	}
	if n == s.deadlineAt {
		return errors.New("deadline refused")
	}
	return nil
}
func (s *scriptedWriter) Write(p []byte) (int, error) {
	if s.onWrite != nil {
		s.onWrite()
	}
	if s.failWrites {
		return 0, errors.New("client gone")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body.Write(p)
}
func (s *scriptedWriter) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body.String()
}

// runStream starts the handler on w and returns a channel closed when it ends.
func runStream(ctx context.Context, l *traffic.Log, hb time.Duration, w http.ResponseWriter, target string) <-chan struct{} {
	h := &admin0.StreamTrafficHandler{Log: l, Heartbeat: hb, WriteTimeout: time.Minute}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx))
	}()
	return done
}

func waitStreamEnd(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not end")
	}
}

// serveStream runs the handler on w until it ends by itself.
func serveStream(ctx context.Context, t *testing.T, l *traffic.Log, hb time.Duration, w http.ResponseWriter, target string) {
	t.Helper()
	waitStreamEnd(t, runStream(ctx, l, hb, w, target))
}

func TestStreamTraffic_WriterFailures(t *testing.T) {
	t.Run("clearing the server deadline fails", func(t *testing.T) {
		w := newScriptedWriter()
		w.deadlineAt = 1
		serveStream(t.Context(), t, traffic.New(10), time.Hour, w, "/admin0/traffic/stream")
		assert.Equal(t, http.StatusInternalServerError, w.code)
		assert.Contains(t, w.text(), "could not clear write deadline: deadline refused")
	})

	t.Run("bounding the initial flush fails", func(t *testing.T) {
		w := newScriptedWriter()
		w.deadlineAt = 2
		serveStream(t.Context(), t, traffic.New(10), time.Hour, w, "/admin0/traffic/stream")
		assert.Zero(t, w.code, "no stream headers once the stream cannot be bounded")
		assert.Empty(t, w.text())
	})

	t.Run("bounding a replayed entry fails", func(t *testing.T) {
		l := traffic.New(10)
		seedTraffic(l, 1)
		w := newScriptedWriter()
		w.deadlineAt = 4 // The set before the replayed frame; 3 is the initial flush's clear.
		serveStream(t.Context(), t, l, time.Hour, w, "/admin0/traffic/stream?since=0")
		assert.Equal(t, 200, w.code, "the stream headers went out before the frame was refused")
		assert.Equal(t, 4, w.calls, "the handler got past the initial flush and stopped at the frame's deadline")
		assert.NotContains(t, w.text(), "event: entry")
	})

	t.Run("bounding a heartbeat fails", func(t *testing.T) {
		w := newScriptedWriter()
		w.deadlineAt = 4 // The set before the first heartbeat; 3 is the initial flush's clear.
		serveStream(t.Context(), t, traffic.New(10), time.Millisecond, w, "/admin0/traffic/stream")
		assert.Equal(t, 200, w.code, "the stream headers went out before the heartbeat was refused")
		assert.Equal(t, 4, w.calls, "the handler got past the initial flush and stopped at the heartbeat's deadline")
		assert.NotContains(t, w.text(), ": ping")
	})

	t.Run("writing a heartbeat fails", func(t *testing.T) {
		w := newScriptedWriter()
		w.failWrites = true
		serveStream(t.Context(), t, traffic.New(10), time.Millisecond, w, "/admin0/traffic/stream")
		assert.Empty(t, w.text())
	})

	t.Run("writing a live entry fails", func(t *testing.T) {
		l := traffic.New(10)
		w := newScriptedWriter()
		w.failWrites = true
		w.onDeadline = func(call int) {
			if call == 2 { // The handler is subscribed; deliver an entry live.
				seedTraffic(l, 1)
			}
		}
		serveStream(t.Context(), t, l, time.Hour, w, "/admin0/traffic/stream")
		assert.Empty(t, w.text())
	})
}

func TestStreamTraffic_SkipsEntryAlreadyReplayed(t *testing.T) {
	l := traffic.New(10)
	w := newScriptedWriter()
	// An entry that lands after the handler subscribes but before it replays
	// reaches the client by replay and again on the live channel.
	w.onDeadline = func(call int) {
		if call == 2 {
			seedTraffic(l, 1)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := runStream(ctx, l, time.Hour, w, "/admin0/traffic/stream?since=0")
	require.Eventually(t, func() bool { return strings.Contains(w.text(), "event: entry") }, 2*time.Second, time.Millisecond)

	// The channel is ordered: once entry 2 is out, the duplicate of 1 was seen.
	seedTraffic(l, 1)
	require.Eventually(t, func() bool { return strings.Contains(w.text(), "-2\n") }, 2*time.Second, time.Millisecond)
	cancel()
	waitStreamEnd(t, done)

	assert.Equal(t, 2, strings.Count(w.text(), "event: entry"))
	assert.Equal(t, 1, strings.Count(w.text(), "-1\nevent: entry"))
}

func TestStreamTraffic_EndsWhenSubscriberFallsBehind(t *testing.T) {
	l := traffic.New(200)
	seedTraffic(l, 1)

	inWrite := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	w := newScriptedWriter()
	w.onWrite = func() {
		once.Do(func() {
			close(inWrite)
			<-release
		})
	}
	done := runStream(t.Context(), l, time.Hour, w, "/admin0/traffic/stream?since=0")

	// While the first frame is stuck, outrun the subscriber's buffer so the
	// log drops it.
	<-inWrite
	seedTraffic(l, 100)
	close(release)

	waitStreamEnd(t, done)
	assert.Contains(t, w.text(), "event: entry")
}

func TestListTraffic_Filters(t *testing.T) {
	l := traffic.New(10)
	l.Add(traffic.Entry{Method: "POST", Path: "/oauth/token", Status: 200, GrantType: "refresh_token", ClientID: "app"})
	l.Add(traffic.Entry{Method: "GET", Path: "/api/v2/users", Status: 429, Namespace: "a"})
	r := newTrafficRouter(l)

	for query, want := range map[string][]int64{
		"method=post":             {1},
		"path=/api/v2/users":      {2},
		"grantType=refresh_token": {1},
		"clientId=app":            {1},
		"status=429":              {2},
		"namespace=a":             {2},
		"namespace=":              {1},
		"method=GET&status=200":   {},
		"method=&path=&grantType=&clientId=&status=&since=&limit=": {1, 2},
		"limit=1":             {2},
		"method=post&limit=1": {1},
	} {
		rec := getTraffic(r, "/admin0/traffic?"+query)
		require.Equal(t, http.StatusOK, rec.Code, query)

		got := []int64{}
		for _, e := range gjson.Get(rec.Body.String(), "entries").Array() {
			got = append(got, e.Get("seq").Int())
		}
		assert.Equal(t, want, got, query)
	}
}

func TestListTraffic_BadFilter(t *testing.T) {
	r := newTrafficRouter(traffic.New(10))
	known := " (known: clientId, grantType, limit, method, namespace, path, since, status)"

	for query, message := range map[string]string{
		"status=abc":                  "status must be a non-negative integer",
		"status=-1":                   "status must be a non-negative integer",
		"granttype=x":                 `unknown query parameter "granttype"` + known,
		"zz=1&aa=1":                   `unknown query parameter "aa"` + known,
		"method=GET&method=POST":      "method must be given at most once",
		"namespace=&namespace=a":      "namespace must be given at most once",
		"path=oauth/token":            `path must start with "/"`,
		"path=/api/v2/users/%7Bid%7D": `path must be a concrete path without "{"; /admin0/journal matches templates`,
	} {
		rec := getTraffic(r, "/admin0/traffic?"+query)
		require.Equal(t, http.StatusBadRequest, rec.Code, query)
		assert.Equal(t, "invalid_query", gjson.Get(rec.Body.String(), "errorCode").String(), query)
		assert.Equal(t, message, gjson.Get(rec.Body.String(), "message").String(), query)
	}
}

func TestStreamTraffic_AcceptsUnknownParameters(t *testing.T) {
	l := traffic.New(10)
	seedTraffic(l, 1)
	_, rd, stop := startStream(t, l, 0, nil, "?since=0&granttype=x&method=POST&method=PUT")
	defer stop()

	lines, ok := rd.next()
	require.True(t, ok)
	require.NotEmpty(t, lines)
	assert.Equal(t, "id: "+l.Boot()+"-1", lines[0])
}
