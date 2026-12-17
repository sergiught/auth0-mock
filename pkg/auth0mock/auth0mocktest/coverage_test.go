package auth0mocktest_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/pkg/auth0mock"
	"github.com/sergiught/auth0-mock/pkg/auth0mock/auth0mocktest"
)

func serverError(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte(`{"statusCode":500,"error":"Internal Server Error","message":"down"}`))
}

func TestMustAdd_FatalsWhenServerRejects(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = serverError

	ft := &fakeT{}
	auth0mocktest.MustAdd(ft, c, auth0mock.Expectation{
		Method: "GET", Path: "/p",
		Response: auth0mock.ResponseDef{Status: 200},
	})
	require.True(t, ft.fatalCalled.Load())
	assert.Contains(t, ft.fatalText, "auth0mocktest: add expectation: ")
	assert.Contains(t, ft.fatalText, "down")
}

func TestMustFindCall_FatalsWhenJournalListFails(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = serverError

	et := &exitT{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		auth0mocktest.MustFindCall(et, c, "GET", "/p")
	}()
	<-done

	require.True(t, et.fatalCalled.Load())
	assert.Contains(t, et.fatalText, "auth0mocktest: list journal: ")
}

func TestWaitForActiveSubscribers_FatalsOnServerError(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = serverError

	ft := &fakeT{}
	auth0mocktest.WaitForActiveSubscribers(ft, c, 1, time.Second)
	require.True(t, ft.fatalCalled.Load())
	assert.Contains(t, ft.fatalText, "auth0mocktest: WaitForActiveSubscribers: ")
}

func TestWaitForActiveSubscribers_FatalsOnTimeout(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":0,"total":0}`))
	}

	ft := &fakeT{}
	auth0mocktest.WaitForActiveSubscribers(ft, c, 2, time.Nanosecond)
	require.True(t, ft.fatalCalled.Load())
	assert.Equal(t, "auth0mocktest: WaitForActiveSubscribers: active = 0, want 2 after 1ns", ft.fatalText)
}

func TestIsolate_FatalsWithServerErrorThatIsNot404(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = serverError

	et := &exitT{}
	runIsolate(t, et, c)

	require.True(t, et.fatalCalled.Load())
	assert.Contains(t, et.fatalText, "auth0mocktest: Isolate: ")
	assert.NotContains(t, et.fatalText, "does not serve namespaces")
}

// runSubscribe and runNextEvent run the helper on its own goroutine so
// exitT's Goexit on Fatalf stops it like a real *testing.T would, and the
// recorded text is the first failure rather than the last.
func runSubscribe(et *exitT, c *auth0mock.Client, query string) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		auth0mocktest.SubscribeEvents(et, c, "bearer", query)
	}()
	<-done
}

func runNextEvent(et *exitT, stream *auth0mocktest.SSEStream) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		stream.NextEvent(et, 5*time.Second)
	}()
	<-done
}

func TestSubscribeEvents_NonOKStatus_FatalsWithStatus(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)

	ft := &exitT{}
	runSubscribe(ft, c, "")
	require.True(t, ft.fatalCalled.Load())
	assert.Equal(t, "auth0mocktest: subscribe: status 401 (want 200)", ft.fatalText)
}

func TestSubscribeEvents_StreamClosesBeforeConnected_Fatals(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
	}))
	t.Cleanup(srv.Close)
	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)

	ft := &exitT{}
	runSubscribe(ft, c, "")
	require.True(t, ft.fatalCalled.Load())
	assert.Equal(t, "auth0mocktest: subscribe: read :connected frame: EOF", ft.fatalText)
}

func TestSubscribeEvents_BadQuery_FatalsOnBuildRequest(t *testing.T) {
	t.Parallel()
	_, c := newStub(t)

	ft := &exitT{}
	runSubscribe(ft, c, "a=\nb")
	require.True(t, ft.fatalCalled.Load())
	assert.Contains(t, ft.fatalText, "auth0mocktest: subscribe: build request: parse ")
	assert.Contains(t, ft.fatalText, "net/url: invalid control character in URL")
}

func TestSubscribeEvents_TransportError_Fatals(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)
	srv.Close()

	ft := &exitT{}
	runSubscribe(ft, c, "")
	require.True(t, ft.fatalCalled.Load())
	assert.Contains(t, ft.fatalText, "auth0mocktest: subscribe: do: Get \""+srv.URL+"/api/v2/events\": ")
}

func TestNextEvent_FatalsWhenStreamEndsAfterConnected(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(":connected\n\n"))
	}))
	t.Cleanup(srv.Close)
	c, err := auth0mock.NewClient(srv.URL)
	require.NoError(t, err)

	stream := auth0mocktest.SubscribeEvents(t, c, "bearer", "")
	ft := &exitT{}
	runNextEvent(ft, stream)
	require.True(t, ft.fatalCalled.Load())
	assert.Equal(t, "auth0mocktest: NextEvent: stream error: EOF", ft.fatalText)
}
