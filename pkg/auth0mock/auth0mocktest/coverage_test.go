package auth0mocktest_test

import (
	"net/http"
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
