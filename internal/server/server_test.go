package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/traffic"
)

func TestOrchestrator_StartAndShutdown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	})

	srv := NewHTTP(addr, handler, Timeouts{ReadHeader: time.Second, Write: 5 * time.Second, Idle: 30 * time.Second})
	orc := NewOrchestrator(srv)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- orc.Start(ctx) }()

	require.Eventually(t, func() bool {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode == 204
	}, 2*time.Second, 50*time.Millisecond)

	cancel()
	select {
	case err := <-errCh:
		assert.NoError(t, err)
	case <-time.After(3 * time.Second):
		require.Fail(t, "orchestrator did not stop within deadline")
	}
}

func TestStdServer_RegisterOnShutdownEndsOpenStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	log := traffic.New(1)
	started := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		close(started)
		select {
		case <-log.Done():
		case <-r.Context().Done():
		}
	})

	srv := NewHTTP(addr, handler, Timeouts{ReadHeader: time.Second, Write: 5 * time.Second, Idle: 30 * time.Second})
	srv.RegisterOnShutdown(log.Close)

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()

	var resp *http.Response
	require.Eventually(t, func() bool {
		var err error
		resp, err = http.Get("http://" + addr + "/stream") //nolint:noctx,bodyclose // closed below
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)
	defer func() { _ = resp.Body.Close() }()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	begin := time.Now()
	require.NoError(t, srv.Shutdown(ctx))
	assert.Less(t, time.Since(begin), time.Second)
	assert.True(t, srv.IsExpectedStopErr(<-serveErr))
}
