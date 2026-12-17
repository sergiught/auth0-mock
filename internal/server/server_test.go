package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/tlscert"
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

func TestOrchestrator_StartReturnsListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	srv := NewHTTP(ln.Addr().String(), http.NotFoundHandler(), Timeouts{})
	err = NewOrchestrator(srv).Start(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "address already in use")
}

// blockingServer serves until Shutdown is called, and Shutdown itself waits
// for its context, so only the orchestrator's shutdown timeout ends it.
type blockingServer struct{ released chan struct{} }

func (s *blockingServer) ListenAndServe() error { <-s.released; return http.ErrServerClosed }
func (s *blockingServer) Shutdown(ctx context.Context) error {
	defer close(s.released)
	<-ctx.Done()
	return ctx.Err()
}
func (s *blockingServer) IsExpectedStopErr(err error) bool {
	return errors.Is(err, http.ErrServerClosed)
}
func (s *blockingServer) RegisterOnShutdown(func()) {}

func TestOrchestrator_WithShutdownTimeout(t *testing.T) {
	srv := &blockingServer{released: make(chan struct{})}
	orc := NewOrchestrator(srv).WithShutdownTimeout(20 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := orc.Start(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestNewHTTPS_ServesTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())

	tlsCfg, err := tlscert.Load(tlscert.Config{Hostnames: []string{"127.0.0.1"}})
	require.NoError(t, err)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	srv := NewHTTPS(addr, handler, tlsCfg, Timeouts{ReadHeader: time.Second, Write: 5 * time.Second, Idle: 30 * time.Second})

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}, //nolint:gosec // self-signed cert from tlscert
	}}
	t.Cleanup(client.CloseIdleConnections)
	require.Eventually(t, func() bool {
		resp, err := client.Get("https://" + addr + "/") //nolint:noctx // bounded by Eventually
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusTeapot
	}, 2*time.Second, 20*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, srv.Shutdown(ctx))
	assert.True(t, srv.IsExpectedStopErr(<-serveErr))
}
