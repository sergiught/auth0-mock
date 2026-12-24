package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/config"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/version"
)

// listenOnLoopback points the listeners at an ephemeral loopback port with
// HTTPS off, so run can start without touching a fixed port.
func listenOnLoopback(t *testing.T) {
	t.Helper()
	t.Setenv("HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("HTTPS_ADDR", "off")
}

// runCtx bounds run so a regression that makes an error path succeed fails
// the test instead of hanging until the package timeout.
func runCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRun_Version(t *testing.T) {
	var out bytes.Buffer

	err := run(runCtx(t), []string{"-version"}, &out)

	require.NoError(t, err)
	assert.Equal(t, version.String()+"\n", out.String())
}

func TestRun_Help(t *testing.T) {
	var out bytes.Buffer

	err := run(runCtx(t), []string{"-h"}, &out)

	require.NoError(t, err)
	assert.Equal(t, usage, out.String())
}

// The help is written by hand, so check that it lists exactly the settings
// config reads, each with its default.
func TestUsage_ListsEverySetting(t *testing.T) {
	params, err := env.GetFieldParams(&config.Specification{})
	require.NoError(t, err)

	listed := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^  ([A-Z_]+) +([^/ ].*)$`).FindAllStringSubmatch(usage, -1) {
		listed[m[1]] = m[2]
	}
	for _, p := range params {
		text, ok := listed[p.Key]
		if !assert.True(t, ok, "%s is missing from the help", p.Key) {
			continue
		}
		stated := ""
		if m := regexp.MustCompile(`\(default ([^)]+)\)`).FindStringSubmatch(text); m != nil {
			stated = m[1]
		}
		want := p.DefaultValue
		if want == "" && stated != "" {
			want = "false" // Without envDefault, only a switch has a default to state.
		}
		assert.Equal(t, want, stated, "default of %s", p.Key)
		delete(listed, p.Key)
	}
	assert.Empty(t, listed, "the help lists settings that config does not read")
}

func TestRun_UnknownFlag(t *testing.T) {
	var out bytes.Buffer

	err := run(runCtx(t), []string{"-nope"}, &out)

	assert.EqualError(t, err, "flag provided but not defined: -nope (run auth0-mock -h for help)")
	assert.Empty(t, out.String())
}

func TestRun_UnknownArgument(t *testing.T) {
	listenOnLoopback(t)
	var out bytes.Buffer

	err := run(runCtx(t), []string{"serve"}, &out)

	assert.EqualError(t, err, `unknown argument "serve" (run auth0-mock -h for help)`)
	assert.Empty(t, out.String())
}

func TestExitCode(t *testing.T) {
	var out bytes.Buffer
	assert.Equal(t, 0, exitCode([]string{"-version"}, &out))
	assert.Equal(t, version.String()+"\n", out.String())

	assert.Equal(t, 1, exitCode([]string{"-nope"}, io.Discard))
}

func TestRun_InvalidConfig(t *testing.T) {
	t.Setenv("HTTP_ADDR", "off")
	t.Setenv("HTTPS_ADDR", "off")

	err := run(runCtx(t), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "config: ")
	assert.ErrorContains(t, err, "both disabled")
}

func TestRun_MissingSeedFile(t *testing.T) {
	listenOnLoopback(t)
	t.Setenv("SEED_FILE", filepath.Join(t.TempDir(), "missing.yaml"))

	err := run(runCtx(t), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.ErrorContains(t, err, "missing.yaml")
}

func TestRun_BadTLSFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HTTP_ADDR", "off")
	t.Setenv("HTTPS_ADDR", "127.0.0.1:0")
	t.Setenv("TLS_CERT_FILE", filepath.Join(dir, "cert.pem"))
	t.Setenv("TLS_KEY_FILE", filepath.Join(dir, "key.pem"))

	err := run(runCtx(t), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "tls init: ")
}

// freeAddr returns a loopback address that was free a moment ago.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

// startRun serves run on addr until the returned stop func is called, which
// cancels the context and asserts run returned nil.
func startRun(t *testing.T, addr string) (stop func()) {
	t.Helper()
	t.Setenv("HTTP_ADDR", addr)
	t.Setenv("HTTPS_ADDR", "off")
	t.Setenv("SIGNING_KEY_FILE", filepath.Join(t.TempDir(), "key.pem"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, nil, &bytes.Buffer{}) }()
	stopped := false
	stop = func() {
		stopped = true
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(30 * time.Second):
			t.Fatal("run did not return after context cancel")
		}
	}
	t.Cleanup(func() {
		if !stopped {
			stop()
		}
	})
	return stop
}

// get fetches path from addr, returning the status and body, or 0 while
// the server is not up yet.
func get(addr, path string) (int, []byte) {
	resp, err := http.Get("http://" + addr + path) //nolint:noctx // short-lived test request
	if err != nil {
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestRun_ServesAndShutsDownOnCancel(t *testing.T) {
	addr := freeAddr(t)
	stop := startRun(t, addr)

	var body []byte
	require.Eventually(t, func() bool {
		var status int
		status, body = get(addr, "/.well-known/jwks.json")
		return status == http.StatusOK
	}, 30*time.Second, 20*time.Millisecond)
	assert.Contains(t, string(body), `"keys"`)

	stop()

	status, _ := get(addr, "/.well-known/jwks.json")
	assert.Zero(t, status, "listener must be closed after shutdown")
}

func TestRun_ListenerInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	t.Setenv("HTTP_ADDR", l.Addr().String())
	t.Setenv("HTTPS_ADDR", "off")
	t.Setenv("SIGNING_KEY_FILE", filepath.Join(t.TempDir(), "key.pem"))

	err = run(runCtx(t), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "server: ")
	assert.ErrorContains(t, err, "address already in use")
}

func TestRun_SeedFileIsServed(t *testing.T) {
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(seedFile, []byte("claims:\n  tier: gold\n"), 0o600))
	t.Setenv("SEED_FILE", seedFile)
	addr := freeAddr(t)
	startRun(t, addr)

	var body []byte
	require.Eventually(t, func() bool {
		var status int
		status, body = get(addr, "/admin0/claims")
		return status == http.StatusOK
	}, 30*time.Second, 20*time.Millisecond)
	assert.Contains(t, string(body), `"tier":"gold"`)
}

func TestRun_InvalidSeedFile(t *testing.T) {
	listenOnLoopback(t)
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(seedFile, []byte("bogus_key: 1\n"), 0o600))
	t.Setenv("SEED_FILE", seedFile)

	err := run(runCtx(t), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "bogus_key")
}

func TestLoadSeed_EmptyPath(t *testing.T) {
	m, err := loadSeed("", nil, seed.Stores{}, zerolog.Nop())

	require.NoError(t, err)
	assert.Nil(t, m)
}

func TestWatchSeed_NilManager(t *testing.T) {
	assert.NotPanics(t, func() { watchSeed(context.Background(), nil) })
}
