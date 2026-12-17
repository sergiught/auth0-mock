package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func TestRun_Version(t *testing.T) {
	var out bytes.Buffer

	err := run(context.Background(), []string{"-version"}, &out)

	require.NoError(t, err)
	assert.Equal(t, version.String()+"\n", out.String())
}

func TestRun_UnknownFlag(t *testing.T) {
	var out bytes.Buffer

	err := run(context.Background(), []string{"-nope"}, &out)

	require.Error(t, err)
	assert.Empty(t, out.String())
}

func TestRun_InvalidConfig(t *testing.T) {
	t.Setenv("HTTP_ADDR", "off")
	t.Setenv("HTTPS_ADDR", "off")

	err := run(context.Background(), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "config: ")
	assert.ErrorContains(t, err, "both disabled")
}

func TestRun_MissingSeedFile(t *testing.T) {
	listenOnLoopback(t)
	t.Setenv("SEED_FILE", filepath.Join(t.TempDir(), "missing.yaml"))

	err := run(context.Background(), nil, &bytes.Buffer{})

	require.Error(t, err)
}

func TestRun_BadTLSFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HTTP_ADDR", "off")
	t.Setenv("HTTPS_ADDR", "127.0.0.1:0")
	t.Setenv("TLS_CERT_FILE", filepath.Join(dir, "cert.pem"))
	t.Setenv("TLS_KEY_FILE", filepath.Join(dir, "key.pem"))

	err := run(context.Background(), nil, &bytes.Buffer{})

	require.Error(t, err)
	assert.ErrorContains(t, err, "tls init: ")
}

func TestRun_StartsAndShutsDownOnCancel(t *testing.T) {
	listenOnLoopback(t)
	t.Setenv("SIGNING_KEY_FILE", filepath.Join(t.TempDir(), "key.pem"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, nil, &bytes.Buffer{}) }()

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("run did not return after context cancel")
	}
}

func TestRun_SeedFileLoadedAndWatched(t *testing.T) {
	listenOnLoopback(t)
	seedFile := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(seedFile, []byte("{}\n"), 0o600))
	t.Setenv("SEED_FILE", seedFile)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, nil, &bytes.Buffer{}) }()

	cancel()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("run did not return after context cancel")
	}
}

func TestLoadSeed_EmptyPath(t *testing.T) {
	m, err := loadSeed("", nil, seed.Stores{}, zerolog.Nop())

	require.NoError(t, err)
	assert.Nil(t, m)
}

func TestWatchSeed_NilManager(t *testing.T) {
	assert.NotPanics(t, func() { watchSeed(context.Background(), nil) })
}
