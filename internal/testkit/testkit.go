// Package testkit shares what is slow to build under -race between the tests
// of one package: the parsed Management API document and the RSA signing key.
package testkit

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/spec"
)

var load = sync.OnceValues(func() (shared, error) {
	s, err := spec.Load(api.ManagementOpenAPIJSON)
	if err != nil {
		return shared{}, err
	}
	v, err := spec.NewValidator(s)
	return shared{s, v}, err
})

type shared struct {
	spec      *spec.Spec
	validator *spec.Validator
}

// Management returns the embedded Management API spec and its validator.
// Callers must not modify either.
func Management(t testing.TB) (*spec.Spec, *spec.Validator) {
	t.Helper()
	m, err := load()
	require.NoError(t, err)
	return m.spec, m.validator
}

var signingKey = sync.OnceValues(func() ([]byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
})

// KeySet is jwks.NewKeySet with a signing key generated once per test binary.
func KeySet(t testing.TB, cfg jwks.Config) *jwks.KeySet {
	t.Helper()
	key, err := signingKey()
	require.NoError(t, err)
	cfg.KeyFile = filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(cfg.KeyFile, key, 0o600))
	ks, err := jwks.NewKeySet(cfg)
	require.NoError(t, err)
	return ks
}
