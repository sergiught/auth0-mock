// Package jwks owns the in-process RS256 signing keys, JWT minting,
// JWT verification, and JWKS publication.
package jwks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// AutoIssuer is the configured issuer value that derives each request's issuer from
// the address the request was sent to.
const AutoIssuer = "auto"

// ErrIssuerUnresolved is returned when the configured issuer is AutoIssuer
// and the caller gave no per-request issuer.
var ErrIssuerUnresolved = errors.New(`jwks: ISSUER_URL is "auto" but no per-request issuer was given`)

type issuerPathKey struct{}

// WithIssuerPath returns a context carrying an issuer path such as "ns/abc/";
// ResolveIssuer appends it to the issuer of requests using that context.
func WithIssuerPath(ctx context.Context, path string) context.Context {
	return context.WithValue(ctx, issuerPathKey{}, path)
}

// ResolveIssuer returns configured, unless it is AutoIssuer; then it returns
// scheme://host/ built from r (https when r.TLS is set, host lowercased, port
// kept as sent). When r's context carries an issuer path (WithIssuerPath),
// the path is appended to that base.
func ResolveIssuer(configured string, r *http.Request) string {
	base := configured
	if configured == AutoIssuer {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + strings.ToLower(r.Host) + "/"
	}
	if path, ok := r.Context().Value(issuerPathKey{}).(string); ok && path != "" {
		return strings.TrimSuffix(base, "/") + "/" + path
	}
	return base
}

// IssuerFor returns the issuer for r: ResolveIssuer on the configured issuer.
func (k *KeySet) IssuerFor(r *http.Request) string {
	return ResolveIssuer(k.cfg.Issuer, r)
}

// issuer returns override, or the configured issuer when override is empty.
// In auto mode an empty override is an error.
func (k *KeySet) issuer(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	if k.cfg.Issuer == AutoIssuer {
		return "", ErrIssuerUnresolved
	}
	return k.cfg.Issuer, nil
}

// Config controls KeySet construction.
type Config struct {
	Issuer string // The iss claim and OIDC discovery base.
	// KeyFile is the on-disk path for the RS256 signing key (PEM-encoded).
	// Behaviour:
	//   - empty           → generate a fresh ephemeral key on every boot
	//                       (tokens stop verifying across restarts).
	//   - path exists     → load the existing key.
	//   - path missing    → generate a fresh key, persist it to that
	//                       path (0600), use it. Subsequent boots read
	//                       from disk so previously-minted tokens stay
	//                       verifiable across `make watch` hot reloads.
	KeyFile        string
	AccessTokenTTL time.Duration // Default TTL for mint.
	IDTokenTTL     time.Duration
	// Leeway is the clock skew tolerated on exp/nbf/iat checks in
	// Verify. Zero means tokens expire exactly at exp.
	Leeway time.Duration
	// Now returns the time used for protocol-output timestamps
	// (iat/exp on Mint; exp/nbf/iat checks on Verify). Nil means
	// time.Now. Wire to clock.Controlled.Now to get runtime control
	// over JWT issuance and validation.
	Now func() time.Time
}

// KeySet owns the RS256 signing key and the earlier keys that are still
// published. It starts with the boot key and can rotate away from it.
type KeySet struct {
	cfg  Config
	priv *rsa.PrivateKey // The boot key.

	mu    sync.RWMutex
	state *keyState // Replaced as a whole, never changed. Guarded by mu.
}

type signingKey struct {
	priv *rsa.PrivateKey
	id   string
}

// keyState is what a KeySet publishes at one moment.
type keyState struct {
	keys     []signingKey // The signing key first, then earlier keys, newest first.
	jwksJSON []byte
}

func newKeyState(keys ...signingKey) *keyState {
	return &keyState{keys: keys, jwksJSON: buildJWKSJSON(keys)}
}

func newSigningKey(priv *rsa.PrivateKey) signingKey {
	return signingKey{priv: priv, id: keyIDFromKey(priv)}
}

// NewKeySet either loads the key from cfg.KeyFile or generates a fresh one.
func NewKeySet(cfg Config) (*KeySet, error) {
	priv, err := loadOrGenerate(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return newFromBootKey(cfg, priv), nil
}

func newFromBootKey(cfg Config, priv *rsa.PrivateKey) *KeySet {
	return &KeySet{cfg: cfg, priv: priv, state: newKeyState(newSigningKey(priv))}
}

// WithNow returns a new KeySet that reads the time from now. It has its own
// keys and starts from the boot key, even when k has rotated.
func (k *KeySet) WithNow(now func() time.Time) *KeySet {
	cfg := k.cfg
	cfg.Now = now
	return newFromBootKey(cfg, k.priv)
}

// Rotate makes a new key the signing key and returns the published key ids, the
// signing key first. Earlier keys stay published unless revokePrevious is set.
// The key lives in memory only; Config.KeyFile is not written.
func (k *KeySet) Rotate(revokePrevious bool) (published []string, err error) {
	// Generate outside the lock: it is slow.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}

	k.mu.Lock()
	defer k.mu.Unlock()
	keys := []signingKey{newSigningKey(priv)}
	if !revokePrevious {
		keys = append(keys, k.state.keys...)
	}
	k.state = newKeyState(keys...)
	for _, key := range keys {
		published = append(published, key.id)
	}
	return published, nil
}

// Reset goes back to the key the mock started with, the only one published.
func (k *KeySet) Reset() {
	state := newKeyState(newSigningKey(k.priv))
	k.mu.Lock()
	defer k.mu.Unlock()
	k.state = state
}

func (k *KeySet) current() *keyState {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.state
}

// PublicKey exposes the public half of the signing key.
func (k *KeySet) PublicKey() *rsa.PublicKey { return &k.current().keys[0].priv.PublicKey }

// KeyID returns the signing key's kid, as published in JWKS and added to JWT
// headers.
func (k *KeySet) KeyID() string { return k.current().keys[0].id }

// Issuer returns the configured iss value.
func (k *KeySet) Issuer() string { return k.cfg.Issuer }

// Cfg exposes the underlying config (useful for token TTLs).
func (k *KeySet) Cfg() Config { return k.cfg }

func loadOrGenerate(path string) (*rsa.PrivateKey, error) {
	if path == "" {
		return rsa.GenerateKey(rand.Reader, 2048)
	}
	pemBytes, err := os.ReadFile(path) //nolint:gosec // path is the SIGNING_KEY_FILE env var supplied by the operator; intentional read of a configured file.
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read signing key %s: %w", path, err)
		}
		// First-run path: SIGNING_KEY_FILE is set but the file isn't
		// there yet. Generate a key and persist it so subsequent boots
		// (in particular `make watch` hot reloads) reuse the same key
		// and previously-minted tokens stay verifiable.
		return generateAndPersist(path)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("signing key %s: not PEM-encoded", path)
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS8: %w", err)
		}
		rk, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key %s: not an RSA key", path)
		}
		return rk, nil
	default:
		return nil, fmt.Errorf("signing key %s: unsupported PEM type %q", path, block.Type)
	}
}

// generateAndPersist mints a fresh 2048-bit RSA key, writes it to path
// as PKCS#1 PEM with 0600 perms, and returns it. Used on the first-run
// path when SIGNING_KEY_FILE is set but the file doesn't exist yet.
func generateAndPersist(path string) (*rsa.PrivateKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(priv),
	})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil { //nolint:gosec // path is the SIGNING_KEY_FILE env var supplied by the operator; intentional write to a configured file.
		return nil, fmt.Errorf("persist signing key to %s: %w", path, err)
	}
	return priv, nil
}

// keyIDFromKey produces a stable kid by hashing the public modulus.
func keyIDFromKey(priv *rsa.PrivateKey) string {
	sum := sha256.Sum256(priv.N.Bytes())
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}
