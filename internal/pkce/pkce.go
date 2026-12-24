// Package pkce implements the in-memory store of per-code authorization state
// that links a /authorize redirect to its later /oauth/token exchange.
//
// Every code issued by /authorize gets an Entry carrying the nonce and the
// authorization time, echoed into the id_token. When the client also sent a
// PKCE code_challenge + code_challenge_method (required by Auth0 and OAuth 2.1
// for SPAs and native clients), the Entry carries the challenge too, and the
// matching code_verifier must be presented on /oauth/token: the verifier must
// hash back to the stored challenge.
package pkce

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// Method is the code_challenge_method value the client used at /authorize.
type Method string

const (
	// MethodS256 hashes the verifier with SHA-256.
	MethodS256 Method = "S256"
	// MethodPlain accepts the verifier as-is. Discouraged; supported for parity.
	MethodPlain Method = "plain"
)

// DefaultTTL is how long a stored challenge is valid before the matching code
// becomes unredeemable.
const DefaultTTL = 10 * time.Minute

// Entry is the per-code authorization state stashed at /authorize and
// consulted at /oauth/token. Challenge and Method are set only when the client
// used PKCE; Nonce, LoginHint and AuthTime feed the id_token.
type Entry struct {
	Challenge string
	Method    Method
	ClientID  string
	Redirect  string
	// Nonce is the /authorize nonce, echoed into the id_token. May be empty.
	Nonce string
	// LoginHint is the subject /authorize resolved for the login: the session
	// user, the login_hint, or DefaultSubject. It becomes the id_token subject.
	LoginHint string
	// Audience and Scope are the /authorize audience and scope. When set,
	// the code exchange uses them, as Auth0 does. May be empty.
	Audience string
	Scope    string
	// OrgID and OrgName are the /authorize organization, resolved; they feed
	// the org_id and org_name claims.
	OrgID, OrgName string
	// AuthTime is the login instant, set by /authorize (a reused session keeps
	// its original one). Store.Put stamps the store clock only when it is
	// zero. It becomes the id_token auth_time claim.
	AuthTime time.Time
	// Gen is the generation of LoginHint's Management API user when the code
	// was issued, or 0 for a subject never stored. The code is valid only
	// while that user exists with the same generation.
	Gen uint64
	// Stored marks a login that a stored Management API user passed, so the
	// code exchange mints that user.
	Stored bool
	// Email is the typed email of an external login, or empty.
	Email string
	// MFA marks a login that passed an MFA page, so the code exchange says so
	// in the id_token.
	MFA       bool
	expiresAt time.Time
}

// Store maps the random code returned by /authorize to its authorization Entry.
// Entries expire after DefaultTTL. Safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	entries map[string]Entry
	ttl     time.Duration
	now     func() time.Time
}

// Option configures a Store at construction.
type Option func(*Store)

// WithNow overrides the time source used for entry expiry. Wire to a
// clock.Controlled.Now to give tests runtime control over PKCE-code
// expiry windows. Nil is silently ignored.
func WithNow(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore returns an empty Store with the default TTL.
func NewStore(opts ...Option) *Store {
	s := &Store{
		entries: make(map[string]Entry),
		ttl:     DefaultTTL,
		now:     time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Put records a challenge for the given code. The entry is single-use and
// expires after DefaultTTL.
func (s *Store) Put(code string, e Entry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	now := s.now()
	if e.AuthTime.IsZero() {
		e.AuthTime = now
	}
	e.expiresAt = now.Add(s.ttl)
	s.entries[code] = e
}

// Consume returns the Entry registered against code and removes it. Returns
// false if the code is unknown or its entry has expired.
func (s *Store) Consume(code string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[code]
	if !ok {
		return Entry{}, false
	}
	delete(s.entries, code)
	if s.now().After(e.expiresAt) {
		return Entry{}, false
	}
	return e, true
}

// Peek returns the Entry registered against code without removing it. An
// expired entry is removed and reported unknown, as Consume does. Callers
// that go on to redeem the code call Consume afterwards.
func (s *Store) Peek(code string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[code]
	if !ok {
		return Entry{}, false
	}
	if s.now().After(e.expiresAt) {
		delete(s.entries, code)
		return Entry{}, false
	}
	return e, true
}

// Verify reports whether the supplied verifier matches the entry's challenge
// per the entry's Method. Returns a descriptive error on mismatch.
func (e *Entry) Verify(verifier string) error {
	if verifier == "" {
		return fmt.Errorf("missing code_verifier")
	}
	switch e.Method {
	case MethodS256:
		sum := sha256.Sum256([]byte(verifier))
		got := base64.RawURLEncoding.EncodeToString(sum[:])
		if got != e.Challenge {
			return fmt.Errorf("S256 mismatch")
		}
	case MethodPlain:
		if verifier != e.Challenge {
			return fmt.Errorf("plain mismatch")
		}
	default:
		return fmt.Errorf("unsupported code_challenge_method %q", e.Method)
	}
	return nil
}

// ForgetSubject drops every outstanding code issued for subject at
// generation gen or before, to free them once the Management API user is
// deleted. Newer codes belong to a user created again with the same id.
func (s *Store) ForgetSubject(subject string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for code, e := range s.entries {
		if e.LoginHint == subject && e.Gen <= gen {
			delete(s.entries, code)
		}
	}
}

// Reset drops every stored challenge.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = make(map[string]Entry)
}

// sweepLocked removes expired entries. Caller must hold s.mu.
func (s *Store) sweepLocked() {
	now := s.now()
	for code, e := range s.entries {
		if now.After(e.expiresAt) {
			delete(s.entries, code)
		}
	}
}
