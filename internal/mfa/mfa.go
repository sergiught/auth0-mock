// Package mfa implements the in-memory state for Auth0's MFA challenge dance.
//
// Auth0 enforces MFA via a two-step /oauth/token flow:
//
//  1. The initial password / password-realm request returns
//     403 { "error": "mfa_required", "mfa_token": "..." }
//     instead of minting.
//  2. The client re-calls /oauth/token with one of the MFA grants
//     (mfa-otp, mfa-oob, mfa-recovery-code) and presents the user's factor.
//
// Whether MFA is required at all is controlled by a runtime flag mutated via
// /admin0/mfa-required. The accepted challenges are fixed canned values
// (matching the spirit of /passwordless/verify accepting "000000"):
//
//	OTP            = "123456"
//	BindingCode    = "123456"
//	RecoveryCode   = "ABCDEFGHIJKLMNOP"
package mfa

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// DefaultTokenTTL is how long an issued mfa_token stays valid before the
// matching challenge becomes unredeemable.
const DefaultTokenTTL = 10 * time.Minute

// Fixed canned challenges accepted by the mock. Tests can rely on them.
const (
	AcceptedOTP          = "123456"
	AcceptedBindingCode  = "123456"
	AcceptedRecoveryCode = "ABCDEFGHIJKLMNOP"
)

// Context carries the token-issuance state from step 1 (the 403 response) to
// step 2 (the MFA grant exchange) so the second request can mint a token
// equivalent to what the first would have produced.
type Context struct {
	ClientID string
	Audience string
	Scope    string
	Subject  string
	// Login is the username the grant received; empty when none.
	Login string
	// Logins are the names a stored user logs in with, whatever name the
	// grant received. Lookup matches them ignoring case and surrounding space.
	Logins []string
	Realm  string // Empty for plain password grant.
	// Profile, when set, is the id_token profile to use after step-up instead
	// of one derived from Subject.
	Profile map[string]any
	// Gen is the generation of Subject's Management API user when the token
	// was issued, or 0 for a subject never stored. The token is valid only
	// while that user exists with the same generation.
	Gen uint64
	// OrgID and OrgName are the organization the login was into, or empty.
	OrgID, OrgName string
	// Stored marks a login that a stored Management API user passed.
	Stored    bool
	expiresAt time.Time
}

// Store holds active mfa_tokens and the global "MFA required" flag.
// Safe for concurrent use.
type Store struct {
	mu       sync.Mutex
	tokens   map[string]Context
	users    map[string]UserConfig
	oob      map[string]oobEntry
	ttl      time.Duration
	now      func() time.Time
	required atomic.Bool
}

// Option configures a Store at construction.
type Option func(*Store)

// WithNow overrides the time source used for mfa_token expiry. Wire to
// clock.Controlled.Now for runtime control over the MFA challenge
// window. Nil is silently ignored.
func WithNow(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore returns an empty Store with the default TTL and MFA disabled.
func NewStore(opts ...Option) *Store {
	s := &Store{
		tokens: make(map[string]Context),
		users:  make(map[string]UserConfig),
		oob:    make(map[string]oobEntry),
		ttl:    DefaultTokenTTL,
		now:    time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// SetRequired toggles the global flag. When true, the password and
// password-realm grants return 403 mfa_required + an mfa_token instead of
// minting a token directly.
func (s *Store) SetRequired(b bool) { s.required.Store(b) }

// IsRequired reports whether MFA enforcement is currently on.
func (s *Store) IsRequired() bool { return s.required.Load() }

// Issue creates a fresh mfa_token bound to ctx, valid for the configured TTL.
// Returns the opaque token string the client should present in step 2.
func (s *Store) Issue(ctx Context) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	tok := uuid.NewString()
	ctx.expiresAt = s.now().Add(s.ttl)
	s.tokens[tok] = ctx
	return tok
}

// ForgetSubject drops every outstanding mfa_token issued for subject at
// generation gen or before, to free them once the Management API user is
// deleted. Newer tokens belong to a user created again with the same id.
func (s *Store) ForgetSubject(subject string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok, c := range s.tokens {
		if c.Subject == subject && c.Gen <= gen {
			delete(s.tokens, tok)
		}
	}
}

// Consume returns the Context registered against an mfa_token and removes it
// (single-use). Returns false if the token is unknown or expired.
func (s *Store) Consume(token string) (Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, ok := s.tokens[token]
	if !ok {
		return Context{}, false
	}
	delete(s.tokens, token)
	if s.now().After(ctx.expiresAt) {
		return Context{}, false
	}
	return ctx, true
}

// Peek returns the Context registered against an mfa_token without removing
// it, so a wrong code can be retried. Returns false if the token is unknown
// or expired; an expired token is removed, as Consume does, so rewinding the
// clock cannot revive it.
func (s *Store) Peek(token string) (Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, ok := s.tokens[token]
	if !ok {
		return Context{}, false
	}
	if s.now().After(ctx.expiresAt) {
		delete(s.tokens, token)
		return Context{}, false
	}
	return ctx, true
}

// Reset clears every issued mfa_token, user config and oob code AND turns enforcement off.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = make(map[string]Context)
	s.users = make(map[string]UserConfig)
	s.oob = make(map[string]oobEntry)
	s.required.Store(false)
}

func (s *Store) sweepLocked() {
	now := s.now()
	for tok, ctx := range s.tokens {
		if now.After(ctx.expiresAt) {
			delete(s.tokens, tok)
		}
	}
	for code, e := range s.oob {
		if now.After(e.expiresAt) {
			delete(s.oob, code)
		}
	}
}
