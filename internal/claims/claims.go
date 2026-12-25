// Package claims owns the custom JWT claims of one store set: claims for every
// access token, claims for every ID token, and each user's own claims.
//
// Tests use PUT /admin0/claims (and friends) to shape the claim payload at
// runtime without restarting the service.
package claims

import (
	"maps"
	"sync"
)

// Store holds the active custom claims. Safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	claims  map[string]any // For every access token.
	idToken map[string]any // For every ID token.
	users   map[string]UserClaims
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{claims: make(map[string]any), idToken: make(map[string]any), users: make(map[string]UserClaims)}
}

// Set replaces the claims of every access token.
func (s *Store) Set(claims map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]any, len(claims))
	maps.Copy(cp, claims)
	s.claims = cp
}

// Get returns a snapshot of the claims of every access token.
func (s *Store) Get() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]any, len(s.claims))
	maps.Copy(cp, s.claims)
	return cp
}

// Clear removes the claims of every access token. ID token and user claims stay.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims = make(map[string]any)
}

// Reset removes all claims: access token, ID token and user claims.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claims = make(map[string]any)
	s.idToken = make(map[string]any)
	s.users = make(map[string]UserClaims)
}

// MergeAccessToken writes the claims of every access token into dst, then u's
// own. Stored claims overwrite any existing key in dst, letting tests override
// e.g. gty or azp if they want.
func (s *Store) MergeAccessToken(dst map[string]any, u User) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	maps.Copy(dst, s.claims)
	maps.Copy(dst, s.lookupLocked(u).AccessToken)
}
