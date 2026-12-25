package claims

import (
	"maps"
	"slices"
	"strings"
)

// UserClaims are the custom claims of one user.
type UserClaims struct {
	IDToken     map[string]any `json:"id_token,omitempty"`
	AccessToken map[string]any `json:"access_token,omitempty"`
}

// User names the user a token is for. The zero value names nobody.
type User struct {
	Subject string
	// Logins are the user's email and phone number.
	Logins []string
}

func (c UserClaims) clone() UserClaims {
	return UserClaims{IDToken: maps.Clone(c.IDToken), AccessToken: maps.Clone(c.AccessToken)}
}

// SetIDToken replaces the claims of every ID token.
func (s *Store) SetIDToken(claims map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]any, len(claims))
	maps.Copy(cp, claims)
	s.idToken = cp
}

// IDToken returns a snapshot of the claims of every ID token.
func (s *Store) IDToken() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]any, len(s.idToken))
	maps.Copy(cp, s.idToken)
	return cp
}

// ClearIDToken removes the claims of every ID token.
func (s *Store) ClearIDToken() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idToken = make(map[string]any)
}

// SetUser replaces the claims of user.
func (s *Store) SetUser(user string, c UserClaims) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[user] = c.clone()
}

// GetUser returns a copy of the claims stored for user.
func (s *Store) GetUser(user string) (UserClaims, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.users[user]
	return c.clone(), ok
}

// DeleteUser removes the claims of user and reports whether there were any.
func (s *Store) DeleteUser(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.users[user]
	delete(s.users, user)
	return ok
}

// Users returns a copy of every user's claims.
func (s *Store) Users() map[string]UserClaims {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]UserClaims, len(s.users))
	for user, c := range s.users {
		out[user] = c.clone()
	}
	return out
}

// MergeIDToken writes the claims of every ID token into dst, then u's own.
// Stored claims overwrite any existing key in dst.
func (s *Store) MergeIDToken(dst map[string]any, u User) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	maps.Copy(dst, s.idToken)
	maps.Copy(dst, s.lookupLocked(u).IDToken)
}

// lookupLocked finds u's claims by Subject, then by each of Logins ignoring
// case and surrounding space. The caller holds s.mu.
func (s *Store) lookupLocked(u User) UserClaims {
	if u.Subject != "" {
		if c, ok := s.users[u.Subject]; ok {
			return c
		}
	}
	// Machine tokens have no logins, so skip the sort.
	if len(u.Logins) == 0 {
		return UserClaims{}
	}
	keys := slices.Sorted(maps.Keys(s.users))
	for _, login := range u.Logins {
		login = strings.TrimSpace(login)
		if login == "" {
			continue
		}
		for _, key := range keys {
			if strings.EqualFold(strings.TrimSpace(key), login) {
				return s.users[key]
			}
		}
	}
	return UserClaims{}
}
