package mgmtstore

import (
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"strings"
)

// LoginUser is what an Authentication API login needs of a stored user.
type LoginUser struct {
	UserID string
	// Profile holds the claims the user supplies: email, email_verified,
	// name, nickname, picture and updated_at, only those present.
	Profile     map[string]any
	HasPassword bool
	Blocked     bool
}

var loginProfileKeys = []string{"email", "email_verified", "name", "nickname", "picture", "updated_at"}

// FindLoginUser finds the stored user on connection whose email, or else
// username, equals login, ignoring case and surrounding space. An email match
// wins over a username match. A nil store finds nothing.
func (s *Store) FindLoginUser(connection, login string) (LoginUser, bool) {
	login = strings.TrimSpace(login)
	if s == nil || login == "" {
		return LoginUser{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil {
		return LoginUser{}, false
	}
	for _, field := range []string{"email", "username"} {
		for _, id := range c.order {
			o := c.objs[id]
			if connectionScope(o) != connection {
				continue
			}
			if v, _ := o[field].(string); strings.EqualFold(strings.TrimSpace(v), login) {
				return s.loginUser(id, o), true
			}
		}
	}
	return LoginUser{}, false
}

// LoginUserByID returns the login view of the stored user userID. A nil store
// or an unknown id finds nothing.
func (s *Store) LoginUserByID(userID string) (LoginUser, bool) {
	if s == nil {
		return LoginUser{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil || c.objs[userID] == nil {
		return LoginUser{}, false
	}
	return s.loginUser(userID, c.objs[userID]), true
}

// loginUser builds the login view of o. The caller holds s.mu.
func (s *Store) loginUser(id string, o Object) LoginUser {
	u := LoginUser{UserID: id, Profile: map[string]any{}}
	for _, k := range loginProfileKeys {
		if v, ok := o[k]; ok {
			u.Profile[k] = deepCopy(v)
		}
	}
	_, u.HasPassword = s.secrets[id]
	u.Blocked, _ = o["blocked"].(bool)
	return u
}

// CheckPassword reports whether password is the one stored for userID. A user
// with no stored password never matches. A nil store never matches.
func (s *Store) CheckPassword(userID, password string) bool {
	if s == nil {
		return false
	}
	stored, ok := s.password(userID)
	return ok && subtle.ConstantTimeCompare([]byte(stored), []byte(password)) == 1
}

// RecordLogin counts a login of userID: it adds one to logins_count, sets
// last_login to the clock and, when ip is not empty, last_ip to ip.
func (s *Store) RecordLogin(userID, ip string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil || c.objs[userID] == nil {
		return
	}
	o := c.objs[userID]
	n := 0
	switch v := o["logins_count"].(type) {
	case json.Number:
		n, _ = strconv.Atoi(v.String())
	case float64:
		n = int(v)
	case int:
		n = v
	}
	o["logins_count"] = json.Number(strconv.Itoa(n + 1))
	o["last_login"] = s.stamp()
	if ip != "" {
		o["last_ip"] = ip
	}
}

// EffectivePermissions returns the permission names userID holds, directly and
// through roles, on audience (any when empty). A non-empty orgID adds the
// organization's roles of the user; the caller checks membership. A nil store
// returns none.
func (s *Store) EffectivePermissions(userID, audience, orgID string) []string {
	if s == nil {
		return nil
	}
	return s.effectivePermissions(userID, audience, orgID)
}

// StillActive reports whether userID is a stored user and, if so, whether it
// is blocked. A nil store has no users.
func (s *Store) StillActive(userID string) (exists, blocked bool) {
	if s == nil {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil || c.objs[userID] == nil {
		return false, false
	}
	blocked, _ = c.objs[userID]["blocked"].(bool)
	return true, blocked
}
