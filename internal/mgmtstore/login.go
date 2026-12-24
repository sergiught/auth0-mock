package mgmtstore

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// LoginUser is what an Authentication API login needs of a stored user.
type LoginUser struct {
	UserID string
	// Profile holds the claims the user supplies: email, email_verified,
	// name, nickname, picture and updated_at, only those present.
	Profile map[string]any
	// Logins holds the names the user logs in with: email, then username,
	// trimmed, only those present.
	Logins      []string
	HasPassword bool
	Blocked     bool
	// Gen is the user's generation, read in the same critical section as the
	// rest of the snapshot. It is never 0.
	Gen uint64
}

var loginProfileKeys = []string{"email", "email_verified", "name", "nickname", "picture", "updated_at"}

// FindLoginUser finds the stored user on connection whose email, or else
// username, equals login, ignoring case and surrounding space. An email match
// wins over a username match. A nil store finds nothing.
func (s *Store) FindLoginUser(connection, login string) (LoginUser, bool) {
	if s == nil {
		return LoginUser{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findLoginUserLocked(connection, login)
}

// AuthenticateLogin finds the login user the way FindLoginUser does, except
// that it also refuses tombstoned (deleted) names. It checks the password
// against the user's stored one, all under one lock, so the snapshot returned
// (generation included) is of the very user whose password was checked. The
// result is true for passwordOK when the user has no password or the password
// matches. A name a deleted user held on the connection is reported found with
// a failed password and a zero snapshot, until a user with that name is stored
// again or the store is reset.
func (s *Store) AuthenticateLogin(connection, login, password string) (u LoginUser, found, passwordOK bool) {
	if s == nil {
		return LoginUser{}, false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, found = s.findLoginUserLocked(connection, login)
	if !found {
		return LoginUser{}, s.goneLoginLocked(connection, login), false
	}
	stored, has := s.secrets[u.UserID]
	return u, true, !has || subtle.ConstantTimeCompare([]byte(stored), []byte(password)) == 1
}

// goneLoginLocked reports whether login is a tombstoned name on connection,
// ignoring case and surrounding space as the live-user lookup does.
func (s *Store) goneLoginLocked(connection, login string) bool {
	login = strings.TrimSpace(login)
	for n := range s.goneLogins[connection] {
		if strings.EqualFold(n, login) {
			return true
		}
	}
	return false
}

// findLoginUserLocked is FindLoginUser with s.mu held.
func (s *Store) findLoginUserLocked(connection, login string) (LoginUser, bool) {
	login = strings.TrimSpace(login)
	if login == "" {
		return LoginUser{}, false
	}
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
	for _, k := range []string{"email", "username"} {
		if v, _ := o[k].(string); strings.TrimSpace(v) != "" {
			u.Logins = append(u.Logins, strings.TrimSpace(v))
		}
	}
	_, u.HasPassword = s.secrets[id]
	u.Blocked, _ = o["blocked"].(bool)
	u.Gen = s.gens[id]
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
// last_login to the clock and, when ip is not empty, last_ip to ip. It does
// nothing unless the user is stored at generation gen, so a login that passed
// for a user since deleted, or created again, changes nothing.
func (s *Store) RecordLogin(userID string, gen uint64, ip string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil || c.objs[userID] == nil || s.gens[userID] != gen {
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

// SetPassword stores password for userID, giving one to a user without, sets
// updated_at to the clock and, with verifyEmail, email_verified to true. It
// reports false, changing nothing, unless the user is stored at generation gen.
func (s *Store) SetPassword(userID string, gen uint64, password string, verifyEmail bool) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/users"]
	if c == nil || c.objs[userID] == nil || s.gens[userID] != gen {
		return false
	}
	s.secrets[userID] = password
	o := c.objs[userID]
	if verifyEmail {
		o["email_verified"] = true
	}
	o["updated_at"] = s.stamp()
	return true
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

// ErrUserExists is what SignupUser returns when the email or username is
// already taken on the connection.
var ErrUserExists = errors.New("mgmtstore: user exists")

// OwnsConnection reports whether the store has a database connection named
// name. A nil store owns none.
func (s *Store) OwnsConnection(name string) bool {
	if s == nil {
		return false
	}
	for _, c := range s.list("/connections") {
		if c["name"] == name && (c["strategy"] == nil || c["strategy"] == "auth0") {
			return true
		}
	}
	return false
}

// ConnectionByID returns the name and strategy of the stored connection id. A
// connection without a strategy is a database one. A nil store has none.
func (s *Store) ConnectionByID(id string) (name, strategy string, ok bool) {
	if s == nil {
		return "", "", false
	}
	for _, c := range s.list("/connections") {
		if c["id"] != id {
			continue
		}
		name, _ = c["name"].(string)
		strategy, _ = c["strategy"].(string)
		if strategy == "" {
			strategy = "auth0"
		}
		return name, strategy, true
	}
	return "", "", false
}

// IsLimit reports whether err says the users collection is full.
func IsLimit(err error) bool { return errors.Is(err, errLimit) }

// SignupUser creates a stored user from fields as POST /users would, with the
// same defaults, validation, write-only password and uniqueness rules. It returns
// the new user's id, ErrUserExists when the email or username is taken, or
// another error when the user is not valid.
func (s *Store) SignupUser(fields map[string]any) (string, error) {
	id, err := s.createUser(fields, nil)
	if errors.Is(err, errUnique) {
		return "", ErrUserExists
	}
	return id, err
}

// createUser is SignupUser with the store's own errors. Identities, when not
// nil, replace the default ones and are not validated: the user schema knows
// fewer providers than there are connection strategies.
func (s *Store) createUser(fields map[string]any, identities []any) (string, error) {
	if s == nil {
		return "", errors.New("no store")
	}
	t, ok := s.engine.lookup("/users")
	if !ok {
		return "", errors.New("users are not stored")
	}
	obj := fields
	if err := t.checkObject(obj); err != nil {
		return "", err
	}
	if identities != nil {
		obj["identities"] = identities
	}
	mt, _ := s.engine.mainTypeFor(t.route.Collection)
	fillID(obj, t.route.IDField, mt, t.response, createCtx{now: s.now(), store: s})
	var secret *string
	if pw, ok := mt.takeSecret(obj); ok {
		secret = &pw
	}
	if _, err := s.insert("/users", t.route.IDField, obj, stampFor(t.response), false, parentRef{}, mt.rules(), secret); err != nil {
		return "", err
	}
	id, _ := obj[t.route.IDField].(string)
	return id, nil
}

// Organization finds a stored organization by exact id, or else by name, ignoring case and surrounding space as the store's
// name uniqueness rule does. A nil store finds none.
func (s *Store) Organization(idOrName string) (id, name string, found bool) {
	idOrName = strings.TrimSpace(idOrName)
	if s == nil || idOrName == "" {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.colls["/organizations"]
	if c == nil {
		return "", "", false
	}
	// An exact id wins; anything else, an org_ name included, is a name.
	if o := c.objs[idOrName]; o != nil {
		name, _ = o["name"].(string)
		return idOrName, name, true
	}
	for oid, o := range c.objs {
		if n, _ := o["name"].(string); strings.EqualFold(n, idOrName) {
			return oid, n, true
		}
	}
	return "", "", false
}

// IsMember reports whether userID is a member of organization orgID. A nil
// store has no members.
func (s *Store) IsMember(orgID, userID string) bool {
	if s == nil {
		return false
	}
	return s.isMember(orgID, userID)
}
