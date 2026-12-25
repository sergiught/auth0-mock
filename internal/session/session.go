// Package session keeps the in-memory state that ties a logged-in user to
// the tokens the mock has issued, so later requests (/userinfo) can see the
// same user the id_token described.
package session

import (
	"crypto/rand"
	"encoding/base64"
	"maps"
	"net/url"
	"slices"
	"sync"
	"time"
)

// MaxEntries bounds how many user profiles, and separately how many
// refresh grants, opaque access tokens and login sessions, the store keeps; the oldest
// inserted entry of a kind is evicted when a new one arrives at the limit.
const MaxEntries = 10000

// Store is a mutex-guarded session registry.
type Store struct {
	mu       sync.Mutex
	profiles map[string]profileEntry
	order    []string // Subjects in insertion order, oldest first.

	refresh      map[string]refreshEntry // Refresh tokens with their chain and used flag.
	refreshOrder []string                // Refresh tokens in insertion order, oldest first.

	access      map[string]Access
	accessOrder []string // Opaque access tokens in insertion order, oldest first.

	logins     map[string]Login
	loginOrder []string // Login ids in insertion order, oldest first.

	resets     map[string]PasswordReset
	resetOrder []string // Reset link ids in insertion order, oldest first.

	pending      map[string]pendingLogin
	pendingOrder []string                // Pending login ids in insertion order, oldest first.
	devices      map[string]*deviceEntry // Device entries by device code.
	userCodes    map[string]string       // Canonical user code to device code.
	deviceSteps  map[string]string       // Step id to device code.
	deviceOrder  []string                // Device codes in insertion order, oldest first.
}

// profileEntry is a remembered profile with the generation of the subject's
// stored user it was remembered for, or 0 (see Grant.Gen).
type profileEntry struct {
	claims map[string]any
	gen    uint64
}

// pendingLogin is an /authorize query waiting for the login page to be filled
// in, or a device login waiting for MFA.
type pendingLogin struct {
	query   url.Values
	expires time.Time

	step     string       // The /activate step of a device login, or empty.
	user     *PendingUser // Nil while the password is still needed.
	attempt  uint64       // Goes up when the user is set or dropped.
	progress PendingProgress
	passedAt time.Time // See PendingState.PassedAt.
}

// Login is a mock login session: who signed in and when, kept server-side
// behind the auth0 cookie so a later prompt=none request can answer for them.
type Login struct {
	Subject  string
	AuthTime time.Time
	Gen      uint64 // Generation of the subject's stored user, or 0 (see Grant.Gen).
	// Stored marks a login that a stored Management API user passed.
	Stored bool
	// Name is the login as typed, or empty when nothing was typed.
	Name string
	// Connection is the external connection the user came through, or empty.
	Connection string
}

// Email is the typed email of an external login, or empty.
func (l Login) Email() string {
	if l.Connection == "" {
		return ""
	}
	return l.Name
}

// Access is what the mock remembers about an opaque access token, issued when
// there is no audience to mint a JWT for, so /userinfo can resolve it.
type Access struct {
	Subject, ClientID, Scope, Issuer string
	ExpiresAt                        time.Time
	Gen                              uint64 // See Grant.Gen.
}

// Grant is what the mock remembers about a refresh token it issued, so the
// refresh_token grant can return the same user.
type Grant struct {
	Subject, ClientID, Audience, Scope, Realm string
	OrgID, OrgName                            string
	AuthTime                                  time.Time
	Profile                                   map[string]any
	// Gen is the generation of the subject's Management API user when the
	// grant was issued, or 0 for a subject never stored. The grant is valid
	// only while that user exists with the same generation.
	Gen uint64
	// Stored marks a grant of a login that a stored Management API user passed.
	Stored bool
	// ExpiresAt is when the refresh token ends, or zero for never. The tokens
	// refreshed from it keep it.
	ExpiresAt time.Time
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{profiles: map[string]profileEntry{}, refresh: map[string]refreshEntry{}, access: map[string]Access{}, logins: map[string]Login{}, resets: map[string]PasswordReset{}, pending: map[string]pendingLogin{}, devices: map[string]*deviceEntry{}, userCodes: map[string]string{}, deviceSteps: map[string]string{}}
}

// RememberProfile stores a copy of profile for subject, remembered at
// generation gen of its stored user (0 when not stored); last write wins,
// except that a late write for an older stored generation never replaces the
// profile of the user created again since.
func (s *Store) RememberProfile(subject string, profile map[string]any, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, exists := s.profiles[subject]
	if exists && gen != 0 && gen < p.gen {
		return
	}
	if !exists {
		if len(s.order) >= MaxEntries {
			delete(s.profiles, s.order[0])
			s.order = s.order[1:]
		}
		s.order = append(s.order, subject)
	}
	s.profiles[subject] = profileEntry{claims: maps.Clone(profile), gen: gen}
}

// Profile returns a copy of the profile last remembered for subject.
func (s *Store) Profile(subject string) (map[string]any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.profiles[subject]
	if !ok {
		return nil, false
	}
	return maps.Clone(p.claims), true
}

// forgetProfileLocked drops subject's profile and its order entry when they
// were remembered at generation gen or before. Caller must hold s.mu.
func (s *Store) forgetProfileLocked(subject string, gen uint64) {
	if p, ok := s.profiles[subject]; ok && p.gen <= gen {
		delete(s.profiles, subject)
		s.order = slices.DeleteFunc(s.order, func(x string) bool { return x == subject })
	}
}

// ForgetSubject drops the profile, login sessions, device authorizations,
// password reset links, refresh tokens and opaque access tokens of subject
// remembered or issued at generation gen or before. Newer ones belong to a user
// created again with the same id, and stay.
func (s *Store) ForgetSubject(subject string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetProfileLocked(subject, gen)
	for id, l := range s.logins {
		if l.Subject == subject && l.Gen <= gen {
			delete(s.logins, id)
		}
	}
	s.loginOrder = slices.DeleteFunc(s.loginOrder, func(id string) bool { _, ok := s.logins[id]; return !ok })
	for tok, e := range s.refresh {
		if e.grant.Subject == subject && e.grant.Gen <= gen {
			delete(s.refresh, tok)
		}
	}
	s.refreshOrder = slices.DeleteFunc(s.refreshOrder, func(tok string) bool { _, ok := s.refresh[tok]; return !ok })
	for tok, a := range s.access {
		if a.Subject == subject && a.Gen <= gen {
			delete(s.access, tok)
		}
	}
	s.accessOrder = slices.DeleteFunc(s.accessOrder, func(tok string) bool { _, ok := s.access[tok]; return !ok })
	if subject != "" {
		s.dropResetsLocked(func(r PasswordReset) bool { return r.UserID == subject && r.Gen <= gen })
		for code, e := range s.devices {
			if e.dev.Subject == subject && e.dev.Gen <= gen {
				s.removeDevice(code)
			}
		}
	}
}

// Clear forgets everything.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = map[string]profileEntry{}
	s.order = nil
	s.refresh = map[string]refreshEntry{}
	s.refreshOrder = nil
	s.access = map[string]Access{}
	s.accessOrder = nil
	s.logins = map[string]Login{}
	s.loginOrder = nil
	s.resets = map[string]PasswordReset{}
	s.resetOrder = nil
	s.pending = map[string]pendingLogin{}
	s.pendingOrder = nil
	s.devices = map[string]*deviceEntry{}
	s.userCodes = map[string]string{}
	s.deviceSteps = map[string]string{}
	s.deviceOrder = nil
}

// refreshEntry is a stored refresh token: its grant, the chain it belongs to
// (the first token issued by a login) and whether strict mode has redeemed it.
type refreshEntry struct {
	grant Grant
	chain string
	used  bool
}

// RedeemResult is the outcome of RedeemRefresh.
type RedeemResult int

// Outcomes of RedeemRefresh.
const (
	RedeemOK             RedeemResult = iota
	RedeemUnknown                     // Never issued, evicted, or its chain was revoked.
	RedeemClientMismatch              // Grant returned so the caller can name the issuing client; nothing changes.
	RedeemReused                      // Token was already used; its chain is now revoked.
)

// storeRefresh inserts e under token, evicting the oldest token at the cap.
// The caller holds s.mu.
func (s *Store) storeRefresh(token string, e refreshEntry) {
	if _, exists := s.refresh[token]; !exists {
		if len(s.refreshOrder) >= MaxEntries {
			delete(s.refresh, s.refreshOrder[0])
			s.refreshOrder = s.refreshOrder[1:]
		}
		s.refreshOrder = append(s.refreshOrder, token)
	}
	e.grant.Profile = maps.Clone(e.grant.Profile)
	s.refresh[token] = e
}

// revokeChain deletes every token of chain. The caller holds s.mu.
func (s *Store) revokeChain(chain string) {
	for tok, e := range s.refresh {
		if e.chain == chain {
			delete(s.refresh, tok)
		}
	}
	s.refreshOrder = slices.DeleteFunc(s.refreshOrder, func(tok string) bool {
		_, ok := s.refresh[tok]
		return !ok
	})
}

// RememberRefresh stores a copy of g under the refresh token, starting a new
// chain. It is bounded by MaxEntries like profiles, evicting the oldest token
// first.
func (s *Store) RememberRefresh(token string, g Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storeRefresh(token, refreshEntry{grant: g, chain: token})
}

// Refresh returns a copy of the grant remembered for the refresh token, used
// or not.
func (s *Store) Refresh(token string) (Grant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.refresh[token]
	if !ok {
		return Grant{}, false
	}
	g := e.grant
	g.Profile = maps.Clone(g.Profile)
	return g, true
}

// RedeemRefresh atomically judges a strict refresh. Order: unknown,
// client mismatch (only when clientID and the stored client are both
// non-empty), already used (revokes the chain), else marks the token used.
func (s *Store) RedeemRefresh(token, clientID string) (Grant, RedeemResult) {
	return s.judgeRefresh(token, clientID, true)
}

// CheckRefresh runs the checks of RedeemRefresh, with their side effect of
// revoking the chain of a reused token, but leaves a valid token unused. A
// caller that must refuse a valid token without burning it checks first, then
// refuses, and only then redeems.
func (s *Store) CheckRefresh(token, clientID string) (Grant, RedeemResult) {
	return s.judgeRefresh(token, clientID, false)
}

func (s *Store) judgeRefresh(token, clientID string, consume bool) (Grant, RedeemResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.refresh[token]
	if !ok {
		return Grant{}, RedeemUnknown
	}
	g := e.grant
	g.Profile = maps.Clone(g.Profile)
	if clientID != "" && g.ClientID != "" && clientID != g.ClientID {
		return g, RedeemClientMismatch
	}
	if e.used {
		s.revokeChain(e.chain)
		return g, RedeemReused
	}
	if consume {
		e.used = true
		s.refresh[token] = e
	}
	return g, RedeemOK
}

// RotateRefresh stores token as the next member of old's chain. When old is
// no longer stored (evicted or revoked) it stores nothing.
func (s *Store) RotateRefresh(old, token string, g Grant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.refresh[old]
	if !ok {
		return
	}
	s.storeRefresh(token, refreshEntry{grant: g, chain: prev.chain})
}

// RevokeRefreshChain deletes every token in token's chain. Unknown tokens are ignored.
func (s *Store) RevokeRefreshChain(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.refresh[token]; ok {
		s.revokeChain(e.chain)
	}
}

// RememberAccess stores a under the opaque access token. It is bounded by
// MaxEntries like refresh grants, evicting the oldest token first.
func (s *Store) RememberAccess(token string, a Access) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.access[token]; !exists {
		if len(s.accessOrder) >= MaxEntries {
			delete(s.access, s.accessOrder[0])
			s.accessOrder = s.accessOrder[1:]
		}
		s.accessOrder = append(s.accessOrder, token)
	}
	s.access[token] = a
}

// Access returns the record remembered for the opaque access token.
func (s *Store) Access(token string) (Access, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.access[token]
	return a, ok
}

// StartLogin records a login session for subject and returns its random id.
// It is bounded by MaxEntries like the other maps, evicting the oldest first.
func (s *Store) StartLogin(subject string, authTime time.Time, gen uint64) string {
	return s.StartLoginFor(Login{Subject: subject, AuthTime: authTime, Gen: gen})
}

// StartLoginFor is StartLogin for all that l holds.
func (s *Store) StartLoginFor(l Login) string {
	// The system random source does not fail on supported platforms.
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.loginOrder) >= MaxEntries {
		delete(s.logins, s.loginOrder[0])
		s.loginOrder = s.loginOrder[1:]
	}
	s.loginOrder = append(s.loginOrder, id)
	s.logins[id] = l
	return id
}

// Login returns the login session with the given id.
func (s *Store) Login(id string) (Login, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.logins[id]
	return l, ok
}

// EndLogin forgets the login session with the given id; unknown ids are ignored.
func (s *Store) EndLogin(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endLoginLocked(id)
}

// endLoginLocked is EndLogin for a caller that holds s.mu.
func (s *Store) endLoginLocked(id string) {
	if _, ok := s.logins[id]; !ok {
		return
	}
	delete(s.logins, id)
	if i := slices.Index(s.loginOrder, id); i >= 0 {
		s.loginOrder = slices.Delete(s.loginOrder, i, i+1)
	}
}

// StartPending stores a copy of an /authorize query that is waiting for the
// login page and returns its random id. It is bounded by MaxEntries like the
// other maps, evicting oldest first.
func (s *Store) StartPending(q url.Values, expires time.Time) string {
	return s.insertPending(pendingLogin{query: cloneValues(q), expires: expires})
}

// insertPending stores p under a new random id and returns it, evicting the
// oldest pending login at MaxEntries.
func (s *Store) insertPending(p pendingLogin) string {
	id := randomID()

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pendingOrder) >= MaxEntries {
		delete(s.pending, s.pendingOrder[0])
		s.pendingOrder = s.pendingOrder[1:]
	}
	s.pendingOrder = append(s.pendingOrder, id)
	s.pending[id] = p
	return id
}

// Pending returns a copy of the query stored under id, leaving it in place.
// It reports false when the id is unknown, expired at now or a device login.
func (s *Store) Pending(id string, now time.Time) (url.Values, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingLocked(id, now, false)
}

// TakePending is Pending that also deletes the entry on success.
func (s *Store) TakePending(id string, now time.Time) (url.Values, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingLocked(id, now, true)
}

// pendingLocked looks up the query of id; the caller holds s.mu.
func (s *Store) pendingLocked(id string, now time.Time, take bool) (url.Values, bool) {
	p, ok := s.livePendingLocked(id, now)
	if !ok || p.step != "" {
		return nil, false
	}
	if take {
		s.removePendingLocked(id)
	}
	return cloneValues(p.query), true
}

// livePendingLocked returns the unexpired entry of id; the caller holds s.mu.
// A step-up whose login session has ended is first put back at the password, on
// a new attempt.
func (s *Store) livePendingLocked(id string, now time.Time) (pendingLogin, bool) {
	p, ok := s.pending[id]
	if !ok || !now.Before(p.expires) {
		return pendingLogin{}, false
	}
	if p.user != nil && p.user.Session != "" {
		if _, ok := s.logins[p.user.Session]; !ok {
			p.backToPassword()
			s.pending[id] = p
		}
	}
	return p, true
}

// removePendingLocked deletes the entry of id; the caller holds s.mu.
func (s *Store) removePendingLocked(id string) {
	delete(s.pending, id)
	s.pendingOrder = slices.DeleteFunc(s.pendingOrder, func(x string) bool { return x == id })
}

// cloneValues deep-copies q so callers cannot change the stored slices.
func cloneValues(q url.Values) url.Values {
	c := make(url.Values, len(q))
	for k, v := range q {
		c[k] = slices.Clone(v)
	}
	return c
}
