package session

import (
	"slices"
	"strings"
	"time"
)

// PasswordReset is what a password reset link stands for.
type PasswordReset struct {
	Email       string
	UserID      string // The stored user, or empty.
	Gen         uint64 // See Grant.Gen.
	VerifyEmail bool   // Using the link also marks the email as verified.
	Login       string // The pending login the link was asked from, or empty.
	ExpiresAt   time.Time
}

// ResetStatus is what became of a password reset link.
type ResetStatus int

// Outcomes of PasswordReset and TakePasswordReset.
const (
	ResetUnknown ResetStatus = iota // Never issued, used or replaced.
	ResetExpired
	ResetFound
)

// StartPasswordReset stores r and returns the random id of its link. An older
// link of the same user is dropped: the same UserID or, without one, the same
// Email ignoring case. A link of a later generation stays, as r was asked for
// before that user was stored. It is bounded by MaxEntries like the other maps,
// evicting the oldest first.
func (s *Store) StartPasswordReset(r PasswordReset) string {
	id := randomID()

	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropResetsLocked(func(old PasswordReset) bool {
		if r.UserID != "" {
			return old.UserID == r.UserID && old.Gen <= r.Gen
		}
		return old.UserID == "" && strings.EqualFold(old.Email, r.Email)
	})
	if len(s.resetOrder) >= MaxEntries {
		delete(s.resets, s.resetOrder[0])
		s.resetOrder = s.resetOrder[1:]
	}
	s.resetOrder = append(s.resetOrder, id)
	s.resets[id] = r
	return id
}

// PasswordReset returns what the link id stands for, leaving it in place. The
// record is zero unless the status is ResetFound.
func (s *Store) PasswordReset(id string, now time.Time) (PasswordReset, ResetStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resetLocked(id, now)
}

// TakePasswordReset is PasswordReset that also deletes a found link, so it is
// used only once. An expired link stays, and keeps answering ResetExpired.
func (s *Store) TakePasswordReset(id string, now time.Time) (PasswordReset, ResetStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, status := s.resetLocked(id, now)
	if status == ResetFound {
		s.dropResetLocked(id)
	}
	return r, status
}

// resetLocked looks up the link id; the caller holds s.mu.
func (s *Store) resetLocked(id string, now time.Time) (PasswordReset, ResetStatus) {
	r, ok := s.resets[id]
	switch {
	case !ok:
		return PasswordReset{}, ResetUnknown
	case !now.Before(r.ExpiresAt):
		return PasswordReset{}, ResetExpired
	}
	return r, ResetFound
}

// dropResetLocked deletes the link id; the caller holds s.mu.
func (s *Store) dropResetLocked(id string) {
	delete(s.resets, id)
	s.resetOrder = slices.DeleteFunc(s.resetOrder, func(x string) bool { return x == id })
}

// dropResetsLocked deletes the links that match; the caller holds s.mu.
func (s *Store) dropResetsLocked(match func(PasswordReset) bool) {
	s.resetOrder = slices.DeleteFunc(s.resetOrder, func(id string) bool {
		if !match(s.resets[id]) {
			return false
		}
		delete(s.resets, id)
		return true
	})
}

// EndLogins ends the logins of subject made at generation gen or before: its
// login sessions are dropped, and its pending logins go back to the password,
// except a device login, which has no password page and is dropped. Tokens,
// profiles and devices stay. An empty subject does nothing.
func (s *Store) EndLogins(subject string, gen uint64) {
	if subject == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, l := range s.logins {
		if l.Subject == subject && l.Gen <= gen {
			delete(s.logins, id)
		}
	}
	s.loginOrder = slices.DeleteFunc(s.loginOrder, func(id string) bool { _, ok := s.logins[id]; return !ok })
	for id, p := range s.pending {
		if p.user == nil || p.user.Subject != subject || p.user.Gen > gen {
			continue
		}
		if p.step != "" {
			s.removePendingLocked(id)
			continue
		}
		p.backToPassword()
		s.pending[id] = p
	}
}
