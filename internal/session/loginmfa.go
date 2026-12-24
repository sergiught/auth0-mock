package session

import (
	"errors"
	"net/url"
	"time"
)

// ErrNoPending means a pending login is unknown, expired or on another attempt.
var ErrNoPending = errors.New("no such pending login")

// ErrNoDeviceStep means the /activate step a pending login belongs to is used
// up, replaced or expired.
var ErrNoDeviceStep = errors.New("no such device step")

// ErrProgressChanged means another request changed the progress of a pending
// login.
var ErrProgressChanged = errors.New("progress of the pending login changed")

// PendingUser is who passed the password of a pending login that still needs MFA.
type PendingUser struct {
	Subject, Login string // The subject, and the login as typed.
	Stored         bool
	Gen            uint64 // See Grant.Gen.
	Connection     string // See Login.Connection.
	// The login session that stands in for the password in a step-up, or empty.
	Session string
}

// PendingProgress is how far a pending login got after its password.
type PendingProgress struct {
	LastPage string // The only page left once the code was accepted, or empty.
	Method   string // The button value of the kind being set up, or empty.
	Phone    string // The cleaned phone number typed during setup, or empty.
}

// PendingState is a copy of a pending login.
type PendingState struct {
	Query      url.Values   // The /authorize query; empty for a device login.
	DeviceStep string       // The /activate step this login belongs to, or empty.
	User       *PendingUser // Nil while the password is still needed.
	Attempt    uint64       // Goes up when the user is set or dropped.
	Progress   PendingProgress
	PassedAt   time.Time // When MFA was passed; zero before that.
}

// SetPendingUser records that u passed the password of the pending login id. It
// clears the progress and starts a new attempt, so a caller holding an older
// attempt number can no longer change or finish the login. It reports false
// when the id is unknown, expired at now or a device login.
func (s *Store) SetPendingUser(id string, u PendingUser, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.livePendingLocked(id, now)
	if !ok || p.step != "" {
		return false
	}
	p.user = cloneUser(&u)
	p.attempt++
	p.progress, p.passedAt = PendingProgress{}, time.Time{}
	s.pending[id] = p
	return true
}

// StartDeviceLogin stores a pending login for u, who already passed the
// password on /activate with the given step, and returns its random id. It is
// bounded together with the logins of StartPending.
func (s *Store) StartDeviceLogin(step string, u PendingUser, expires time.Time) string {
	return s.insertPending(pendingLogin{expires: expires, step: step, user: cloneUser(&u), attempt: 1})
}

// PendingState returns a copy of the pending login id, leaving it in place. It
// reports false when the id is unknown or expired at now.
func (s *Store) PendingState(id string, now time.Time) (PendingState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.livePendingLocked(id, now)
	if !ok {
		return PendingState{}, false
	}
	return p.state(), true
}

// SetPendingProgress records how far the given attempt of the pending login id
// got. It reports false, changing nothing, when the id is unknown or expired at
// now, attempt is not the current one, or pr has no LastPage while the login has
// one: the last page stays the only one left.
func (s *Store) SetPendingProgress(id string, attempt uint64, pr PendingProgress, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.livePendingLocked(id, now)
	if !ok || p.attempt != attempt || (p.progress.LastPage != "" && pr.LastPage == "") {
		return false
	}
	p.progress = pr
	if pr.LastPage != "" {
		p.pass(now)
	}
	s.pending[id] = p
	return true
}

// FinishPending is PendingState that also deletes the entry, so a login is
// finished only once. A step-up also ends the login session it started from,
// unless refused reports that the login is refused. It reports false, keeping
// the entry and not calling refused, when attempt is not the current one.
// The store is locked during refused, which must not use it.
func (s *Store) FinishPending(id string, attempt uint64, now time.Time, refused func() bool) (PendingState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.livePendingLocked(id, now)
	if !ok || p.attempt != attempt {
		return PendingState{}, false
	}
	p.pass(now)
	s.removePendingLocked(id)
	if !refused() {
		s.endLoginLocked(p.stepUpSession())
	}
	return p.state(), true
}

// CommitPending runs save for the pending login id, which the caller read as st,
// while nothing else can change or end that login. It then records the page save
// returned as the only one left or, without one, deletes the entry as
// FinishPending does, ending the session of a step-up, and returns the login as
// it is after that. When save fails the entry stays as it was and its error is
// returned. Save does not run when the login is on another attempt than st
// (ErrNoPending), its device step is gone (ErrNoDeviceStep) or its progress is
// not that of st (ErrProgressChanged).
// The store is locked during save, which must not use it.
func (s *Store) CommitPending(id string, st PendingState, now time.Time, save func() (lastPage string, err error)) (PendingState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.livePendingLocked(id, now)
	if !ok || p.attempt != st.Attempt {
		return PendingState{}, ErrNoPending
	}
	if p.step != "" {
		if _, ok := s.stepLocked(p.step, now, false); !ok {
			return PendingState{}, ErrNoDeviceStep
		}
	}
	if p.progress != st.Progress {
		return PendingState{}, ErrProgressChanged
	}
	lastPage, err := save()
	if err != nil {
		return PendingState{}, err
	}
	p.progress = PendingProgress{LastPage: lastPage}
	p.pass(now)
	if lastPage == "" {
		s.removePendingLocked(id)
		s.endLoginLocked(p.stepUpSession())
	} else {
		s.pending[id] = p
	}
	return p.state(), nil
}

// stepUpSession is the id of the login session p is a step-up of, or "".
func (p pendingLogin) stepUpSession() string {
	if p.user == nil {
		return ""
	}
	return p.user.Session
}

// backToPassword drops the user of p and all it passed, on a new attempt.
func (p *pendingLogin) backToPassword() {
	p.user, p.progress, p.passedAt = nil, PendingProgress{}, time.Time{}
	p.attempt++
}

// pass records that MFA was passed at now, unless it already was.
func (p *pendingLogin) pass(now time.Time) {
	if p.passedAt.IsZero() {
		p.passedAt = now
	}
}

// state returns a deep copy of p for callers.
func (p pendingLogin) state() PendingState {
	return PendingState{Query: cloneValues(p.query), DeviceStep: p.step, User: cloneUser(p.user), Attempt: p.attempt, Progress: p.progress, PassedAt: p.passedAt}
}

// cloneUser deep-copies u, which may be nil.
func cloneUser(u *PendingUser) *PendingUser {
	if u == nil {
		return nil
	}
	c := *u
	return &c
}
