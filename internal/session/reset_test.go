package session

import (
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetStatus(s *Store, id string, now time.Time) ResetStatus {
	_, st := s.PasswordReset(id, now)
	return st
}

func TestPasswordReset(t *testing.T) {
	now := time.Unix(1000, 0)
	link := func(userID, email string) PasswordReset {
		return PasswordReset{Email: email, UserID: userID, Gen: 3, VerifyEmail: true, Login: "p", ExpiresAt: now.Add(time.Minute)}
	}

	t.Run("found and taken once", func(t *testing.T) {
		s := NewStore()
		want := link("u1", "a@x.com")
		id := s.StartPasswordReset(want)
		for _, f := range []func(string, time.Time) (PasswordReset, ResetStatus){s.PasswordReset, s.PasswordReset, s.TakePasswordReset} {
			got, st := f(id, now)
			assert.Equal(t, ResetFound, st)
			assert.Equal(t, want, got)
		}
		got, st := s.TakePasswordReset(id, now)
		assert.Equal(t, ResetUnknown, st)
		assert.Zero(t, got)
	})

	t.Run("expired", func(t *testing.T) {
		s := NewStore()
		id := s.StartPasswordReset(link("u1", "a@x.com"))
		at := now.Add(time.Minute)
		assert.Equal(t, ResetFound, resetStatus(s, id, at.Add(-time.Nanosecond)))
		_, st := s.TakePasswordReset(id, at)
		assert.Equal(t, ResetExpired, st)
		assert.Equal(t, ResetExpired, resetStatus(s, id, at))
	})

	t.Run("unknown", func(t *testing.T) {
		assert.Equal(t, ResetUnknown, resetStatus(NewStore(), "nope", now))
	})

	t.Run("replacing", func(t *testing.T) {
		stale := link("u1", "a@x.com")
		stale.Gen--
		tests := []struct {
			name         string
			older, newer PasswordReset
			want         ResetStatus // Of the older link.
		}{
			{"same user", link("u1", "a@x.com"), link("u1", "b@x.com"), ResetUnknown},
			{"same email without a user", link("", "a@x.com"), link("", "A@x.com"), ResetUnknown},
			{"user stored again", stale, link("u1", "a@x.com"), ResetUnknown},
			{"late link of a deleted user", link("u1", "a@x.com"), stale, ResetFound},
			{"two users", link("u1", "a@x.com"), link("u2", "a@x.com"), ResetFound},
			{"two emails without a user", link("", "a@x.com"), link("", "b@x.com"), ResetFound},
			{"user then no user", link("u1", "a@x.com"), link("", "a@x.com"), ResetFound},
			{"no user then user", link("", "a@x.com"), link("u1", "a@x.com"), ResetFound},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				s := NewStore()
				older := s.StartPasswordReset(tc.older)
				newer := s.StartPasswordReset(tc.newer)
				assert.Equal(t, tc.want, resetStatus(s, older, now))
				assert.Equal(t, ResetFound, resetStatus(s, newer, now))
			})
		}
	})

	t.Run("forget and clear", func(t *testing.T) {
		s := NewStore()
		u1 := s.StartPasswordReset(link("u1", "a@x.com"))
		u2 := s.StartPasswordReset(link("u2", "b@x.com"))
		anon := s.StartPasswordReset(PasswordReset{Email: "c@x.com", ExpiresAt: now.Add(time.Minute)})

		s.ForgetSubject("u1", 2)
		assert.Equal(t, ResetFound, resetStatus(s, u1, now), "a newer generation stays")
		s.ForgetSubject("", 3)
		assert.Equal(t, ResetFound, resetStatus(s, anon, now))
		s.ForgetSubject("u1", 3)
		assert.Equal(t, ResetUnknown, resetStatus(s, u1, now))
		assert.Equal(t, ResetFound, resetStatus(s, u2, now))

		s.Clear()
		assert.Equal(t, ResetUnknown, resetStatus(s, u2, now))
		assert.Equal(t, ResetUnknown, resetStatus(s, anon, now))
	})

	t.Run("bounded", func(t *testing.T) {
		s := NewStore()
		// Filled directly: starting a link scans the others, so MaxEntries
		// starts take seconds under -race.
		ids := make([]string, 0, MaxEntries+1)
		for i := range MaxEntries {
			id := strconv.Itoa(i)
			s.resets[id] = link(id, "a@x.com")
			s.resetOrder = append(s.resetOrder, id)
			ids = append(ids, id)
		}
		ids = append(ids, s.StartPasswordReset(link("last", "a@x.com")))
		assert.Equal(t, ResetUnknown, resetStatus(s, ids[0], now))
		assert.Equal(t, ResetFound, resetStatus(s, ids[1], now))
		assert.Equal(t, ResetFound, resetStatus(s, ids[MaxEntries], now))
	})
}

func TestTakePasswordReset_Once(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPasswordReset(PasswordReset{Email: "a@x.com", ExpiresAt: now.Add(time.Minute)})

	var found atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, st := s.TakePasswordReset(id, now); st == ResetFound {
				found.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), found.Load())
}

func TestEndLogins(t *testing.T) {
	now := time.Unix(1000, 0)
	expires := now.Add(time.Minute)

	tests := []struct {
		name    string
		subject string
		gen     uint64
		ended   bool
	}{
		{"of the subject", "u1", 3, true},
		{"of an older generation", "u1", 2, true},
		{"of another subject", "u2", 3, false},
		{"of a newer generation", "u1", 4, false},
	}
	for _, tc := range tests {
		t.Run("session "+tc.name, func(t *testing.T) {
			s := NewStore()
			id := s.StartLogin(tc.subject, now, tc.gen)
			s.EndLogins("u1", 3)
			_, ok := s.Login(id)
			assert.Equal(t, !tc.ended, ok)
			assert.Len(t, s.loginOrder, len(s.logins))
		})
	}

	t.Run("tokens and profile stay", func(t *testing.T) {
		s := NewStore()
		s.RememberRefresh("r", Grant{Subject: "u1", Gen: 3})
		s.RememberAccess("a", Access{Subject: "u1", Gen: 3})
		s.RememberProfile("u1", map[string]any{"sub": "u1"}, 3)
		s.EndLogins("u1", 3)
		_, ok := s.Refresh("r")
		assert.True(t, ok)
		_, ok = s.Access("a")
		assert.True(t, ok)
		_, ok = s.Profile("u1")
		assert.True(t, ok)
	})

	t.Run("pending login goes back to the password", func(t *testing.T) {
		s := NewStore()
		id := s.StartPending(url.Values{"client_id": {"c"}}, expires)
		require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
		require.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))
		other := s.StartPending(url.Values{}, expires)
		require.True(t, s.SetPendingUser(other, mfaUser("u2"), now))
		kept := pendingState(t, s, other, now)
		newer := s.StartPending(url.Values{}, expires)
		user := mfaUser("u1")
		user.Gen = 4
		require.True(t, s.SetPendingUser(newer, user, now))
		keptNewer := pendingState(t, s, newer, now)

		s.EndLogins("u1", 3)

		st := pendingState(t, s, id, now)
		assert.Nil(t, st.User)
		assert.Zero(t, st.Progress)
		assert.Zero(t, st.PassedAt)
		assert.Equal(t, uint64(2), st.Attempt)
		assert.Equal(t, "c", st.Query.Get("client_id"))
		_, ok := s.FinishPending(id, 1, now, accepted)
		assert.False(t, ok)
		assert.Equal(t, kept, pendingState(t, s, other, now))
		assert.Equal(t, keptNewer, pendingState(t, s, newer, now))
	})

	t.Run("device login is dropped", func(t *testing.T) {
		s := NewStore()
		id := s.StartDeviceLogin("step", mfaUser("u1"), expires)
		s.EndLogins("u1", 3)
		_, ok := s.PendingState(id, now)
		assert.False(t, ok)
		assert.Empty(t, s.pendingOrder)
	})

	t.Run("empty subject", func(t *testing.T) {
		s := NewStore()
		session := s.StartLogin("", now, 0)
		id := s.StartDeviceLogin("step", PendingUser{}, expires)
		s.EndLogins("", 3)
		_, ok := s.Login(session)
		assert.True(t, ok)
		_, ok = s.PendingState(id, now)
		assert.True(t, ok)
	})
}
