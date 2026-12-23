package session

import (
	"errors"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mfaUser(subject string) PendingUser {
	return PendingUser{Subject: subject, Login: subject + "@example.com", Logins: []string{"other-" + subject}, Stored: true, Gen: 3}
}

// accepted is the refused of FinishPending for a login that stands.
func accepted() bool { return false }

func pendingState(t *testing.T, s *Store, id string, now time.Time) PendingState {
	t.Helper()
	st, ok := s.PendingState(id, now)
	require.True(t, ok)
	return st
}

func TestPendingMFA_UserAndProgress(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPending(url.Values{"client_id": {"c"}}, now.Add(10*time.Minute))

	st := pendingState(t, s, id, now)
	assert.Equal(t, url.Values{"client_id": {"c"}}, st.Query)
	assert.Empty(t, st.DeviceStep)
	assert.Nil(t, st.User)
	assert.Zero(t, st.Attempt)

	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
	st = pendingState(t, s, id, now)
	require.NotNil(t, st.User)
	assert.Equal(t, mfaUser("u1"), *st.User)
	assert.Equal(t, uint64(1), st.Attempt)

	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))
	assert.Equal(t, PendingProgress{LastPage: "x"}, pendingState(t, s, id, now).Progress)

	require.True(t, s.SetPendingUser(id, mfaUser("u2"), now))
	st = pendingState(t, s, id, now)
	assert.Equal(t, uint64(2), st.Attempt)
	assert.Empty(t, st.Progress)

	// The query is still served to the login page.
	q, ok := s.Pending(id, now)
	require.True(t, ok)
	assert.Equal(t, "c", q.Get("client_id"))
}

// A choice made while another request finished the setup must not replace the
// only page left.
func TestPendingMFA_LastPageStays(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPending(url.Values{}, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{Method: "sms"}, now))
	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))

	assert.False(t, s.SetPendingProgress(id, 1, PendingProgress{Method: "otp"}, now))
	assert.Equal(t, PendingProgress{LastPage: "x"}, pendingState(t, s, id, now).Progress)
	assert.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "y"}, now))

	// A new password starts over.
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
	assert.True(t, s.SetPendingProgress(id, 2, PendingProgress{Method: "otp"}, now))
}

func TestPendingMFA_OldAttemptCannotFinish(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPending(url.Values{}, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
	require.True(t, s.SetPendingUser(id, mfaUser("u2"), now))

	assert.False(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))
	_, ok := s.FinishPending(id, 1, now, func() bool {
		t.Error("refused ran for an old attempt")
		return false
	})
	assert.False(t, ok)
	assert.Empty(t, pendingState(t, s, id, now).Progress)

	st, ok := s.FinishPending(id, 2, now, accepted)
	require.True(t, ok)
	require.NotNil(t, st.User)
	assert.Equal(t, mfaUser("u2"), *st.User)
	_, ok = s.FinishPending(id, 2, now, accepted)
	assert.False(t, ok)
	_, ok = s.PendingState(id, now)
	assert.False(t, ok)
}

func TestPendingMFA_FinishOnce(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPending(url.Values{}, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))

	var won atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, ok := s.FinishPending(id, 1, now, accepted); ok {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), won.Load())
}

func TestPendingMFA_Commit(t *testing.T) {
	now := time.Unix(1000, 0)
	failed := errors.New("not saved")
	sms := PendingProgress{Method: "sms", Phone: "1"}
	for name, tc := range map[string]struct {
		attempt  uint64
		progress PendingProgress // As the caller read it.
		at       time.Time
		lastPage string
		saveErr  error

		saved, kept bool
		wantErr     error
	}{
		"last page":      {attempt: 2, progress: sms, at: now, lastPage: "x", saved: true, kept: true},
		"finished":       {attempt: 2, progress: sms, at: now, saved: true},
		"save failed":    {attempt: 2, progress: sms, at: now, saveErr: failed, saved: true, kept: true, wantErr: failed},
		"old attempt":    {attempt: 1, progress: sms, at: now, kept: true, wantErr: ErrNoPending},
		"expired":        {attempt: 2, progress: sms, at: now.Add(time.Minute), kept: true, wantErr: ErrNoPending},
		"another method": {attempt: 2, progress: PendingProgress{Method: "otp"}, at: now, kept: true, wantErr: ErrProgressChanged},
		"another phone":  {attempt: 2, progress: PendingProgress{Method: "sms", Phone: "2"}, at: now, kept: true, wantErr: ErrProgressChanged},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			id := s.StartPending(url.Values{"client_id": {"c"}}, now.Add(time.Minute))
			require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
			require.True(t, s.SetPendingUser(id, mfaUser("u2"), now))
			require.True(t, s.SetPendingProgress(id, 2, sms, now))
			before := pendingState(t, s, id, now)

			saved := false
			seen := PendingState{Attempt: tc.attempt, Progress: tc.progress}
			done, err := s.CommitPending(id, seen, tc.at, func() (string, error) {
				saved = true
				// Nothing else can change or end the login meanwhile.
				assert.False(t, s.mu.TryLock())
				return tc.lastPage, tc.saveErr
			})
			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.saved, saved)

			want := before
			if tc.wantErr == nil {
				want.Progress = PendingProgress{LastPage: tc.lastPage}
				want.PassedAt = tc.at
				assert.Equal(t, want, done)
			} else {
				assert.Empty(t, done)
			}
			st, ok := s.PendingState(id, now)
			require.Equal(t, tc.kept, ok)
			if tc.kept {
				assert.Equal(t, want, st)
			}
		})
	}
}

// PassedAt is set once, by whatever first records that MFA was passed.
func TestPendingMFA_PassedAt(t *testing.T) {
	now := time.Unix(1000, 0)
	later := now.Add(3 * time.Minute)
	saved := func() (string, error) { return "x", nil }
	for name, pass := range map[string]func(t *testing.T, s *Store, id string, st PendingState){
		"last page": func(t *testing.T, s *Store, id string, st PendingState) {
			t.Helper()
			require.True(t, s.SetPendingProgress(id, st.Attempt, PendingProgress{LastPage: "x"}, now))
		},
		"commit": func(t *testing.T, s *Store, id string, st PendingState) {
			t.Helper()
			done, err := s.CommitPending(id, st, now, saved)
			require.NoError(t, err)
			assert.Equal(t, now, done.PassedAt)
		},
	} {
		for kind, start := range map[string]func(t *testing.T, s *Store) string{
			"app": func(_ *testing.T, s *Store) string {
				id := s.StartPending(url.Values{}, now.Add(10*time.Minute))
				s.SetPendingUser(id, mfaUser("u1"), now)
				return id
			},
			"device": func(t *testing.T, s *Store) string {
				t.Helper()
				dev := s.StartDevice(Device{Status: DevicePending, Expires: now.Add(time.Hour)})
				step, ok := s.SetDeviceStep(dev.DeviceCode, "", time.Time{}, 0, now)
				require.True(t, ok)
				return s.StartDeviceLogin(step, mfaUser("u1"), now.Add(10*time.Minute))
			},
		} {
			t.Run(name+" "+kind, func(t *testing.T) {
				s := NewStore()
				id := start(t, s)
				st := pendingState(t, s, id, now)
				assert.Zero(t, st.PassedAt)

				pass(t, s, id, st)
				assert.Equal(t, now, pendingState(t, s, id, later).PassedAt)
				require.True(t, s.SetPendingProgress(id, st.Attempt, PendingProgress{LastPage: "y"}, later))
				assert.Equal(t, now, pendingState(t, s, id, later).PassedAt)
				done, ok := s.FinishPending(id, st.Attempt, later, accepted)
				require.True(t, ok)
				assert.Equal(t, now, done.PassedAt)
			})
		}
	}
}

func TestPendingMFA_PassedAtOnFinish(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartPending(url.Values{}, now.Add(10*time.Minute))
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))
	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{Method: "sms"}, now))
	_, err := s.CommitPending(id, pendingState(t, s, id, now), now, func() (string, error) { return "", errors.New("not saved") })
	require.Error(t, err)
	assert.Zero(t, pendingState(t, s, id, now).PassedAt)

	done, ok := s.FinishPending(id, 1, now.Add(time.Minute), accepted)
	require.True(t, ok)
	assert.Equal(t, now.Add(time.Minute), done.PassedAt)
}

func TestPendingMFA_PassedAtCleared(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, again := range map[string]func(s *Store, id, sid string){
		"another password": func(s *Store, id, _ string) { s.SetPendingUser(id, mfaUser("u2"), now) },
		"session ended":    func(s *Store, _, sid string) { s.EndLogin(sid) },
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			u := mfaUser("u1")
			u.Session = s.StartLogin("u1", now, 3)
			id := s.StartPending(url.Values{}, now.Add(time.Minute))
			require.True(t, s.SetPendingUser(id, u, now))
			require.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))

			again(s, id, u.Session)
			assert.Zero(t, pendingState(t, s, id, now).PassedAt)
		})
	}
}

// A step-up is only as good as the session it started from.
func TestPendingMFA_SessionEnded(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	sid := s.StartLogin("u1", now, 3)
	u := mfaUser("u1")
	u.Session = sid
	id := s.StartPending(url.Values{"client_id": {"c"}}, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, u, now))
	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{Method: "sms"}, now))

	before := pendingState(t, s, id, now)
	require.NotNil(t, before.User)
	assert.Equal(t, u, *before.User)
	assert.Equal(t, uint64(1), before.Attempt)
	assert.Equal(t, PendingProgress{Method: "sms"}, before.Progress)

	s.EndLogin(sid)
	st := pendingState(t, s, id, now)
	assert.Nil(t, st.User)
	assert.Empty(t, st.Progress)
	assert.Equal(t, uint64(2), st.Attempt)
	assert.Equal(t, before.Query, st.Query)

	assert.False(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))
	_, ok := s.FinishPending(id, 1, now, accepted)
	assert.False(t, ok)
	_, err := s.CommitPending(id, before, now, func() (string, error) {
		t.Error("save ran")
		return "", nil
	})
	require.ErrorIs(t, err, ErrNoPending)
	assert.Equal(t, uint64(2), pendingState(t, s, id, now).Attempt)

	// The next password starts a login of its own.
	require.True(t, s.SetPendingUser(id, mfaUser("u2"), now))
	done, ok := s.FinishPending(id, 3, now, accepted)
	require.True(t, ok)
	assert.Equal(t, mfaUser("u2"), *done.User)
}

func TestPendingMFA_NoSessionToEnd(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	sid := s.StartLogin("u1", now, 3)
	id := s.StartPending(url.Values{}, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, mfaUser("u1"), now))

	s.EndLogin(sid)
	st := pendingState(t, s, id, now)
	require.NotNil(t, st.User)
	assert.Equal(t, uint64(1), st.Attempt)
}

func TestPendingMFA_DeviceLogin(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	id := s.StartDeviceLogin("step-1", mfaUser("u1"), now.Add(time.Minute))

	st := pendingState(t, s, id, now)
	assert.Equal(t, "step-1", st.DeviceStep)
	assert.Empty(t, st.Query)
	require.NotNil(t, st.User)
	assert.Equal(t, mfaUser("u1"), *st.User)
	assert.Equal(t, uint64(1), st.Attempt)

	_, ok := s.Pending(id, now)
	assert.False(t, ok)
	_, ok = s.TakePending(id, now)
	assert.False(t, ok)
	assert.False(t, s.SetPendingUser(id, mfaUser("u2"), now))
	assert.Equal(t, st, pendingState(t, s, id, now))

	require.True(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, now))
	done, ok := s.FinishPending(id, 1, now, accepted)
	require.True(t, ok)
	assert.Equal(t, "step-1", done.DeviceStep)
	assert.Equal(t, "x", done.Progress.LastPage)
}

func TestPendingMFA_ExpiryAndClear(t *testing.T) {
	now := time.Unix(1000, 0)
	exp := now.Add(time.Minute)
	for name, tc := range map[string]struct {
		clear bool
		at    time.Time
	}{
		"expired": {at: exp},
		"cleared": {clear: true, at: now},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			authorize := s.StartPending(url.Values{}, exp)
			require.True(t, s.SetPendingUser(authorize, mfaUser("u1"), now))
			device := s.StartDeviceLogin("step-1", mfaUser("u1"), exp)
			if tc.clear {
				s.Clear()
			}
			for _, id := range []string{authorize, device} {
				_, ok := s.PendingState(id, tc.at)
				assert.False(t, ok)
				_, ok = s.Pending(id, tc.at)
				assert.False(t, ok)
				_, ok = s.TakePending(id, tc.at)
				assert.False(t, ok)
				assert.False(t, s.SetPendingUser(id, mfaUser("u2"), tc.at))
				assert.False(t, s.SetPendingProgress(id, 1, PendingProgress{LastPage: "x"}, tc.at))
				_, ok = s.FinishPending(id, 1, tc.at, accepted)
				assert.False(t, ok)
			}
		})
	}
}

func TestPendingMFA_Copies(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	q := url.Values{"a": {"b"}}
	u := mfaUser("u1")
	id := s.StartPending(q, now.Add(time.Minute))
	require.True(t, s.SetPendingUser(id, u, now))
	du := mfaUser("u1")
	device := s.StartDeviceLogin("step-1", du, now.Add(time.Minute))

	q["a"][0] = "changed"
	u.Logins[0] = "changed"
	du.Logins[0] = "changed"
	st := pendingState(t, s, id, now)
	st.Query["a"][0] = "changed"
	st.User.Logins[0] = "changed"
	st.User.Subject = "changed"

	st = pendingState(t, s, id, now)
	assert.Equal(t, url.Values{"a": {"b"}}, st.Query)
	assert.Equal(t, mfaUser("u1"), *st.User)
	assert.Equal(t, mfaUser("u1"), *pendingState(t, s, device, now).User)
}

func TestPendingMFA_BoundedWithDeviceLogins(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	exp := now.Add(time.Hour)
	first := s.StartPending(url.Values{}, exp)
	for range MaxEntries - 1 {
		s.StartDeviceLogin("step", mfaUser("u1"), exp)
	}
	_, ok := s.Pending(first, now)
	assert.True(t, ok)
	s.StartDeviceLogin("step", mfaUser("u1"), exp)
	_, ok = s.Pending(first, now)
	assert.False(t, ok)
}

func TestPendingMFA_CommitDeviceStep(t *testing.T) {
	now := time.Unix(1000, 0)
	for name, end := range map[string]func(t *testing.T, s *Store, deviceCode, step string){
		"live": nil,
		"used up": func(t *testing.T, s *Store, _, step string) {
			t.Helper()
			_, ok := s.TakeDeviceStep(step, now)
			require.True(t, ok)
		},
		"replaced": func(t *testing.T, s *Store, deviceCode, _ string) {
			t.Helper()
			_, ok := s.SetDeviceStep(deviceCode, "", time.Time{}, 0, now)
			require.True(t, ok)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			dev := s.StartDevice(Device{ClientID: "app", Expires: now.Add(time.Minute)})
			step, ok := s.SetDeviceStep(dev.DeviceCode, "", time.Time{}, 0, now)
			require.True(t, ok)
			id := s.StartDeviceLogin(step, mfaUser("u1"), now.Add(time.Minute))
			if end != nil {
				end(t, s, dev.DeviceCode, step)
			}

			saved := false
			_, err := s.CommitPending(id, PendingState{Attempt: 1}, now, func() (string, error) {
				saved = true
				return "", nil
			})
			_, kept := s.PendingState(id, now)
			if end == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrNoDeviceStep)
			}
			assert.Equal(t, end == nil, saved)
			assert.Equal(t, end != nil, kept)
		})
	}
}

func TestPendingMFA_FinishEndsStepUpSession(t *testing.T) {
	now := time.Unix(1000, 0)
	finish := func(t *testing.T, s *Store, id string) {
		t.Helper()
		_, ok := s.FinishPending(id, 1, now, accepted)
		require.True(t, ok)
	}
	refuse := func(t *testing.T, s *Store, id string) {
		t.Helper()
		calls := 0
		_, ok := s.FinishPending(id, 1, now, func() bool { calls++; return true })
		require.True(t, ok)
		assert.Equal(t, 1, calls)
		_, ok = s.PendingState(id, now)
		assert.False(t, ok)
	}
	commit := func(lastPage string, saveErr error) func(*testing.T, *Store, string) {
		return func(t *testing.T, s *Store, id string) {
			t.Helper()
			_, err := s.CommitPending(id, pendingState(t, s, id, now), now, func() (string, error) {
				return lastPage, saveErr
			})
			require.ErrorIs(t, err, saveErr)
		}
	}
	for name, tc := range map[string]struct {
		end    func(*testing.T, *Store, string)
		stepUp bool
		ends   bool
	}{
		"finish":                  {end: finish, stepUp: true, ends: true},
		"finish refused":          {end: refuse, stepUp: true},
		"commit":                  {end: commit("", nil), stepUp: true, ends: true},
		"commit with a last page": {end: commit("x", nil), stepUp: true},
		"commit not saved":        {end: commit("", assert.AnError), stepUp: true},
		"finish, no step-up":      {end: finish},
		"commit, no step-up":      {end: commit("", nil)},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewStore()
			sid := s.StartLogin("u1", now, 3)
			u := mfaUser("u1")
			if tc.stepUp {
				u.Session = sid
			}
			start := func() string {
				id := s.StartPending(url.Values{}, now.Add(time.Minute))
				require.True(t, s.SetPendingUser(id, u, now))
				return id
			}
			id, other := start(), start()

			tc.end(t, s, id)

			_, live := s.Login(sid)
			assert.Equal(t, !tc.ends, live)
			assert.Equal(t, tc.ends, pendingState(t, s, other, now).User == nil)
		})
	}
}

func TestPendingMFA_FinishWithoutAUser(t *testing.T) {
	s := NewStore()
	now := time.Unix(1000, 0)
	sid := s.StartLogin("u1", now, 3)
	id := s.StartPending(url.Values{}, now.Add(time.Minute))

	_, ok := s.FinishPending(id, 0, now, accepted)

	require.True(t, ok)
	_, live := s.Login(sid)
	assert.True(t, live)
}
