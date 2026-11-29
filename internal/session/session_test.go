package session

import (
	"fmt"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore_RememberAndProfile(t *testing.T) {
	s := NewStore()
	_, ok := s.Profile("alice")
	assert.False(t, ok)

	s.RememberProfile("alice", map[string]any{"name": "Alice"}, 0)
	got, ok := s.Profile("alice")
	assert.True(t, ok)
	assert.Equal(t, map[string]any{"name": "Alice"}, got)
}

func TestStore_ProfileIsCopy(t *testing.T) {
	s := NewStore()
	in := map[string]any{"name": "Alice"}
	s.RememberProfile("alice", in, 0)
	in["name"] = "mutated-input"
	got, _ := s.Profile("alice")
	assert.Equal(t, "Alice", got["name"])
	got["name"] = "mutated-output"
	again, _ := s.Profile("alice")
	assert.Equal(t, "Alice", again["name"])
}

func TestStore_LastWriteWins(t *testing.T) {
	s := NewStore()
	s.RememberProfile("alice", map[string]any{"name": "One"}, 0)
	s.RememberProfile("alice", map[string]any{"name": "Two"}, 0)
	got, _ := s.Profile("alice")
	assert.Equal(t, "Two", got["name"])
}

func TestStore_Clear(t *testing.T) {
	s := NewStore()
	s.RememberProfile("alice", map[string]any{"name": "Alice"}, 0)
	s.Clear()
	_, ok := s.Profile("alice")
	assert.False(t, ok)
}

func TestStore_EvictsOldestWhenFull(t *testing.T) {
	s := NewStore()
	for i := 0; i <= MaxEntries; i++ {
		s.RememberProfile(fmt.Sprintf("u%d", i), map[string]any{"i": i}, 0)
	}
	_, ok := s.Profile("u0")
	assert.False(t, ok, "oldest evicted")
	_, ok = s.Profile("u1")
	assert.True(t, ok)
	_, ok = s.Profile(fmt.Sprintf("u%d", MaxEntries))
	assert.True(t, ok)

	// Rewriting an existing subject must not evict anyone.
	s.RememberProfile("u1", map[string]any{"i": -1}, 0)
	_, ok = s.Profile("u2")
	assert.True(t, ok)
}

func TestStore_Concurrent(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				sub := fmt.Sprintf("u%d", (i+j)%10)
				s.RememberProfile(sub, map[string]any{"j": j}, 0)
				s.Profile(sub)
			}
		}()
	}
	wg.Wait()
}

func TestStore_RefreshConcurrent(t *testing.T) {
	s := NewStore()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 200 {
				tok := fmt.Sprintf("t%d", (i+j)%5)
				s.RememberRefresh(tok, Grant{Subject: "u", Profile: map[string]any{"j": j}})
				if g, ok := s.Refresh(tok); ok {
					g.Profile["mutated"] = true
				}
			}
		}()
	}
	wg.Wait()
}

func TestStore_RefreshRoundTripAndCopy(t *testing.T) {
	s := NewStore()
	_, ok := s.Refresh("tok")
	assert.False(t, ok)

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	g := Grant{Subject: "alice", ClientID: "demo", Audience: "api", Scope: "openid", Realm: "db", AuthTime: at,
		Profile: map[string]any{"name": "Alice"}}
	s.RememberRefresh("tok", g)
	g.Profile["name"] = "mutated-input"

	got, ok := s.Refresh("tok")
	assert.True(t, ok)
	assert.Equal(t, "alice", got.Subject)
	assert.Equal(t, at, got.AuthTime)
	assert.Equal(t, "Alice", got.Profile["name"])

	got.Profile["name"] = "mutated-output"
	again, _ := s.Refresh("tok")
	assert.Equal(t, "Alice", again.Profile["name"])
}

func TestStore_ClearForgetsRefreshGrants(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("tok", Grant{Subject: "alice"})
	s.Clear()
	_, ok := s.Refresh("tok")
	assert.False(t, ok)
}

func TestStore_RefreshEvictsOldestAtCap(t *testing.T) {
	s := NewStore()
	for i := 0; i < MaxEntries+1; i++ {
		s.RememberRefresh(fmt.Sprintf("t%d", i), Grant{Subject: "u"})
	}
	_, ok := s.Refresh("t0")
	assert.False(t, ok)
	_, ok = s.Refresh("t1")
	assert.True(t, ok)
	_, ok = s.Refresh(fmt.Sprintf("t%d", MaxEntries))
	assert.True(t, ok)
}

func TestStore_ProfilesAndRefreshGrantsHaveSeparateCaps(t *testing.T) {
	s := NewStore()
	for i := 0; i < MaxEntries; i++ {
		s.RememberProfile(fmt.Sprintf("p%d", i), map[string]any{"i": i}, 0)
	}
	for i := 0; i < MaxEntries; i++ {
		s.RememberRefresh(fmt.Sprintf("t%d", i), Grant{Subject: "u"})
	}
	_, ok := s.Profile("p0")
	assert.True(t, ok)
	_, ok = s.Refresh("t0")
	assert.True(t, ok)
}

func TestStore_AccessRememberAndClear(t *testing.T) {
	s := NewStore()
	exp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.RememberAccess("a1", Access{Subject: "u", ClientID: "c", Scope: "openid", ExpiresAt: exp})
	got, ok := s.Access("a1")
	assert.True(t, ok)
	assert.Equal(t, Access{Subject: "u", ClientID: "c", Scope: "openid", ExpiresAt: exp}, got)

	s.Clear()
	_, ok = s.Access("a1")
	assert.False(t, ok)

	for i := 0; i < MaxEntries+1; i++ {
		s.RememberAccess(fmt.Sprintf("t%d", i), Access{Subject: "u"})
	}
	_, ok = s.Access("t0")
	assert.False(t, ok)
	_, ok = s.Access("t1")
	assert.True(t, ok)
}

func TestLoginStartLookupEnd(t *testing.T) {
	s := NewStore()
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	id := s.StartLogin("auth0|a", t0, 0)
	assert.Len(t, id, 43)

	l, ok := s.Login(id)
	assert.True(t, ok)
	assert.Equal(t, "auth0|a", l.Subject)
	assert.True(t, t0.Equal(l.AuthTime))

	s.EndLogin(id)
	_, ok = s.Login(id)
	assert.False(t, ok)
	s.EndLogin("unknown")
}

func TestLoginIDsUnique(t *testing.T) {
	s := NewStore()
	assert.NotEqual(t, s.StartLogin("a", time.Now(), 0), s.StartLogin("a", time.Now(), 0))
}

func TestLoginClear(t *testing.T) {
	s := NewStore()
	id := s.StartLogin("a", time.Now(), 0)
	s.Clear()
	_, ok := s.Login(id)
	assert.False(t, ok)
}

func TestLoginEvictsOldest(t *testing.T) {
	s := NewStore()
	first := s.StartLogin("first", time.Now(), 0)
	var last string
	for i := 0; i < MaxEntries; i++ {
		last = s.StartLogin("u", time.Now(), 0)
	}
	_, ok := s.Login(first)
	assert.False(t, ok)
	_, ok = s.Login(last)
	assert.True(t, ok)
}

func TestRedeemRefresh_Unknown(t *testing.T) {
	s := NewStore()
	_, res := s.RedeemRefresh("nope", "demo")
	assert.Equal(t, RedeemUnknown, res)
}

func TestRedeemRefresh_FirstUseOK_SecondUseReusedRevokesChain(t *testing.T) {
	s := NewStore()
	g := Grant{Subject: "alice", ClientID: "demo"}
	s.RememberRefresh("t1", g)
	s.RotateRefresh("t1", "t2", g)

	got, res := s.RedeemRefresh("t1", "demo")
	assert.Equal(t, RedeemOK, res)
	assert.Equal(t, "alice", got.Subject)
	_, res = s.RedeemRefresh("t1", "demo")
	assert.Equal(t, RedeemReused, res)
	_, res = s.RedeemRefresh("t2", "demo")
	assert.Equal(t, RedeemUnknown, res)
}

func TestRedeemRefresh_ClientMismatchDoesNotBurn(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("t1", Grant{Subject: "alice", ClientID: "demo"})

	got, res := s.RedeemRefresh("t1", "other")
	assert.Equal(t, RedeemClientMismatch, res)
	assert.Equal(t, "demo", got.ClientID)
	_, res = s.RedeemRefresh("t1", "demo")
	assert.Equal(t, RedeemOK, res)
}

func TestRedeemRefresh_EmptyClientNeverMismatches(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("t1", Grant{ClientID: "demo"})
	s.RememberRefresh("t2", Grant{})
	_, res := s.RedeemRefresh("t1", "")
	assert.Equal(t, RedeemOK, res)
	_, res = s.RedeemRefresh("t2", "x")
	assert.Equal(t, RedeemOK, res)
}

func TestRotateRefresh_AfterRevokeStoresNothing(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("t1", Grant{Subject: "alice"})
	s.RevokeRefreshChain("t1")
	s.RotateRefresh("t1", "t2", Grant{Subject: "alice"})
	_, ok := s.Refresh("t2")
	assert.False(t, ok)
}

func TestRevokeRefreshChain_FromAnyMember(t *testing.T) {
	s := NewStore()
	g := Grant{Subject: "alice", ClientID: "demo"}
	s.RememberRefresh("t1", g)
	s.RotateRefresh("t1", "t2", g)
	s.RotateRefresh("t2", "t3", g)
	s.RememberRefresh("u1", g)

	s.RevokeRefreshChain("t2")
	for _, tok := range []string{"t1", "t2", "t3"} {
		_, res := s.RedeemRefresh(tok, "demo")
		assert.Equal(t, RedeemUnknown, res, tok)
	}
	_, res := s.RedeemRefresh("u1", "demo")
	assert.Equal(t, RedeemOK, res)
	s.RevokeRefreshChain("missing")
}

func TestRedeemRefresh_Concurrent(t *testing.T) {
	s := NewStore()
	s.RememberRefresh("t1", Grant{ClientID: "demo"})
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[RedeemResult]int{}
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, res := s.RedeemRefresh("t1", "demo")
			mu.Lock()
			counts[res]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, counts[RedeemOK])
	assert.Equal(t, 49, counts[RedeemReused]+counts[RedeemUnknown])
}

func TestRefreshChain_EvictionAndRevoke(t *testing.T) {
	s := NewStore()
	g := Grant{Subject: "u", ClientID: "demo"}
	s.RememberRefresh("head", g)
	s.RotateRefresh("head", "next", g)
	for i := 0; i < MaxEntries-1; i++ {
		s.RememberRefresh(fmt.Sprintf("f%d", i), g)
	}
	_, res := s.RedeemRefresh("head", "demo")
	assert.Equal(t, RedeemUnknown, res)
	_, ok := s.Refresh("next")
	assert.True(t, ok)

	s.RevokeRefreshChain("next")
	_, ok = s.Refresh("next")
	assert.False(t, ok)
	assert.LessOrEqual(t, len(s.refreshOrder), MaxEntries)
	assert.Equal(t, len(s.refresh), len(s.refreshOrder))
}

func TestClear_ForgetsChains(t *testing.T) {
	s := NewStore()
	g := Grant{ClientID: "demo"}
	s.RememberRefresh("t1", g)
	s.RotateRefresh("t1", "t2", g)
	s.Clear()
	for _, tok := range []string{"t1", "t2"} {
		_, res := s.RedeemRefresh(tok, "demo")
		assert.Equal(t, RedeemUnknown, res, tok)
	}
}

func TestPendingLogins(t *testing.T) {
	s := NewStore()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	exp := now.Add(10 * time.Minute)
	in := url.Values{"client_id": {"app"}}
	id := s.StartPending(in, exp)
	in["client_id"][0] = "in-mutated"

	got, ok := s.Pending(id, now)
	assert.True(t, ok)
	got["client_id"][0] = "x"
	got.Set("client_id", "mutated")
	again, ok := s.Pending(id, now)
	assert.True(t, ok)
	assert.Equal(t, "app", again.Get("client_id"))

	_, ok = s.Pending(id, exp)
	assert.False(t, ok)

	taken, ok := s.TakePending(id, now)
	assert.True(t, ok)
	assert.Equal(t, "app", taken.Get("client_id"))
	_, ok = s.TakePending(id, now)
	assert.False(t, ok)

	id = s.StartPending(url.Values{"a": {"b"}}, exp)
	s.Clear()
	_, ok = s.Pending(id, now)
	assert.False(t, ok)
}

func TestPendingLogins_EvictsOldestAtMaxEntries(t *testing.T) {
	s := NewStore()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	exp := now.Add(time.Hour)
	first := s.StartPending(url.Values{"n": {"0"}}, exp)
	second := s.StartPending(url.Values{"n": {"1"}}, exp)
	for i := 2; i < MaxEntries; i++ {
		s.StartPending(url.Values{}, exp)
	}
	_, ok := s.Pending(first, now)
	assert.True(t, ok)

	s.StartPending(url.Values{}, exp)
	_, ok = s.Pending(first, now)
	assert.False(t, ok)
	_, ok = s.Pending(second, now)
	assert.True(t, ok)
}

func TestForgetSubject(t *testing.T) {
	s := NewStore()
	now := time.Now()
	for _, sub := range []string{"auth0|x", "auth0|y"} {
		s.RememberProfile(sub, map[string]any{"sub": sub}, 1)
		s.RememberRefresh("rt-"+sub, Grant{Subject: sub, Gen: 1})
		s.RememberAccess("at-"+sub, Access{Subject: sub, ExpiresAt: now.Add(time.Hour), Gen: 1})
	}
	lx, ly := s.StartLogin("auth0|x", now, 1), s.StartLogin("auth0|y", now, 1)
	// The same id created again: generation 2 must outlive forgetting generation 1.
	s.RememberRefresh("rt-new", Grant{Subject: "auth0|x", Gen: 2})
	s.RememberAccess("at-new", Access{Subject: "auth0|x", ExpiresAt: now.Add(time.Hour), Gen: 2})
	lnew := s.StartLogin("auth0|x", now, 2)

	s.ForgetSubject("auth0|x", 1)

	_, ok := s.Profile("auth0|x")
	assert.False(t, ok)
	_, ok = s.Login(lx)
	assert.False(t, ok)
	_, ok = s.Refresh("rt-auth0|x")
	assert.False(t, ok)
	_, ok = s.Access("at-auth0|x")
	assert.False(t, ok)

	_, ok = s.Profile("auth0|y")
	assert.True(t, ok)
	_, ok = s.Login(ly)
	assert.True(t, ok)
	_, ok = s.Refresh("rt-auth0|y")
	assert.True(t, ok)
	_, ok = s.Access("at-auth0|y")
	assert.True(t, ok)

	_, ok = s.Login(lnew)
	assert.True(t, ok, "newer generation kept")
	_, ok = s.Refresh("rt-new")
	assert.True(t, ok, "newer generation kept")
	_, ok = s.Access("at-new")
	assert.True(t, ok, "newer generation kept")
}

// A profile remembered for a user created again outlives forgetting the
// older generation, with its eviction order entry, and goes with its own.
func TestForgetSubject_KeepsNewerProfile(t *testing.T) {
	s := NewStore()
	s.RememberProfile("auth0|x", map[string]any{"name": "new"}, 2)

	s.RememberProfile("auth0|x", map[string]any{"name": "old"}, 1) // A late write for the old user.
	s.ForgetSubject("auth0|x", 1)
	p, ok := s.Profile("auth0|x")
	require.True(t, ok, "newer generation kept")
	assert.Equal(t, "new", p["name"])
	assert.Equal(t, []string{"auth0|x"}, s.order)

	s.ForgetSubject("auth0|x", 2)
	_, ok = s.Profile("auth0|x")
	assert.False(t, ok)
	assert.Empty(t, s.order)
}
