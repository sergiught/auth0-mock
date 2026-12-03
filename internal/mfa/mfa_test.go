package mfa

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore_RequiredFlag(t *testing.T) {
	t.Parallel()
	s := NewStore()
	assert.False(t, s.IsRequired())

	s.SetRequired(true)
	assert.True(t, s.IsRequired())

	s.SetRequired(false)
	assert.False(t, s.IsRequired())
}

func TestStore_IssueConsume(t *testing.T) {
	t.Parallel()
	s := NewStore()
	tok := s.Issue(Context{ClientID: "abc", Audience: "api", Subject: "alice"})
	require.NotEmpty(t, tok)

	ctx, ok := s.Consume(tok)
	require.True(t, ok)
	assert.Equal(t, "alice", ctx.Subject)

	// Single-use: second consume misses.
	_, ok = s.Consume(tok)
	assert.False(t, ok)
}

func TestStore_ConsumeUnknown(t *testing.T) {
	t.Parallel()
	s := NewStore()
	_, ok := s.Consume("nope")
	assert.False(t, ok)
}

func TestStore_Expiry(t *testing.T) {
	t.Parallel()
	s := NewStore()
	s.ttl = 50 * time.Millisecond
	tok := s.Issue(Context{Subject: "alice"})
	time.Sleep(80 * time.Millisecond)

	_, ok := s.Consume(tok)
	assert.False(t, ok, "expired tokens should be rejected")
}

func TestStore_Reset_ClearsTokensAndFlag(t *testing.T) {
	t.Parallel()
	s := NewStore()
	s.SetRequired(true)
	tok := s.Issue(Context{Subject: "alice"})

	s.Reset()
	assert.False(t, s.IsRequired())
	_, ok := s.Consume(tok)
	assert.False(t, ok)
}

func TestStore_ConcurrentAccess(t *testing.T) {
	t.Parallel()
	s := NewStore()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(2)
		go func() { defer wg.Done(); s.Issue(Context{Subject: "x"}) }()
		go func() { defer wg.Done(); s.SetRequired(!s.IsRequired()) }()
	}
	wg.Wait()
}

func TestStore_Consume_RespectsInjectedClock(t *testing.T) {
	t.Parallel()
	var now time.Time
	s := NewStore(WithNow(func() time.Time { return now }))

	now = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	tok := s.Issue(Context{ClientID: "demo", Audience: "x", Subject: "sub"})

	// Still within TTL.
	_, ok := s.Consume(tok)
	require.True(t, ok)

	// New token, fast-forward past TTL.
	tok2 := s.Issue(Context{ClientID: "demo"})
	now = now.Add(DefaultTokenTTL + time.Second)
	_, ok = s.Consume(tok2)
	assert.False(t, ok)
}

func TestStore_NewStore_NoOptions_UsesTimeNow(t *testing.T) {
	t.Parallel()
	s := NewStore()
	tok := s.Issue(Context{ClientID: "demo"})
	_, ok := s.Consume(tok)
	assert.True(t, ok)
}

func TestStore_PeekDoesNotConsume(t *testing.T) {
	s := NewStore()
	tok := s.Issue(Context{ClientID: "demo"})
	_, ok := s.Peek(tok)
	require.True(t, ok)
	_, ok = s.Peek(tok)
	require.True(t, ok)
	_, ok = s.Consume(tok)
	require.True(t, ok)
	_, ok = s.Peek(tok)
	assert.False(t, ok)
}

func TestStore_PeekExpiredIsPermanent(t *testing.T) {
	t.Parallel()
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s := NewStore(WithNow(func() time.Time { return now }))
	tok := s.Issue(Context{ClientID: "demo"})

	now = now.Add(DefaultTokenTTL + time.Second)
	_, ok := s.Peek(tok)
	require.False(t, ok)

	// Rewinding the clock must not revive a token already rejected as expired.
	now = now.Add(-DefaultTokenTTL)
	_, ok = s.Peek(tok)
	assert.False(t, ok)
}

func TestStore_ForgetSubject(t *testing.T) {
	t.Parallel()
	s := NewStore()
	gone := s.Issue(Context{Subject: "auth0|gone", Gen: 1})
	kept := s.Issue(Context{Subject: "auth0|kept", Gen: 1})
	newer := s.Issue(Context{Subject: "auth0|gone", Gen: 2})
	s.ForgetSubject("auth0|gone", 1)
	_, ok := s.Consume(gone)
	assert.False(t, ok)
	_, ok = s.Consume(kept)
	assert.True(t, ok)
	_, ok = s.Consume(newer)
	assert.True(t, ok, "a user created again keeps its tokens")
}
