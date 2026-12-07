package traffic

import (
	"context"
	"sync"

	"github.com/sergiught/auth0-mock/internal/matches"
)

type slotKey struct{}

// slot carries the Management API verdict from the handlers back to the
// recording middleware.
type slot struct {
	mu            sync.Mutex
	outcome       string
	expectationID string
	nearMisses    []matches.NearMiss
}

func withSlot(ctx context.Context) (context.Context, *slot) {
	s := &slot{}

	return context.WithValue(ctx, slotKey{}, s), s
}

// MarkOutcome records how the mock resolved a Management API call. It is a
// no-op when ctx carries no traffic slot.
func MarkOutcome(ctx context.Context, outcome, expectationID string, nearMisses []matches.NearMiss) {
	if s, ok := ctx.Value(slotKey{}).(*slot); ok {
		s.mu.Lock()
		s.outcome, s.expectationID, s.nearMisses = outcome, expectationID, nearMisses
		s.mu.Unlock()
	}
}

func (s *slot) get() (outcome, expectationID string, nearMisses []matches.NearMiss) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.outcome, s.expectationID, s.nearMisses
}
