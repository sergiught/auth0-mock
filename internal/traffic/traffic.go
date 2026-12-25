// Package traffic records every HTTP request the mock serves in a bounded
// in-memory ring so a web UI can show and stream it.
package traffic

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sergiught/auth0-mock/internal/matches"
)

// Kind says which part of the mock served a request.
type Kind string

const (
	// KindAuth is an Authentication API request.
	KindAuth Kind = "auth"
	// KindMgmt is a Management API request.
	KindMgmt Kind = "mgmt"
	// KindAdmin is an admin API request.
	KindAdmin Kind = "admin"
	// KindOther is any other request.
	KindOther Kind = "other"
)

// MaxBody is the most request or response body bytes kept per entry.
const MaxBody = 16 << 10

// subscriberBuffer is how many entries a subscriber may lag behind before
// the log drops it.
const subscriberBuffer = 64

// Entry is one recorded HTTP request and its response.
type Entry struct {
	Seq                   uint64                    `json:"seq"`
	Time                  time.Time                 `json:"time"`
	DurationMs            float64                   `json:"durationMs"`
	Namespace             string                    `json:"namespace"`
	Kind                  Kind                      `json:"kind"`
	Method                string                    `json:"method"`
	Path                  string                    `json:"path"`
	RawPath               string                    `json:"rawPath,omitempty"` // Escaped path, set only when it differs from path.
	Query                 url.Values                `json:"query,omitempty"`
	Status                int                       `json:"status"`
	Streaming             bool                      `json:"streaming,omitempty"`
	RequestHeaders        http.Header               `json:"requestHeaders"`
	RequestBody           json.RawMessage           `json:"requestBody,omitempty"`
	RequestBodyTruncated  bool                      `json:"requestBodyTruncated,omitempty"`
	ResponseHeaders       http.Header               `json:"responseHeaders"`
	ResponseBody          json.RawMessage           `json:"responseBody,omitempty"`
	ResponseBodyTruncated bool                      `json:"responseBodyTruncated,omitempty"`
	Outcome               string                    `json:"outcome,omitempty"` // Mgmt: matched, stored, no_match or rejected. Any kind: fault.
	ExpectationID         string                    `json:"expectationId,omitempty"`
	NearMisses            []matches.NearMiss        `json:"nearMisses,omitempty"`
	GrantType             string                    `json:"grantType,omitempty"`
	ClientID              string                    `json:"clientId,omitempty"`
	Error                 string                    `json:"error,omitempty"`
	ErrorDescription      string                    `json:"errorDescription,omitempty"`
	Label                 string                    `json:"label,omitempty"`
	TokenClaims           map[string]map[string]any `json:"tokenClaims,omitempty"` // Keys: request, accessToken, idToken.
}

type sub struct {
	ch chan Entry
}

// Log is a bounded, concurrency-safe ring of Entry values.
type Log struct {
	mu    sync.Mutex
	buf   []Entry // Fixed-size ring.
	start int
	n     int
	next  uint64
	subs  map[*sub]struct{}
	boot  string

	done      chan struct{}
	closeOnce sync.Once
}

// New returns a log keeping the newest size entries. A size <= 0 disables
// recording.
func New(size int) *Log {
	if size < 0 {
		size = 0
	}

	var b [4]byte
	_, _ = rand.Read(b[:])

	return &Log{buf: make([]Entry, size), subs: map[*sub]struct{}{}, boot: hex.EncodeToString(b[:]), done: make(chan struct{})}
}

// Close signals shutdown so open streams end. It is safe to call twice.
func (l *Log) Close() { l.closeOnce.Do(func() { close(l.done) }) }

// Done is closed once Close has been called.
func (l *Log) Done() <-chan struct{} { return l.done }

// Boot returns the random id of this log instance (8 hex characters). A
// restart gets a new one, so stream ids from an old run can be told apart.
func (l *Log) Boot() string { return l.boot }

// Size reports the capacity the log was created with.
func (l *Log) Size() int { return len(l.buf) }

// Add assigns e the next sequence number, stores it, sends it to every
// subscriber and returns the stored entry. It returns e unchanged when the
// log is disabled. Subscribers that cannot keep up are closed and removed.
func (l *Log) Add(e Entry) Entry {
	if len(l.buf) == 0 {
		return e
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	l.next++
	e.Seq = l.next

	if l.n < len(l.buf) {
		l.buf[(l.start+l.n)%len(l.buf)] = e
		l.n++
	} else {
		l.buf[l.start] = e
		l.start = (l.start + 1) % len(l.buf)
	}

	for s := range l.subs {
		select {
		case s.ch <- e:
		default:
			delete(l.subs, s)
			close(s.ch)
		}
	}

	return e
}

// Last returns the highest sequence number assigned so far, 0 if none.
func (l *Log) Last() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.next
}

// Filter narrows List. Zero fields match everything.
type Filter struct {
	Method, Path, GrantType, ClientID string
	Namespace                         *string // Nil matches every namespace, "" the calls outside any.
	Status                            *int
}

func (f Filter) matches(e Entry) bool {
	return (f.Method == "" || strings.EqualFold(f.Method, e.Method)) &&
		(f.Path == "" || f.Path == e.Path) &&
		(f.GrantType == "" || f.GrantType == e.GrantType) &&
		(f.ClientID == "" || f.ClientID == e.ClientID) &&
		(f.Namespace == nil || *f.Namespace == e.Namespace) &&
		(f.Status == nil || *f.Status == e.Status)
}

// List returns stored entries with Seq > since that match f, oldest first. A
// limit > 0 keeps only the newest limit of them. It never returns nil.
func (l *Log) List(f Filter, since uint64, limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	out := []Entry{}

	for i := range l.n {
		if e := l.buf[(l.start+i)%len(l.buf)]; e.Seq > since && f.matches(e) {
			out = append(out, e)
		}
	}

	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}

	return out
}

// Clear drops every stored entry. Sequence numbers keep increasing.
func (l *Log) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()

	clear(l.buf)
	l.start, l.n = 0, 0
}

// Subscribe returns a channel of entries added from now on and a cancel
// function. The log closes the channel if the subscriber falls too far
// behind; cancel is idempotent and safe after that.
func (l *Log) Subscribe() (<-chan Entry, func()) {
	s := &sub{ch: make(chan Entry, subscriberBuffer)}

	l.mu.Lock()
	l.subs[s] = struct{}{}
	l.mu.Unlock()

	return s.ch, func() {
		l.mu.Lock()
		defer l.mu.Unlock()

		if _, ok := l.subs[s]; ok {
			delete(l.subs, s)
			close(s.ch)
		}
	}
}
