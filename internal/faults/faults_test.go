package faults

import (
	"encoding/json"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pathIs(path string) func(string) bool {
	return func(p string) bool { return p == path }
}

func TestValidate(t *testing.T) {
	const (
		noLeadingSlash = `path must start with "/"`
		noAction       = "set at least one of status, delay and drop"
		badStatus      = "status must be between 200 and 599"
		needStatus     = "headers and body need a status"
		dropAlone      = "drop cannot be combined with status, headers or body"
		badDelay       = `delay must be a duration above zero, such as "3s"`
	)
	headers := map[string]string{"Retry-After": "1"}
	body := json.RawMessage(`{"error":"slow_down"}`)

	tests := []struct {
		name string
		rule Rule
		want string
	}{
		{"status only", Rule{Path: "/p", Status: 429}, ""},
		{"lowest status", Rule{Path: "/p", Status: 200}, ""},
		{"highest status", Rule{Path: "/p", Status: 599}, ""},
		{"delay only", Rule{Path: "/p", Delay: "3s"}, ""},
		{"drop only", Rule{Path: "/p", Drop: true}, ""},
		{"delay with answer", Rule{Path: "/p", Delay: "3s", Status: 500, Headers: headers, Body: body}, ""},
		{"delay with drop", Rule{Path: "/p", Delay: "3s", Drop: true}, ""},
		{"match", Rule{Path: "/p", Status: 500, Match: map[string]string{"grant_type": "refresh_token"}}, ""},

		{"empty path", Rule{Status: 500}, noLeadingSlash},
		{"relative path", Rule{Path: "oauth/token", Status: 500}, noLeadingSlash},
		{"query in path", Rule{Path: "/p?a=b", Status: 500}, "path must not have a query string"},
		{"no action", Rule{Path: "/p"}, noAction},
		{"status too low", Rule{Path: "/p", Status: 199}, badStatus},
		{"status too high", Rule{Path: "/p", Status: 600}, badStatus},
		{"headers without status", Rule{Path: "/p", Delay: "3s", Headers: headers}, needStatus},
		{"body without status", Rule{Path: "/p", Delay: "3s", Body: body}, needStatus},
		{"drop with status", Rule{Path: "/p", Drop: true, Status: 500}, dropAlone},
		{"drop with headers", Rule{Path: "/p", Drop: true, Headers: headers}, dropAlone},
		{"drop with body", Rule{Path: "/p", Drop: true, Body: body}, dropAlone},
		{"unparsable delay", Rule{Path: "/p", Delay: "soon"}, badDelay},
		{"zero delay", Rule{Path: "/p", Delay: "0s"}, badDelay},
		{"negative delay", Rule{Path: "/p", Delay: "-1s"}, badDelay},
		{"negative times", Rule{Path: "/p", Status: 500, Times: -1}, "times must not be negative"},
		{
			"empty match value",
			Rule{Path: "/p", Status: 500, Match: map[string]string{"grant_type": ""}},
			`match values must not be empty (key "grant_type")`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.rule.Validate()
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestStoreTakeNewestMatchWins(t *testing.T) {
	s := NewStore()
	older := s.Add(Rule{Path: "/oauth/token", Status: 500})
	newer := s.Add(Rule{Path: "/oauth/token", Status: 429, Match: map[string]string{"grant_type": "refresh_token"}})

	got := s.Take("POST", pathIs("/oauth/token"), url.Values{"grant_type": {"refresh_token"}})
	require.NotNil(t, got)
	assert.Equal(t, newer.ID, got.ID)

	got = s.Take("POST", pathIs("/oauth/token"), url.Values{})
	require.NotNil(t, got)
	assert.Equal(t, older.ID, got.ID)

	assert.Nil(t, s.Take("POST", pathIs("/userinfo"), url.Values{}))
}

func TestStoreTakeCountsDownAndRemoves(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/p", Status: 500, Times: 2})

	require.NotNil(t, s.Take("GET", pathIs("/p"), nil))
	require.Len(t, s.List(), 1)
	assert.Equal(t, 1, s.List()[0].Times)

	require.NotNil(t, s.Take("GET", pathIs("/p"), nil))
	assert.Empty(t, s.List())
	assert.Nil(t, s.Take("GET", pathIs("/p"), nil))

	s.Add(Rule{Path: "/p", Status: 500})
	for range 10 {
		require.NotNil(t, s.Take("GET", pathIs("/p"), nil))
	}
	assert.Len(t, s.List(), 1)
}

func TestStoreTakeOnceUnderConcurrency(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/p", Status: 500, Times: 1})

	var (
		wg    sync.WaitGroup
		taken atomic.Int32
	)
	for range 50 {
		wg.Go(func() {
			if s.Take("GET", pathIs("/p"), nil) != nil {
				taken.Add(1)
			}
		})
	}
	wg.Wait()

	assert.Equal(t, int32(1), taken.Load())
}

func TestStoreTakeNeedsEveryMatchKey(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/p", Status: 500, Match: map[string]string{"a": "1", "b": "2"}})

	assert.Nil(t, s.Take("POST", pathIs("/p"), url.Values{"a": {"1"}}))
	assert.Nil(t, s.Take("POST", pathIs("/p"), url.Values{"a": {"1"}, "b": {"3"}}))
	assert.NotNil(t, s.Take("POST", pathIs("/p"), url.Values{"a": {"1"}, "b": {"2"}}))
}

func TestStoreTakeMatchesAnyValueOfARepeatedParameter(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/p", Status: 500, Match: map[string]string{"a": "second"}})

	assert.NotNil(t, s.Take("GET", pathIs("/p"), url.Values{"a": {"first", "second"}}))
}

func TestStoreAppliesDoesNotUseUp(t *testing.T) {
	s := NewStore()
	s.Add(Rule{Path: "/p", Status: 500, Times: 1, Match: map[string]string{"a": "b"}})

	assert.True(t, s.Applies("GET", pathIs("/p")))
	assert.True(t, s.Applies("GET", pathIs("/p")))
	assert.False(t, s.Applies("GET", pathIs("/other")))
	require.Len(t, s.List(), 1)
	assert.Equal(t, 1, s.List()[0].Times)
}

func TestStoreMethodFilter(t *testing.T) {
	s := NewStore()
	assert.Equal(t, "POST", s.Add(Rule{Method: "post", Path: "/p", Status: 500}).Method)

	assert.Equal(t, "POST", s.List()[0].Method)
	assert.False(t, s.Applies("GET", pathIs("/p")))
	assert.Nil(t, s.Take("GET", pathIs("/p"), nil))
	assert.True(t, s.Applies("POST", pathIs("/p")))
	assert.NotNil(t, s.Take("POST", pathIs("/p"), nil))

	s.Add(Rule{Path: "/any", Status: 500})
	assert.NotNil(t, s.Take("GET", pathIs("/any"), nil))
	assert.NotNil(t, s.Take("POST", pathIs("/any"), nil))
}

func TestStoreCopiesRules(t *testing.T) {
	s := NewStore()
	in := Rule{
		Path:    "/p",
		Status:  500,
		Match:   map[string]string{"a": "b"},
		Headers: map[string]string{"X": "y"},
		Body:    json.RawMessage(`"body"`),
	}
	scribble := func(r Rule) {
		r.Match["a"] = "changed"
		r.Headers["X"] = "changed"
		r.Body[1] = 'X'
	}

	added := s.Add(in)
	scribble(in)
	scribble(added)
	scribble(s.List()[0])
	taken := s.Take("GET", pathIs("/p"), url.Values{"a": {"b"}})
	require.NotNil(t, taken)
	scribble(*taken)

	got := s.List()[0]
	assert.Equal(t, map[string]string{"a": "b"}, got.Match)
	assert.Equal(t, map[string]string{"X": "y"}, got.Headers)
	assert.JSONEq(t, `"body"`, string(got.Body))
}

func TestStoreDeleteAndClear(t *testing.T) {
	s := NewStore()
	assert.NotNil(t, s.List())
	assert.Empty(t, s.List())

	first := s.Add(Rule{ID: "mine", Path: "/a", Status: 500})
	second := s.Add(Rule{Path: "/b", Status: 500})
	assert.NotEqual(t, "mine", first.ID)
	assert.Equal(t, []Rule{first, second}, s.List())

	assert.True(t, s.Delete(first.ID))
	assert.False(t, s.Delete(first.ID))
	assert.Equal(t, []Rule{second}, s.List())

	s.Clear()
	assert.NotNil(t, s.List())
	assert.Empty(t, s.List())
}
