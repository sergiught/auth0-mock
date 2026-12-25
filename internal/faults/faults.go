// Package faults keeps the in-memory rules that make endpoints of the mock
// fail on purpose: a rule names a path and answers with a chosen status,
// waits before the answer, or closes the connection.
package faults

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Rule is one registered failure.
type Rule struct {
	ID      string            `json:"id"`
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path"`
	Match   map[string]string `json:"match,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
	Delay   string            `json:"delay,omitempty"`
	Drop    bool              `json:"drop,omitempty"`
	Times   int               `json:"times,omitempty"`
}

// Validate rejects rules that are incomplete or contradict themselves. It
// does not check that the mock serves the path.
func (r Rule) Validate() error {
	if !strings.HasPrefix(r.Path, "/") {
		return errors.New(`path must start with "/"`)
	}
	if strings.Contains(r.Path, "?") {
		return errors.New("path must not have a query string")
	}
	if err := r.validateAction(); err != nil {
		return err
	}
	if err := r.validateDelay(); err != nil {
		return err
	}
	if r.Times < 0 {
		return errors.New("times must not be negative")
	}
	for _, k := range slices.Sorted(maps.Keys(r.Match)) {
		if r.Match[k] == "" {
			return fmt.Errorf("match values must not be empty (key %q)", k)
		}
	}
	return nil
}

// validateAction checks what the rule does to a call.
func (r Rule) validateAction() error {
	if r.Status == 0 && r.Delay == "" && !r.Drop {
		return errors.New("set at least one of status, delay and drop")
	}
	if r.Status != 0 && (r.Status < 200 || r.Status > 599) {
		return errors.New("status must be between 200 and 599")
	}
	answer := len(r.Headers) > 0 || len(r.Body) > 0
	if r.Drop && (r.Status != 0 || answer) {
		return errors.New("drop cannot be combined with status, headers or body")
	}
	if r.Status == 0 && answer {
		return errors.New("headers and body need a status")
	}
	return nil
}

// validateDelay checks that a delay, when set, is a duration above zero.
func (r Rule) validateDelay() error {
	if r.Delay == "" {
		return nil
	}
	if d, err := time.ParseDuration(r.Delay); err != nil || d <= 0 {
		return errors.New(`delay must be a duration above zero, such as "3s"`)
	}
	return nil
}

// Store is a mutex-guarded rule registry.
type Store struct {
	mu    sync.Mutex
	rules []Rule // Registration order, oldest first.
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{}
}

// Add stores a copy of r under a fresh ID (any inbound ID is overwritten),
// with its method in upper case, and returns a copy of what was stored.
func (s *Store) Add(r Rule) Rule {
	r = clone(r)
	r.ID = uuid.NewString()
	r.Method = strings.ToUpper(r.Method)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = append(s.rules, r)
	return clone(r)
}

// List returns copies of every rule in registration order.
func (s *Store) List() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Rule, len(s.rules))
	for i, r := range s.rules {
		out[i] = clone(r)
	}
	return out
}

// Delete removes the rule with the given ID and reports whether it existed.
func (s *Store) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.rules {
		if r.ID == id {
			s.rules = slices.Delete(s.rules, i, i+1)
			return true
		}
	}
	return false
}

// Clear removes every rule.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = nil
}

// Applies reports whether any rule is for this method and path, whatever its
// match asks for. The isPath function answers whether a rule's Path names the
// request. No rule is used up.
func (s *Store) Applies(method string, isPath func(string) bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.rules, func(r Rule) bool {
		return r.covers(method, isPath)
	})
}

// Take returns a copy of the newest rule for this method and path whose Match
// holds in params, or nil when none does. It uses the rule up once, and
// removes it after its last time.
func (s *Store) Take(method string, isPath func(string) bool, params url.Values) *Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.rules) - 1; i >= 0; i-- {
		r := s.rules[i]
		if !r.covers(method, isPath) || !r.matches(params) {
			continue
		}
		c := clone(r)
		switch {
		case r.Times == 1:
			s.rules = slices.Delete(s.rules, i, i+1)
		case r.Times > 1:
			s.rules[i].Times--
		}
		return &c
	}
	return nil
}

// covers reports whether r is for this method and path.
func (r Rule) covers(method string, isPath func(string) bool) bool {
	return (r.Method == "" || r.Method == method) && isPath(r.Path)
}

// matches reports whether params carry every value r.Match asks for.
func (r Rule) matches(params url.Values) bool {
	for k, v := range r.Match {
		if !slices.Contains(params[k], v) {
			return false
		}
	}
	return true
}

func clone(r Rule) Rule {
	r.Match = maps.Clone(r.Match)
	r.Headers = maps.Clone(r.Headers)
	r.Body = bytes.Clone(r.Body)
	return r
}
