package auth0mock

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// FaultRule is a rule that makes an endpoint of the mock fail, hang or drop
// the connection. Set at least one of Status, Delay and Drop. The newest rule
// that matches a call wins.
type FaultRule struct {
	// ID is set by the mock. It is not sent when adding a rule.
	ID string
	// Method limits the rule to one HTTP method. Empty means every method
	// the mock serves on that path.
	Method string
	// Path is a concrete path ("/oauth/token") or a route template as the
	// mock serves it ("/api/v2/users/{id}"). It is required.
	Path string
	// Match lists query or body fields a call must carry, each with exactly
	// this value.
	Match map[string]string
	// Status, from 200 to 599, is answered in place of the real response.
	Status int
	// Headers are set on that answer. They need a Status.
	Headers map[string]string
	// Body is the JSON body of that answer. It needs a Status. It is
	// marshalled with encoding/json, and is a json.RawMessage in a rule read
	// back from the mock. Nil answers with an empty body.
	Body any
	// Delay makes the mock wait first. Without Status or Drop the normal
	// answer follows.
	Delay time.Duration
	// Drop closes the connection without an answer. It cannot be combined
	// with Status, Headers or Body.
	//
	// Go's http.Client can hide a drop. On an HTTP/1.1 connection that has
	// served an earlier request, it sends some requests again by itself: GET,
	// HEAD, OPTIONS, TRACE and any request with an Idempotency-Key or
	// X-Idempotency-Key header. With Times set to 1 the second attempt gets
	// the normal answer and the caller sees no error. Other requests, such as
	// a POST or a DELETE without those headers, get the error, as do the first
	// request on a connection and an HTTP/2 request. To see the error on a
	// request that is sent again, leave Times at 0 and delete the rule
	// afterwards: a higher Times can be used up by retries, one for each idle
	// connection.
	Drop bool
	// Times is how many calls the rule applies to. In a rule read back from
	// the mock it is how many are left. 0 means until the rule is deleted or
	// the mock is reset.
	Times int
}

// faultRuleJSON is a FaultRule as the mock reads and writes it, without the ID.
type faultRuleJSON struct {
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path"`
	Match   map[string]string `json:"match,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    any               `json:"body,omitempty"`
	Delay   string            `json:"delay,omitempty"`
	Drop    bool              `json:"drop,omitempty"`
	Times   int               `json:"times,omitempty"`
}

// MarshalJSON writes the rule as the mock accepts it: without ID and without
// empty fields, and with Delay as a Go duration string.
func (r FaultRule) MarshalJSON() ([]byte, error) {
	wire := faultRuleJSON{
		Method: r.Method, Path: r.Path, Match: r.Match, Status: r.Status,
		Headers: r.Headers, Body: r.Body, Drop: r.Drop, Times: r.Times,
	}
	if r.Delay != 0 {
		wire.Delay = r.Delay.String()
	}
	return json.Marshal(wire)
}

// UnmarshalJSON reads a rule as the mock returns it.
func (r *FaultRule) UnmarshalJSON(data []byte) error {
	var wire struct {
		faultRuleJSON
		ID   string          `json:"id"`
		Body json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*r = FaultRule{
		ID: wire.ID, Method: wire.Method, Path: wire.Path, Match: wire.Match, Status: wire.Status,
		Headers: wire.Headers, Drop: wire.Drop, Times: wire.Times,
	}
	// A nil RawMessage in Body would not be nil, and would be sent as null.
	if wire.Body != nil {
		r.Body = wire.Body
	}
	if wire.Delay != "" {
		d, err := time.ParseDuration(wire.Delay)
		if err != nil {
			return fmt.Errorf("auth0mock: fault rule delay: %w", err)
		}
		r.Delay = d
	}
	return nil
}

// FaultsClient owns /admin0/faults, the rules that make endpoints of the mock
// fail on purpose. Reach it via Client.Faults. From release 0.237.0.
//
// Rules are separate for each namespace and are cleared by Client.Reset.
type FaultsClient struct {
	c *Client
}

// Add registers a rule and returns it as stored, with its ID set.
func (f *FaultsClient) Add(ctx context.Context, rule FaultRule) (FaultRule, error) {
	var out FaultRule
	if err := f.c.do(ctx, http.MethodPost, "/admin0/faults", rule, &out); err != nil {
		return FaultRule{}, err
	}
	return out, nil
}

// List returns every rule in registration order.
func (f *FaultsClient) List(ctx context.Context) ([]FaultRule, error) {
	var resp struct {
		Rules []FaultRule `json:"rules"`
	}
	if err := f.c.do(ctx, http.MethodGet, "/admin0/faults", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Rules, nil
}

// Delete removes one rule by ID. An unknown ID is a no-op.
func (f *FaultsClient) Delete(ctx context.Context, id string) error {
	return f.c.do(ctx, http.MethodDelete, "/admin0/faults/"+url.PathEscape(id), nil, nil)
}

// Clear removes every rule.
func (f *FaultsClient) Clear(ctx context.Context) error {
	return f.c.do(ctx, http.MethodDelete, "/admin0/faults", nil, nil)
}
