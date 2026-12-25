package auth0mock

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// TrafficClient reads and clears the mock's traffic log. Reach it via
// Client.Traffic. The log records the requests the mock served, token calls
// included, and keeps the newest TRAFFIC_LOG_SIZE of them (1000 by default).
// Reads of /admin0 and probe, UI and docs requests are left out.
type TrafficClient struct{ c *Client }

// TrafficFilter narrows List. Zero fields match everything, and the set
// fields must all match. Method ignores case; the other strings are exact.
type TrafficFilter struct {
	Method string
	// Path is a concrete path such as "/api/v2/users/123", without the
	// /ns/<id> prefix. Templates such as "/api/v2/users/{id}" are refused. It
	// is compared decoded, so an ID is written "auth0|123", not "auth0%7C123".
	Path      string
	GrantType string
	ClientID  string
	Status    int    // 0 matches any status.
	Since     uint64 // Only entries with a higher Seq.
	Limit     int    // Newest N of the matching entries; 0 means all.
}

// TrafficEntry is one recorded request and its response. The server redacts
// secrets in headers, query and bodies.
type TrafficEntry struct {
	Seq        uint64    `json:"seq"`
	Time       time.Time `json:"time"`
	DurationMs float64   `json:"durationMs"`
	Namespace  string    `json:"namespace"` // Empty outside any namespace.
	Kind       string    `json:"kind"`      // "auth", "mgmt", "admin" or "other".
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	// RawPath is the escaped path, set only when it differs from Path.
	RawPath   string     `json:"rawPath,omitempty"`
	Query     url.Values `json:"query,omitempty"`
	Status    int        `json:"status"`              // 0 when no answer was sent.
	Streaming bool       `json:"streaming,omitempty"` // Streamed responses have no ResponseBody.

	RequestHeaders        http.Header     `json:"requestHeaders"`
	RequestBody           json.RawMessage `json:"requestBody,omitempty"`
	RequestBodyTruncated  bool            `json:"requestBodyTruncated,omitempty"`
	ResponseHeaders       http.Header     `json:"responseHeaders"`
	ResponseBody          json.RawMessage `json:"responseBody,omitempty"`
	ResponseBodyTruncated bool            `json:"responseBodyTruncated,omitempty"`

	// Outcome is "matched", "stored", "no_match" or "rejected" on Management
	// API calls, and "fault" on any call a rule of the Faults client took.
	Outcome       string     `json:"outcome,omitempty"`
	ExpectationID string     `json:"expectationId,omitempty"`
	NearMisses    []NearMiss `json:"nearMisses,omitempty"`

	GrantType        string `json:"grantType,omitempty"`
	ClientID         string `json:"clientId,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"errorDescription,omitempty"`
	Label            string `json:"label,omitempty"` // "reset" for POST /admin0/reset.
	// TokenClaims holds decoded token claims under the keys "request",
	// "accessToken" and "idToken".
	TokenClaims map[string]map[string]any `json:"tokenClaims,omitempty"`
}

// List returns the matching entries, oldest first. It returns only the calls
// of the client's namespace, taken from Client.Namespace or from a base URL
// that ends in /ns/<id>, and otherwise the calls outside any namespace.
//
// It returns an error when the server has the log turned off, so that "no
// calls" is never true only because nothing was recorded. It also returns an
// error when an entry does not match the filter, as happens with a mock older
// than release 0.237.0, which ignores the filters.
//
// A request is in the log by the time its caller has the whole response, unless
// the response body is over 16 KiB.
func (t *TrafficClient) List(ctx context.Context, f TrafficFilter) ([]TrafficEntry, error) {
	// Always sent: empty selects the calls outside any namespace, while leaving
	// it out would select all namespaces.
	q := url.Values{"namespace": {t.namespace()}}
	for name, value := range map[string]string{
		"method": f.Method, "path": f.Path, "grantType": f.GrantType, "clientId": f.ClientID,
	} {
		if value != "" {
			q.Set(name, value)
		}
	}
	if f.Status != 0 {
		q.Set("status", strconv.Itoa(f.Status))
	}
	if f.Since != 0 {
		q.Set("since", strconv.FormatUint(f.Since, 10))
	}
	if f.Limit != 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}

	var resp struct {
		Size    int            `json:"size"`
		Entries []TrafficEntry `json:"entries"`
	}
	if err := t.c.do(ctx, http.MethodGet, "/admin0/traffic?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	if resp.Size == 0 {
		return nil, errors.New("auth0mock: Traffic.List: the traffic log is off (TRAFFIC_LOG_SIZE=0)")
	}
	for _, e := range resp.Entries {
		if !f.matches(e, t.namespace()) {
			return nil, errors.New("auth0mock: Traffic.List: the mock ignored the filter; it needs release 0.237.0 or newer")
		}
	}
	return resp.Entries, nil
}

// matches applies the server's filter rules to e. Since and Limit are left out:
// older mocks support both.
func (f TrafficFilter) matches(e TrafficEntry, namespace string) bool {
	return (f.Method == "" || strings.EqualFold(f.Method, e.Method)) &&
		(f.Path == "" || f.Path == e.Path) &&
		(f.GrantType == "" || f.GrantType == e.GrantType) &&
		(f.ClientID == "" || f.ClientID == e.ClientID) &&
		(f.Status == 0 || f.Status == e.Status) &&
		namespace == e.Namespace
}

// namespace is the client's namespace, or else the one its base URL ends in.
func (t *TrafficClient) namespace() string {
	if t.c.namespace != "" {
		return t.c.namespace
	}
	// NewClient has parsed the URL before, so it parses.
	if u, err := url.Parse(t.c.baseURL); err == nil {
		if prefix, id := path.Split(u.Path); strings.HasSuffix(prefix, "/ns/") && namespaceIDRE.MatchString(id) {
			return id
		}
	}
	return ""
}

// Clear empties the log for every namespace, also when the client is scoped to
// one, so it can remove entries another parallel test still needs.
// Client.Reset does not touch the log. To look only at new calls, set
// TrafficFilter.Since to the last entry's Seq instead.
func (t *TrafficClient) Clear(ctx context.Context) error {
	return t.c.do(ctx, http.MethodDelete, "/admin0/traffic", nil, nil)
}
