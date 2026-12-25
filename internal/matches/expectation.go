// Package matches owns the in-memory store of registered mock expectations.
//
// An Expectation pairs an optional request matcher with a canned HTTP
// response, keyed by method and path. Paths can be concrete
// (e.g. "/api/v2/users/auth0|123") or OpenAPI templates
// (e.g. "/api/v2/users/{id}").
package matches

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"github.com/sergiught/auth0-mock/internal/tmpl"
)

// Kind distinguishes how an Expectation's path is interpreted.
type Kind int

const (
	// KindExact means the registration was made with a concrete URL path.
	KindExact Kind = iota
	// KindTemplate means the registration was made with an OpenAPI path template.
	KindTemplate
)

// Expectation is a stored mock response, optionally conditioned on the
// incoming request via Request. A nil Request is a catch-all.
//
// ID is assigned by the store on Put() — callers leave it empty on
// registration and read it back from POST /admin0/expectations or
// GET /admin0/expectations. It uniquely identifies this expectation
// for the lifetime of the mock process; re-registering the same
// (method, path, matcher) tuple generates a fresh ID and supersedes
// the prior one.
//
// Hits is populated by List() and GetByID() from the store's per-ID
// atomic counter — every match served by Find() increments it by one.
// Callers leave Hits zero on Put(); the counter starts at 0 and is
// reset when the expectation is removed.
//
// Then optionally lists further answers served after Response, in order.
// Hits selects the answer: call 1 gets Response, call 2 gets Then[0], and
// so on, repeating the last entry once the list is exhausted (see Served).
type Expectation struct {
	ID       string          `json:"id,omitempty"`
	Method   string          `json:"method"`
	Path     string          `json:"path"`
	Kind     Kind            `json:"-"`
	Request  *RequestMatcher `json:"request,omitempty"`
	Response ResponseDef     `json:"response"`
	Then     []ResponseDef   `json:"then,omitempty"`
	// Override lets the stub win over the Management API store (MGMT_STORE=true).
	Override bool  `json:"override,omitempty"`
	Hits     int64 `json:"hits"`
	// Seq is the Store's registration counter, used to order near misses
	// newest first across buckets.
	seq uint64
}

// Served returns the answer for this call: Response on the first, then each
// Then entry in turn, repeating the last. Hits is 1-based and set by Find.
func (e Expectation) Served() ResponseDef {
	if e.Hits <= 1 || len(e.Then) == 0 {
		return e.Response
	}
	return e.Then[min(e.Hits-2, int64(len(e.Then)-1))]
}

// RequestMatcher is the optional set of conditions an incoming request must
// satisfy for an Expectation to apply.
//
// Headers are compared case-insensitively (canonical-MIME-header form), and
// subset-matched: every header in the matcher must be present with an equal
// value, but extra headers on the incoming request don't disqualify a match.
// Useful for stubbing different responses based on Authorization (Bearer vs
// DPoP), Accept-Language, Tenant-Id, etc.
type RequestMatcher struct {
	// Query maps a query key to the values the request must carry for it. A
	// JSON string is a one-element list. MarshalJSON and UnmarshalJSON own the
	// wire format; the tags only name the keys for reflection (seed loading).
	Query   map[string][]string `json:"query,omitempty"`
	Headers map[string]string   `json:"headers,omitempty"`
	Body    json.RawMessage     `json:"body,omitempty"`
	// Absent lists field paths the request must not carry: "query.<key>",
	// "headers.<Name>" or "body.<a>.<b>".
	Absent []string `json:"absent,omitempty"`

	// Arrays selects how body arrays are compared: "exact" (the default
	// when omitted) or "contains". It has no effect without a body.
	Arrays string `json:"arrays,omitempty"`

	// The arraysErr field is set when UnmarshalJSON met an arrays value that
	// is not a string; Prepare reports it as invalid_request_match.
	arraysErr error

	// The decodeErr field is the first invalid query value UnmarshalJSON met; Prepare
	// reports it as invalid_request_match.
	decodeErr error
}

// ResponseDef is the canned response an Expectation returns.
type ResponseDef struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    json.RawMessage   `json:"body,omitempty"`
	// Template marks Body and Headers as a response template.
	Template bool `json:"template,omitempty"`

	tmpl *tmpl.Template
}

// Tmpl returns the template parsed at registration, or nil when the entry
// is not a template.
func (r ResponseDef) Tmpl() *tmpl.Template { return r.tmpl }

// KindOf reports whether path is a concrete URL (KindExact) or an OpenAPI
// path template containing a "{...}" segment (KindTemplate).
func KindOf(path string) Kind {
	if strings.ContainsAny(path, "{}") {
		return KindTemplate
	}
	return KindExact
}

// escape matches one percent-escaped byte.
var escape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// segmentEscaper escapes what would change the meaning of a path if it stood
// unescaped in an ID: a slash, a brace, and the percent sign itself.
var segmentEscaper = strings.NewReplacer("%", "%25", "/", "%2F", "{", "%7B", "}", "%7D")

// CanonicalPath returns the one spelling of a concrete path that stubs are
// stored and looked up under, so auth0%7C1 and auth0|1 are the same ID. A slash
// inside an ID stays escaped: users/x%2Froles is a user, users/x/roles is not.
func CanonicalPath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		// A % that starts no valid escape is taken as it is.
		segment = escape.ReplaceAllStringFunc(segment, func(e string) string {
			s, _ := url.PathUnescape(e)
			return s
		})
		segments[i] = segmentEscaper.Replace(segment)
	}
	return strings.Join(segments, "/")
}
