package spec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	legacyrouter "github.com/getkin/kin-openapi/routers/legacy"
)

// Validator wraps openapi3filter for request and registration-payload
// validation.
type Validator struct {
	spec   *Spec
	router routers.Router
}

// NewValidator constructs a Validator. The underlying router is built once.
// Schema patterns are compiled with regexp2 (see CompilePattern) because
// Auth0's spec contains Perl-syntax lookahead patterns (e.g. `(?=`) that Go's
// regexp engine does not support. Building the router compiles every pattern
// in the spec, so an uncompilable one fails startup.
//
// Returns an error if the embedded spec cannot be turned into a router; the
// caller (cmd/api boot) should surface that to the user instead of crashing.
func NewValidator(s *Spec) (*Validator, error) {
	r, err := legacyrouter.NewRouter(s.Doc,
		openapi3.SetRegexCompiler(CompilePattern),
		openapi3.DisableSchemaDefaultsValidation(),
	)
	if err != nil {
		return nil, fmt.Errorf("build openapi router: %w", err)
	}
	return &Validator{spec: s, router: r}, nil
}

// ValidateRequest checks an incoming request against the operation it routed
// to. It returns nil on success or an error suitable for a 400 response body.
func (v *Validator) ValidateRequest(r *http.Request, _ Operation) error {
	route, pathParams, err := v.findRoute(r)
	if err != nil {
		return fmt.Errorf("route: %w", err)
	}
	input := &openapi3filter.RequestValidationInput{
		Request:    r,
		PathParams: pathParams,
		Route:      route,
		Options: &openapi3filter.Options{
			AuthenticationFunc:      openapi3filter.NoopAuthenticationFunc,
			SchemaValidationOptions: []openapi3.SchemaValidationOption{patternOption},
		},
	}
	return openapi3filter.ValidateRequest(r.Context(), input)
}

// encodedSlash matches an escaped slash, in either case.
var encodedSlash = regexp.MustCompile(`(?i)%2f`)

// FindRoute needs a workaround here: kin-openapi v0.154.0 changed
// openapi3.Servers.MatchURL to clear URL.RawPath and match the decoded path,
// so an encoded slash inside a segment (the Terraform provider looks an API up
// as resource-servers/https:%2F%2Fapi.mock.example) became a real separator
// and no longer matched /resource-servers/{id}. To keep the segment whole it
// routes a copy of the request whose path holds a placeholder rune where each
// %2F was, then maps the placeholder back in the returned path parameters. The
// values come back in the escaped form kin-openapi has always produced (%2F
// for the slash, as for every other escaped character); r is not modified.
func (v *Validator) findRoute(r *http.Request) (*routers.Route, map[string]string, error) {
	escaped := r.URL.EscapedPath()
	if !encodedSlash.MatchString(escaped) {
		return v.router.FindRoute(r)
	}
	// Any private-use rune absent from the request will do as the placeholder.
	placeholder := '\ue000'
	for strings.ContainsRune(escaped, placeholder) || strings.ContainsRune(r.URL.Path, placeholder) {
		placeholder++
	}
	path, err := url.PathUnescape(encodedSlash.ReplaceAllString(escaped, string(placeholder)))
	if err != nil {
		return nil, nil, fmt.Errorf("unescape path: %w", err)
	}
	u := *r.URL
	u.Path, u.RawPath = path, ""
	rc := *r
	rc.URL = &u
	route, params, err := v.router.FindRoute(&rc)
	if err != nil {
		return nil, nil, err
	}
	// The router sees the placeholder in the form URL.String() escapes it to.
	marker := (&url.URL{Path: string(placeholder)}).EscapedPath()
	for k, val := range params {
		params[k] = strings.ReplaceAll(val, marker, "%2F")
	}
	return route, params, nil
}

// Resolve finds the spec Operation that a (method, path) pair routes to. The
// path may be concrete ("/api/v2/users/auth0|1") or a template
// ("/api/v2/users/{id}") — the router treats a literal "{id}" segment as just
// another path-parameter value, so both forms resolve to the same operation.
// Returns an error when no operation matches. Used by the /admin0/expectations
// handler, which receives method+path in a request body rather than from a
// routed URL.
func (v *Validator) Resolve(method, path string) (Operation, error) {
	// The kin-openapi router's PathItem.GetOperation panics on any method
	// outside the standard set. Resolve takes method straight from a
	// user-supplied /admin0/expectations payload, so guard here and return an
	// error rather than letting a bogus method ("0", "FOO", …) crash the server.
	if !isSupportedMethod(method) {
		return Operation{}, fmt.Errorf("no operation for %s %s: unsupported HTTP method", method, path)
	}
	req := &http.Request{Method: method, URL: &url.URL{Path: path}, Header: make(http.Header)}
	route, _, err := v.router.FindRoute(req)
	if err != nil {
		return Operation{}, fmt.Errorf("no operation for %s %s: %w", method, path, err)
	}
	return Operation{
		Method:   route.Method,
		Template: v.spec.BasePath + route.Path,
		Op:       route.Operation,
	}, nil
}

// isSupportedMethod reports whether method is one of the HTTP methods the
// kin-openapi router understands. Its PathItem.GetOperation panics on anything
// else, so callers passing untrusted methods must gate on this first.
func isSupportedMethod(method string) bool {
	switch method {
	case http.MethodConnect, http.MethodDelete, http.MethodGet, http.MethodHead,
		http.MethodOptions, http.MethodPatch, http.MethodPost, http.MethodPut, http.MethodTrace:
		return true
	default:
		return false
	}
}

// ValidateRegistration checks a registered response payload against the
// operation's response schema for the chosen status. Status must be present in
// op.Responses (or "default"); body is unmarshaled JSON.
func (v *Validator) ValidateRegistration(op Operation, status int, body json.RawMessage) error {
	return v.ValidateRegistrationSkipping(op, status, body, nil)
}

// ValidateRegistrationSkipping is ValidateRegistration that ignores schema
// errors at the JSON pointers in skip, or under them. It serves values whose
// type is only known at serve time, such as template placeholders.
func (v *Validator) ValidateRegistrationSkipping(op Operation, status int, body json.RawMessage, skip []string) error {
	return v.ValidateRegistrationDeferring(op, status, body, skip, nil)
}

// ValidateRegistrationDeferring is ValidateRegistrationSkipping that also
// defers the value checks (enum, format, pattern, length) at the JSON
// pointers in text to serve time, while still requiring a string there. It
// serves strings whose text is only known when served, such as a path
// parameter or an embedded placeholder in a template.
func (v *Validator) ValidateRegistrationDeferring(op Operation, status int, body json.RawMessage, skip, text []string) error {
	resp := selectResponse(op.Op.Responses, status)
	if resp == nil || resp.Value == nil {
		return fmt.Errorf("status %d not declared for operation %s", status, op.Op.OperationID)
	}
	// Status with no content is fine only if body is empty — except an
	// error status, which may carry Auth0's error envelope.
	if len(resp.Value.Content) == 0 {
		if len(bytes.TrimSpace(body)) == 0 {
			return nil
		}
		if status >= http.StatusBadRequest {
			return validateErrorEnvelope(status, body, skip, text)
		}
		return fmt.Errorf("status %d declares no body but a body was provided", status)
	}
	media := resp.Value.Content.Get("application/json")
	if media == nil || media.Schema == nil {
		// Without an application/json schema we can't validate; accept.
		return nil
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("body json: %w", err)
	}
	if err := filterSkippedErrors(media.Schema.Value.VisitJSON(decoded, openapi3.MultiErrors(), patternOption), skip, text); err != nil {
		return fmt.Errorf("body schema: %w", err)
	}
	return nil
}

// errorEnvelopeSchema is the body Auth0 sends with every Management API
// error. The embedded spec declares error statuses without content, so
// a registered error body is checked against this instead. Unknown
// fields are refused so a misspelt "mesage" fails at registration
// rather than reaching the consumer as an envelope with no message.
var errorEnvelopeSchema = openapi3.NewObjectSchema().
	WithProperty("statusCode", openapi3.NewIntegerSchema()).
	WithProperty("error", openapi3.NewStringSchema()).
	WithProperty("message", openapi3.NewStringSchema()).
	WithProperty("errorCode", openapi3.NewStringSchema()).
	WithRequired([]string{"statusCode", "error", "message"}).
	WithoutAdditionalProperties()

// validateErrorEnvelope checks body against errorEnvelopeSchema and
// that its statusCode names the status it is served with — a 403 stub
// whose body says 404 would hand the consumer two answers.
func validateErrorEnvelope(status int, body json.RawMessage, skip, text []string) error {
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("body json: %w", err)
	}
	if err := filterSkippedErrors(errorEnvelopeSchema.VisitJSON(decoded, openapi3.MultiErrors(), patternOption), skip, text); err != nil {
		return fmt.Errorf("error envelope: %w", err)
	}
	// A skipped statusCode may not be a number yet; it is checked at serve time.
	obj, _ := decoded.(map[string]any)
	if got, isNum := obj["statusCode"].(float64); isNum && got != float64(status) {
		return fmt.Errorf("error envelope: statusCode %v does not match status %d", got, status)
	}
	return nil
}

// ValidateResponse checks an outgoing response. Used as defense-in-depth at
// serve time. Errors here mean a registered match was somehow stored despite
// failing ValidateRegistration; in strict mode the caller returns 500.
func (v *Validator) ValidateResponse(op Operation, status int, headers map[string]string, body []byte) error {
	resp := selectResponse(op.Op.Responses, status)
	if resp == nil || resp.Value == nil {
		return fmt.Errorf("status %d not declared", status)
	}
	if len(resp.Value.Content) == 0 {
		// An error body is checked against the envelope with nothing
		// skipped: a templated field is a real value by now.
		if status >= http.StatusBadRequest && len(bytes.TrimSpace(body)) > 0 {
			return validateErrorEnvelope(status, body, nil, nil)
		}
		return nil
	}
	media := resp.Value.Content.Get("application/json")
	if media == nil || media.Schema == nil {
		return nil
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("body json: %w", err)
	}
	return media.Schema.Value.VisitJSON(decoded, openapi3.MultiErrors(), patternOption)
}

// ValidateEventStreamPayload validates a single SSE event payload
// against the text/event-stream schema declared for (op, status).
// Mirrors ValidateResponse but selects text/event-stream instead of
// application/json. Used by POST /admin0/events to reject misshapen
// CloudEvent payloads at push time (defence-in-depth, same pattern as
// ValidateRegistration).
func (v *Validator) ValidateEventStreamPayload(op Operation, status int, body []byte) error {
	resp := selectResponse(op.Op.Responses, status)
	if resp == nil || resp.Value == nil {
		return fmt.Errorf("status %d not declared", status)
	}
	if resp.Value.Content == nil {
		return fmt.Errorf("status %d declares no content", status)
	}
	media := resp.Value.Content.Get("text/event-stream")
	if media == nil || media.Schema == nil {
		return fmt.Errorf("status %d has no text/event-stream schema", status)
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("body json: %w", err)
	}
	return media.Schema.Value.VisitJSON(decoded, openapi3.MultiErrors(), patternOption)
}

// selectResponse returns op.Responses[status] or op.Responses["default"].
func selectResponse(rs *openapi3.Responses, status int) *openapi3.ResponseRef {
	if rs == nil {
		return nil
	}
	if r := rs.Value(strconv.Itoa(status)); r != nil {
		return r
	}
	return rs.Default()
}

// ValidateRequestMatcher checks a request-body matcher against the operation's
// request body schema, with `required` constraints relaxed — a matcher is
// intentionally partial, so absent required fields are fine, but unknown
// fields (the request schema is typically additionalProperties:false) and
// mistyped known fields are still rejected. An empty matcher body is a no-op;
// an operation that declares no JSON request body rejects any non-empty body.
func (v *Validator) ValidateRequestMatcher(op Operation, body json.RawMessage) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	if op.Op.RequestBody == nil || op.Op.RequestBody.Value == nil {
		return fmt.Errorf("operation %s declares no request body", op.Op.OperationID)
	}
	media := op.Op.RequestBody.Value.Content.Get("application/json")
	if media == nil || media.Schema == nil || media.Schema.Value == nil {
		return fmt.Errorf("operation %s has no application/json request schema", op.Op.OperationID)
	}
	var decoded any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return fmt.Errorf("matcher body json: %w", err)
	}
	err := media.Schema.Value.VisitJSON(decoded, openapi3.MultiErrors(), patternOption)
	if err := filterRequiredErrors(err); err != nil {
		return fmt.Errorf("matcher body schema: %w", err)
	}
	return nil
}

// ValidateQueryMatcher checks that every key in a query matcher names a query
// parameter declared by the operation. Only the keys matter; the values are
// not inspected.
func (v *Validator) ValidateQueryMatcher(op Operation, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	declared := make(map[string]bool)
	for _, p := range op.Op.Parameters {
		if p.Value != nil && p.Value.In == openapi3.ParameterInQuery {
			declared[p.Value.Name] = true
		}
	}
	for _, k := range keys {
		if !declared[k] {
			return fmt.Errorf("unknown query parameter %q for operation %s", k, op.Op.OperationID)
		}
	}
	return nil
}

// filterRequiredErrors drops "required"-field violations from a schema
// validation error, returning nil if only required-field errors remain. This
// is what relaxes `required` for partial request matchers.
func filterRequiredErrors(err error) error {
	if err == nil {
		return nil
	}
	var me openapi3.MultiError
	ok := errors.As(err, &me)
	if !ok {
		return err
	}
	var kept openapi3.MultiError
	for _, e := range me {
		var se *openapi3.SchemaError
		if errors.As(e, &se) && se.SchemaField == "required" {
			continue
		}
		kept = append(kept, e)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// filterSkippedErrors drops schema errors located at, or under, one of the
// JSON pointers in skip, and errors other than a type mismatch at, or under,
// one of the pointers in text. It returns nil if none remain.
//
// A oneOf/anyOf/allOf failure is reported at the composition's own pointer,
// which a pointer inside the value does not cover. For such an error the
// value is re-checked branch by branch with the pointers rebased to the
// composition's location; see compositionSatisfied.
func filterSkippedErrors(err error, skip, text []string) error {
	if err == nil || (len(skip) == 0 && len(text) == 0) {
		return err
	}
	// Not errors.As: a composition error wraps its branches' MultiError,
	// which must not be mistaken for the top-level list.
	errs := []error{err}
	if me, ok := err.(openapi3.MultiError); ok { //nolint:errorlint // see above
		errs = me
	}
	var kept openapi3.MultiError
	for _, e := range errs {
		var se *openapi3.SchemaError
		if errors.As(e, &se) {
			switch {
			case skipCovers(skip, se.JSONPointer()):
				continue
			case se.SchemaField == "oneOf" || se.SchemaField == "anyOf" || se.SchemaField == "allOf":
				if compositionSatisfied(se, skip, text) {
					continue
				}
			case se.SchemaField != "type" && skipCovers(text, se.JSONPointer()):
				continue
			}
		}
		kept = append(kept, e)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// compositionSatisfied reports whether se is a oneOf, anyOf or allOf failure
// that passes once the skip and text pointers at or under its location are
// honoured: in some branch for anyOf, in every branch for allOf, and in some
// branch for oneOf as long as at most one branch accepts the sample as is.
// Two branches that pass before any deferral are the ambiguity the plain
// check rejects, and the served values are not what tells them apart.
func compositionSatisfied(se *openapi3.SchemaError, skip, text []string) bool {
	if se.Schema == nil {
		return false
	}
	base := pointerOf(se.JSONPointer())
	skip, text = rebase(skip, base), rebase(text, base)
	if len(skip) == 0 && len(text) == 0 {
		return false
	}
	var branches openapi3.SchemaRefs
	switch se.SchemaField {
	case "oneOf":
		branches = se.Schema.OneOf
	case "anyOf":
		branches = se.Schema.AnyOf
	case "allOf":
		branches = se.Schema.AllOf
	}
	var passed, outright int
	for _, b := range branches {
		if b.Value == nil {
			continue
		}
		err := b.Value.VisitJSON(se.Value, openapi3.MultiErrors(), patternOption)
		if err == nil {
			outright++
		}
		switch {
		case filterSkippedErrors(err, skip, text) == nil:
			passed++
		case se.SchemaField == "allOf":
			return false
		}
	}
	switch se.SchemaField {
	case "allOf":
		return true
	case "oneOf":
		return passed > 0 && outright <= 1
	default:
		return passed > 0
	}
}

// rebase returns the pointers at or under base, made relative to it.
func rebase(ptrs []string, base string) []string {
	var out []string
	for _, p := range ptrs {
		switch {
		case p == base:
			out = append(out, "")
		case strings.HasPrefix(p, base+"/"):
			out = append(out, strings.TrimPrefix(p, base))
		}
	}
	return out
}

// pointerOf renders raw path segments as an RFC 6901 pointer.
func pointerOf(segments []string) string {
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	var b strings.Builder
	for _, seg := range segments {
		b.WriteByte('/')
		b.WriteString(esc.Replace(seg))
	}
	return b.String()
}

// skipCovers reports whether the location given as raw path segments equals,
// or lies under, one of the RFC 6901 pointers in skip.
func skipCovers(skip, segments []string) bool {
	ptr := pointerOf(segments)
	for _, s := range skip {
		if ptr == s || strings.HasPrefix(ptr, s+"/") {
			return true
		}
	}
	return false
}
