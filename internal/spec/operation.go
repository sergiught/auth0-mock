package spec

import (
	"iter"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// SubscribeEventsOperationID names GET /events, the one operation served
// by the SSE hub rather than the generic stub-driven handler.
const SubscribeEventsOperationID = "subscribe_events"

// PasswordTicketOperationID names POST /tickets/password-change, which the
// mock can answer with a working reset link when no stub matches.
const PasswordTicketOperationID = "post_password-change"

// Operation is one (method, path, openapi3.Operation) triple from the spec.
type Operation struct {
	Method   string // Upper-case HTTP verb, e.g. "GET".
	Template string // Full path including BasePath, e.g. "/api/v2/users/{id}".
	Op       *openapi3.Operation
}

// Operations yields every operation in the spec. The Template includes the
// spec's BasePath so callers don't have to recombine.
func (s *Spec) Operations() iter.Seq[Operation] {
	return func(yield func(Operation) bool) {
		for path, item := range s.Doc.Paths.Map() {
			full := s.BasePath + path
			for method, op := range item.Operations() {
				m := strings.ToUpper(method)
				if !yield(Operation{Method: m, Template: full, Op: op}) {
					return
				}
			}
		}
	}
}
