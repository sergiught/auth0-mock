package spec

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below build a synthetic operation and call the validator methods on
// a zero Validator, never NewValidator. Each uses a lookahead pattern no other
// test, and no embedded spec, uses, so nothing has compiled or cached it: the
// pattern is checked only if the call site passes patternOption.

func lookaheadSchema(pattern string) *openapi3.Schema {
	return openapi3.NewObjectSchema().
		WithProperty("code", openapi3.NewStringSchema().WithPattern(pattern))
}

func jsonOp(status string, mediaType string, schema *openapi3.Schema, reqSchema *openapi3.Schema) Operation {
	op := openapi3.NewOperation()
	op.OperationID = "synthetic"
	resp := openapi3.NewResponse().WithDescription("ok")
	if schema != nil {
		resp = resp.WithContent(openapi3.Content{mediaType: openapi3.NewMediaType().WithSchema(schema)})
	}
	op.Responses = openapi3.NewResponses(openapi3.WithName(status, resp))
	if reqSchema != nil {
		op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().
			WithContent(openapi3.Content{"application/json": openapi3.NewMediaType().WithSchema(reqSchema)})}
	}
	return Operation{Method: http.MethodPost, Template: "/synthetic", Op: op}
}

func TestPatternOption_Registration(t *testing.T) {
	op := jsonOp("200", "application/json", lookaheadSchema(`^(?=.*q7x1)[a-z0-9]+$`), nil)
	v := &Validator{}
	require.NoError(t, v.ValidateRegistration(op, 200, json.RawMessage(`{"code":"abq7x1c"}`)))
	assert.Error(t, v.ValidateRegistration(op, 200, json.RawMessage(`{"code":"abc"}`)))
}

func TestPatternOption_Response(t *testing.T) {
	op := jsonOp("200", "application/json", lookaheadSchema(`^(?=.*m4k8)[a-z0-9]+$`), nil)
	v := &Validator{}
	require.NoError(t, v.ValidateResponse(op, 200, nil, []byte(`{"code":"xm4k8y"}`)))
	assert.Error(t, v.ValidateResponse(op, 200, nil, []byte(`{"code":"xyz"}`)))
}

func TestPatternOption_EventStreamPayload(t *testing.T) {
	op := jsonOp("200", "text/event-stream", lookaheadSchema(`^(?=.*z9w3)[a-z0-9]+$`), nil)
	v := &Validator{}
	require.NoError(t, v.ValidateEventStreamPayload(op, 200, []byte(`{"code":"az9w3b"}`)))
	assert.Error(t, v.ValidateEventStreamPayload(op, 200, []byte(`{"code":"abc"}`)))
}

func TestPatternOption_RequestMatcher(t *testing.T) {
	op := jsonOp("200", "application/json", nil, lookaheadSchema(`^(?=.*h2d6)[a-z0-9]+$`))
	v := &Validator{}
	require.NoError(t, v.ValidateRequestMatcher(op, json.RawMessage(`{"code":"ah2d6b"}`)))
	assert.Error(t, v.ValidateRequestMatcher(op, json.RawMessage(`{"code":"abc"}`)))
}

// TestPatternOption_CompositionBranch reaches the branch-by-branch re-check in
// compositionSatisfied. The anyOf failure is built by hand: a real one comes
// from a VisitJSON that already compiled and cached the branch's pattern on
// the schema, which would hide a missing option on the re-check.
func TestPatternOption_CompositionBranch(t *testing.T) {
	branch := openapi3.NewObjectSchema().
		WithProperty("id", openapi3.NewStringSchema().WithPattern(`^(?=.*r5v2)[a-z0-9]+$`)).
		WithProperty("n", openapi3.NewIntegerSchema())
	anyOf := openapi3.NewAnyOfSchema(branch)
	failure := func(value any) error {
		return &openapi3.SchemaError{Value: value, Schema: anyOf, SchemaField: "anyOf"}
	}
	skip := []string{"/n"}

	good := map[string]any{"id": "ar5v2b", "n": "{{tpl}}"}
	require.NoError(t, filterSkippedErrors(failure(good), skip, nil))
	bad := map[string]any{"id": "abc", "n": "{{tpl}}"}
	assert.Error(t, filterSkippedErrors(failure(bad), skip, nil))
}
