package spec

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConciseSchemaError(t *testing.T) {
	assert.Equal(t, "", ConciseSchemaError(nil))
	assert.Equal(t, "first", ConciseSchemaError(errors.New("first\nSchema:\n  {}")))
	assert.Equal(t, "single line", ConciseSchemaError(errors.New("single line")))

	schema := &openapi3.Schema{
		Type:       &openapi3.Types{"object"},
		Required:   []string{"id"},
		Properties: openapi3.Schemas{"n": openapi3.NewSchemaRef("", &openapi3.Schema{Type: &openapi3.Types{"integer"}})},
	}

	err := schema.VisitJSON(map[string]any{"n": "x"}, openapi3.MultiErrors())
	require.Error(t, err)
	got := ConciseSchemaError(err)
	assert.Contains(t, got, `"/n": `)
	assert.Contains(t, got, `"id"`)
	assert.Contains(t, got, "; ", "failures are joined with a semicolon")
	assert.NotContains(t, got, "\n")
	assert.NotContains(t, got, "Schema:")

	err = schema.VisitJSON("not-an-object")
	require.Error(t, err)
	got = ConciseSchemaError(err)
	assert.Equal(t, "value must be an object", got)
	assert.NotContains(t, got, "\n", "a root-level failure has no pointer prefix and no verbose block")

	empty := &openapi3.SchemaError{Value: 1, Schema: schema, SchemaField: "type"}
	assert.NotContains(t, ConciseSchemaError(empty), "\n")
}

func TestLoad_BasePathWithoutServerOrScheme(t *testing.T) {
	const noServers = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	s, err := Load([]byte(noServers))
	require.NoError(t, err)
	assert.Equal(t, "", s.BasePath)

	const relServer = `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"/api/v9"}],"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	s, err = Load([]byte(relServer))
	require.NoError(t, err)
	assert.Equal(t, "/api/v9", s.BasePath)
}

func TestOperations_StopsWhenConsumerBreaks(t *testing.T) {
	s, _, _ := loadMinSpec(t)
	n := 0
	for range s.Operations() {
		n++
		break
	}
	assert.Equal(t, 1, n)
}

func TestValidator_ValidateRequest_UnroutablePath(t *testing.T) {
	s, getOp, _ := loadMinSpec(t)
	v, err := NewValidator(s)
	require.NoError(t, err)

	err = v.ValidateRequest(httptest.NewRequest("GET", "/api/v2/nowhere", nil), getOp)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "route: ")
}

func TestValidator_ValidateResponse_Errors(t *testing.T) {
	s, getOp, _ := loadMinSpec(t)
	v, err := NewValidator(s)
	require.NoError(t, err)

	assert.EqualError(t, v.ValidateResponse(getOp, 500, nil, nil), "status 500 not declared")
	assert.NoError(t, v.ValidateResponse(getOp, 404, nil, nil), "an empty error body needs no envelope")
	envErr := v.ValidateResponse(getOp, 404, nil, []byte(`{"unexpected":true}`))
	require.Error(t, envErr, "an error body must match the envelope")
	// The message carries the verbose schema dump, so pin each failure line.
	assert.True(t, strings.HasPrefix(envErr.Error(), `error envelope: property "unexpected" is unsupported`), envErr.Error())
	for _, missing := range []string{"statusCode", "error", "message"} {
		assert.Contains(t, envErr.Error(), `Error at "/`+missing+`": property "`+missing+`" is missing`)
	}

	err = v.ValidateResponse(getOp, 200, nil, []byte("not json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "body json: ")
}

func TestValidator_ValidateEventStreamPayload_Errors(t *testing.T) {
	s, getOp, _ := loadMinSpec(t)
	v, err := NewValidator(s)
	require.NoError(t, err)

	assert.EqualError(t, v.ValidateEventStreamPayload(getOp, 500, []byte(`{}`)), "status 500 not declared")
	assert.EqualError(t, v.ValidateEventStreamPayload(getOp, 404, []byte(`{}`)), "status 404 declares no content")
	assert.EqualError(t, v.ValidateEventStreamPayload(getOp, 200, []byte(`{}`)), "status 200 has no text/event-stream schema")
}

func TestValidator_ValidateRegistration_BodyErrors(t *testing.T) {
	s, getOp, postOp := loadMinSpec(t)
	v, err := NewValidator(s)
	require.NoError(t, err)

	assert.EqualError(t, v.ValidateRegistration(postOp, 201, []byte(`{"id":"x"}`)),
		"status 201 declares no body but a body was provided")

	err = v.ValidateRegistration(getOp, 200, []byte("not json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "body json: ")
}

func TestValidator_ValidateRequestMatcher_Errors(t *testing.T) {
	s, getOp, postOp := loadMinSpec(t)
	v, err := NewValidator(s)
	require.NoError(t, err)

	assert.EqualError(t, v.ValidateRequestMatcher(getOp, []byte(`{"a":1}`)),
		"operation getWidget declares no request body")

	err = v.ValidateRequestMatcher(postOp, []byte("not json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matcher body json: ")
}

const compositionSpec = `{
  "openapi": "3.0.0",
  "info": {"title":"t","version":"1"},
  "servers": [{"url":"http://x/api/v2"}],
  "paths": {
    "/all": {"get": {"operationId":"all","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{
      "allOf":[
        {"type":"object","properties":{"a":{"type":"string"}}},
        {"type":"object","properties":{"b":{"type":"integer"}}}
      ]}}}}}}},
    "/one": {"get": {"operationId":"one","responses":{"200":{"description":"ok","content":{"application/json":{"schema":{
      "oneOf":[
        {"type":"object","properties":{"n":{"type":"integer"}}},
        {"type":"object","properties":{"n":{"type":"integer"},"m":{"type":"string"}}}
      ]}}}}}}}
  }
}`

func compositionOps(t *testing.T) (*Validator, Operation, Operation) {
	t.Helper()
	s, err := Load([]byte(compositionSpec))
	require.NoError(t, err)
	v, err := NewValidator(s)
	require.NoError(t, err)
	var all, one Operation
	for op := range s.Operations() {
		if op.Op.OperationID == "all" {
			all = op
		} else {
			one = op
		}
	}
	return v, all, one
}

func TestCompositionDeferral_AllOfNeedsEveryBranchSatisfied(t *testing.T) {
	v, all, _ := compositionOps(t)
	body := []byte(`{"a":1,"b":"x"}`)

	require.Error(t, v.ValidateRegistrationDeferring(all, 200, body, nil, nil), "both branches fail without deferral")
	// Skipping only /a leaves the second branch failing at /b: not satisfied.
	assert.Error(t, v.ValidateRegistrationDeferring(all, 200, body, []string{"/a"}, nil))
	// Skipping both fields satisfies every branch.
	assert.NoError(t, v.ValidateRegistrationDeferring(all, 200, body, []string{"/a", "/b"}, nil))
}

func TestCompositionDeferral_OneOfAmbiguityAndRebase(t *testing.T) {
	v, _, one := compositionOps(t)

	// Both branches accept {"n":1} as is, so the oneOf fails and a deferred
	// field cannot pick between them.
	assert.Error(t, v.ValidateRegistrationDeferring(one, 200, []byte(`{"n":1}`), nil, []string{"/m"}))

	// Deferring the whole value (a text pointer equal to the union's own
	// location) is rebased to "" inside each branch; a type mismatch still
	// counts, so a wrong-typed field keeps failing.
	assert.Error(t, v.ValidateRegistrationDeferring(one, 200, []byte(`{"n":"x"}`), nil, []string{""}))
	// Skip pointers outside the union's location do not apply to it.
	assert.Error(t, v.ValidateRegistrationDeferring(one, 200, []byte(`{"n":"x"}`), []string{"/other"}, nil))
	// Skipping the failing field decides it: neither branch passes outright.
	assert.NoError(t, v.ValidateRegistrationDeferring(one, 200, []byte(`{"n":"x"}`), []string{"/n"}, nil))
}

func TestCompositionSatisfied_WithoutSchemaIsFalse(t *testing.T) {
	se := &openapi3.SchemaError{Value: 1, SchemaField: "anyOf"}
	assert.False(t, compositionSatisfied(se, []string{"/x"}, nil))
	assert.Error(t, filterSkippedErrors(se, []string{"/x"}, nil))
}

func TestRebase(t *testing.T) {
	assert.Equal(t, []string{"", "/b"}, rebase([]string{"/a", "/a/b", "/c"}, "/a"))
	assert.Nil(t, rebase([]string{"/x"}, "/a"))
	assert.Equal(t, []string{""}, rebase([]string{""}, ""))
}

func TestCompositionSatisfied_HandBuilt(t *testing.T) {
	branch := openapi3.NewObjectSchema().WithProperty("n", openapi3.NewIntegerSchema())

	t.Run("pointers outside the composition do not apply", func(t *testing.T) {
		se := &openapi3.SchemaError{Value: map[string]any{"n": "x"}, Schema: openapi3.NewAnyOfSchema(branch), SchemaField: "anyOf"}
		assert.False(t, compositionSatisfied(se, []string{"/elsewhere"}, nil))
		assert.True(t, compositionSatisfied(se, []string{"/n"}, nil))
	})

	t.Run("an unresolved branch is ignored", func(t *testing.T) {
		anyOf := &openapi3.Schema{AnyOf: openapi3.SchemaRefs{{Value: nil}, {Value: branch}}}
		se := &openapi3.SchemaError{Value: map[string]any{"n": "x"}, Schema: anyOf, SchemaField: "anyOf"}
		assert.True(t, compositionSatisfied(se, []string{"/n"}, nil), "the resolved branch still decides")

		none := &openapi3.Schema{AnyOf: openapi3.SchemaRefs{{Value: nil}}}
		se = &openapi3.SchemaError{Value: map[string]any{"n": "x"}, Schema: none, SchemaField: "anyOf"}
		assert.False(t, compositionSatisfied(se, []string{"/n"}, nil), "no branch passed")
	})
}

func TestFilterSkippedErrors_NestedCompositionIgnoresOtherLocations(t *testing.T) {
	branch := openapi3.NewObjectSchema().WithProperty("n", openapi3.NewIntegerSchema())
	root := openapi3.NewObjectSchema().WithProperty("p", openapi3.NewAnyOfSchema(branch).NewRef().Value)
	value := map[string]any{"p": map[string]any{"n": "x"}}

	err := root.VisitJSON(value, openapi3.MultiErrors())
	require.Error(t, err)

	// /q is neither at nor under the composition at /p: nothing to re-check.
	assert.Error(t, filterSkippedErrors(err, []string{"/q"}, nil))
	// /p/n sits under it and decides the branch.
	assert.NoError(t, filterSkippedErrors(err, []string{"/p/n"}, nil))
}
