package spec

import (
	"errors"
	"net/http/httptest"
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
	assert.NotEmpty(t, got)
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
	assert.Error(t, v.ValidateResponse(getOp, 404, nil, []byte(`{"unexpected":true}`)), "an error body must match the envelope")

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
