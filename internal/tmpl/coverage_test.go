package tmpl

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse_RejectsMalformedBodies(t *testing.T) {
	_, err := Parse(json.RawMessage(`{"a":`), nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "body is not valid JSON: ")

	_, err = Parse(json.RawMessage(`{"a":1} {"b":2}`), nil, nil)
	assert.EqualError(t, err, "body is not valid JSON: trailing data")
}

func TestParse_PlaceholderErrorInsideArray(t *testing.T) {
	_, err := Parse(json.RawMessage(`{"list":["ok","{{nope}}"]}`), nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nope")
}

func TestPathValues_SegmentMismatchAndBadEscape(t *testing.T) {
	assert.Nil(t, PathValues("/users/{id}", "/users/a/b"))
	assert.Equal(t, map[string]string{"id": "a b"}, PathValues("/users/{id}", "/users/a%20b"))
	assert.Equal(t, map[string]string{"id": "100%zz"}, PathValues("/users/{id}", "/users/100%zz"),
		"an invalid escape falls back to the raw segment")
}
