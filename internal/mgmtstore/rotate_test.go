package mgmtstore

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRotateSecret(t *testing.T) {
	h := newHarness(t)
	code, _, _ := h.do("POST", "/api/v2/clients", "", `{"name":"app","client_id":"c1","client_secret":"s3"}`)
	require.Equal(t, 201, code)
	require.True(t, h.s.ClientSecretOK("c1", "s3"))

	code, rotated, _ := h.do("POST", "/api/v2/clients/c1/rotate-secret", "", "")
	require.Equal(t, 200, code)
	secret, _ := rotated["client_secret"].(string)
	assert.Len(t, secret, 64)
	assert.NotEqual(t, "s3", secret)
	assert.Equal(t, "app", rotated["name"])
	assert.Equal(t, "c1", rotated["client_id"])

	code, got, _ := h.do("GET", "/api/v2/clients/c1", "", "")
	require.Equal(t, 200, code)
	assert.Equal(t, secret, got["client_secret"])
	assert.False(t, h.s.ClientSecretOK("c1", "s3"))
	assert.True(t, h.s.ClientSecretOK("c1", secret))

	exported, err := json.Marshal(h.s.Export())
	require.NoError(t, err)
	assert.Contains(t, string(exported), secret)

	code, errBody, _ := h.do("POST", "/api/v2/clients/nope/rotate-secret", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "inexistent_client", errBody["errorCode"])
	assert.Equal(t, "The client does not exist", errBody["message"])
}
