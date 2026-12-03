package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/spec"
)

// The default store logs the seed entries Load skips.
func TestNewMgmtStoreLogsSkippedSeedConnections(t *testing.T) {
	s, err := spec.Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	v, err := spec.NewValidator(s)
	require.NoError(t, err)
	var logs strings.Builder
	_, store := newMgmtStore(true, s, v, time.Now, zerolog.New(&logs))
	require.NoError(t, store.Load(map[string]json.RawMessage{
		"organizations": json.RawMessage(`[{"id":"org_1","name":"acme","enabled_connections":[{"connection_id":"con_x"}]}]`),
	}))
	assert.Contains(t, logs.String(), "con_x")
}
