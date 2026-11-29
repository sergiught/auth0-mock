package mgmtstore

import (
	"flag"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/spec"
)

var update = flag.Bool("update", false, "rewrite testdata/classification.golden")

var shared struct {
	once sync.Once
	e    *Engine
	s    *spec.Spec
	v    *spec.Validator
	err  error
}

// loadShared builds the spec, validator and engine once per test binary.
func loadShared(t *testing.T) (*Engine, *spec.Spec, *spec.Validator) {
	t.Helper()
	shared.once.Do(func() {
		shared.s, shared.err = spec.Load(api.ManagementOpenAPIJSON)
		if shared.err != nil {
			return
		}
		shared.v, shared.err = spec.NewValidator(shared.s)
		if shared.err != nil {
			return
		}
		shared.e = NewEngine(shared.s, shared.v)
	})
	require.NoError(t, shared.err)
	return shared.e, shared.s, shared.v
}

func loadEngine(t *testing.T) (*Engine, *spec.Spec) {
	t.Helper()
	e, s, _ := loadShared(t)
	return e, s
}

func TestClassification(t *testing.T) {
	e, _ := loadEngine(t)
	lines := e.Describe()
	got := strings.Join(lines, "\n") + "\n"

	const golden = "testdata/classification.golden"
	if *update {
		require.NoError(t, os.WriteFile(golden, []byte(got), 0o644))
	}
	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.Equal(t, string(want), got)
	assert.Len(t, lines, 485)

	has := func(line string) {
		t.Helper()
		assert.Contains(t, lines, line)
	}
	has("POST\t/api/v2/users\tcreate\tid=user_id")
	has("GET\t/api/v2/organizations/{id}/invitations/{invitation_id}\tread\tid=id\tparent=/organizations/{id}")
	has("PATCH\t/api/v2/tenants/settings\tsettings-merge")
	has("GET\t/api/v2/users/{id}/roles\tlink-list\tlink=user-roles")
	has("POST\t/api/v2/event-streams/{id}/redeliver\tstub")
	has("GET\t/api/v2/sessions/{id}\tstub")
	has("PATCH\t/api/v2/refresh-tokens/{id}\tstub")
	has("GET\t/api/v2/self-service-profiles/{id}/custom-text/{language}/{page}\tsettings-read\tparent=/self-service-profiles/{id}")
	has("PATCH\t/api/v2/actions/triggers/{triggerId}/bindings\tstub")
}
