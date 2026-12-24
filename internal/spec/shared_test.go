package spec

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
)

var loadShared = sync.OnceValues(func() (*Spec, error) { return Load(api.ManagementOpenAPIJSON) })

// sharedDoc returns the embedded spec, parsed once per test binary. Callers
// must not modify it.
func sharedDoc(t testing.TB) *Spec {
	t.Helper()
	s, err := loadShared()
	require.NoError(t, err)
	return s
}
