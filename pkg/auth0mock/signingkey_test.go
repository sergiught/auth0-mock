package auth0mock_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// publishedKids returns the kids of the JWKS under base, in the order listed.
func publishedKids(t *testing.T, base string) []string {
	t.Helper()
	resp, err := http.Get(base + "/.well-known/jwks.json")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&set))
	kids := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func TestSigningKey_Rotate(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)
	first := publishedKids(t, srv.URL)

	kid, err := c.SigningKey.Rotate(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, first[0], kid)
	assert.Equal(t, []string{kid, first[0]}, publishedKids(t, srv.URL))
}

func TestSigningKey_RotateAndRevoke(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)
	first := publishedKids(t, srv.URL)

	kid, err := c.SigningKey.RotateAndRevoke(t.Context())
	require.NoError(t, err)
	assert.NotEqual(t, first[0], kid)
	assert.Equal(t, []string{kid}, publishedKids(t, srv.URL))
}

func TestSigningKey_NamespaceAndReset(t *testing.T) {
	t.Parallel()
	srv, c := newNamespaceServer(t)
	first := publishedKids(t, srv.URL)
	ns, err := c.Namespace("t1")
	require.NoError(t, err)

	kid, err := ns.SigningKey.Rotate(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{kid, first[0]}, publishedKids(t, ns.BaseURL()))
	assert.Equal(t, first, publishedKids(t, srv.URL))

	require.NoError(t, ns.Reset(t.Context()))
	assert.Equal(t, first, publishedKids(t, ns.BaseURL()))
}

func TestSigningKey_RotateError(t *testing.T) {
	t.Parallel()
	rec, c := newStub(t)
	rec.respond = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }

	kid, err := c.SigningKey.Rotate(t.Context())
	require.Error(t, err)
	assert.Empty(t, kid)
}
