package seed_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/seed"
)

func TestParse_RejectsMalformedDocuments(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"composite key", "? [a, b]\n: 1\n", "yaml: invalid map key"},
		{"merged duplicate key", "base: &b {1: x}\nm:\n  <<: *b\n  \"1\": y\n", `duplicate key "1" after conversion to text`},
		{"syntax error", "a: [1\n", "yaml: line 1: did not find expected ',' or ']'"},
		{"unknown anchor", "key: *nope\n", "yaml: unknown anchor 'nope' referenced"},
		{"second document", "a: 1\n---\nb: 2\n", "seed file must contain a single YAML document"},
		{"not a mapping", "- 1\n- 2\n", "the seed file must be a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := seed.Parse([]byte(tc.in), newValidator(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
