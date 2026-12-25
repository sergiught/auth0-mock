package admin0

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

func signingKeyDeps(t *testing.T) Deps {
	t.Helper()
	d := newDeps()
	d.Keys = testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	return d
}

func TestRotateSigningKey(t *testing.T) {
	tests := []struct {
		name, body string
		published  int
	}{
		{"no body", "", 2},
		{"empty object", `{}`, 2},
		{"revoke previous", `{"revokePrevious":true}`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := signingKeyDeps(t)
			boot := d.Keys.KeyID()
			w := httptest.NewRecorder()
			newRouter(d).ServeHTTP(w, httptest.NewRequest("POST", "/admin0/signing-key/rotate", strings.NewReader(tt.body)))

			require.Equal(t, 200, w.Code, w.Body.String())
			var got struct {
				Kid       string   `json:"kid"`
				Published []string `json:"published"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
			assert.NotEqual(t, boot, got.Kid)
			assert.Equal(t, d.Keys.KeyID(), got.Kid)
			require.Len(t, got.Published, tt.published)
			assert.Equal(t, got.Kid, got.Published[0])
			if tt.published == 2 {
				assert.Equal(t, boot, got.Published[1])
			}
		})
	}
}

func TestRotateSigningKey_Rejects(t *testing.T) {
	tests := []struct{ name, body, msg string }{
		{"unknown field", `{"revoke":true}`, "revoke"},
		{"not json", `{`, "decode body"},
		{"data after the object", `{}{}`, "decode body"},
		{"junk after the object", `{} x`, "decode body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := signingKeyDeps(t)
			boot := d.Keys.KeyID()
			w := httptest.NewRecorder()
			newRouter(d).ServeHTTP(w, httptest.NewRequest("POST", "/admin0/signing-key/rotate", strings.NewReader(tt.body)))

			require.Equal(t, 400, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "invalid_body")
			assert.Contains(t, w.Body.String(), "decode body: ")
			assert.Contains(t, w.Body.String(), tt.msg)
			assert.Equal(t, boot, d.Keys.KeyID())
		})
	}
}

// Not parallel: it replaces the global random source.
func TestRotateSigningKey_KeyGenerationFails(t *testing.T) {
	d := signingKeyDeps(t)
	boot := d.Keys.KeyID()
	router := newRouter(d)
	t.Setenv("GODEBUG", "cryptocustomrand=1") // Without it, Go 1.26 and newer ignore rand.Reader here.
	source := rand.Reader
	t.Cleanup(func() { rand.Reader = source })
	rand.Reader = iotest.ErrReader(errors.New("no random data"))

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/signing-key/rotate", nil))

	require.Equal(t, 500, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "internal_error")
	assert.Equal(t, boot, d.Keys.KeyID(), "the earlier key must keep signing")
}
