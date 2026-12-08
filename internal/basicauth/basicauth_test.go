package basicauth_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/sergiught/auth0-mock/internal/basicauth"
)

func enc(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParse(t *testing.T) {
	tests := map[string]struct {
		header     string
		id, secret string
		ok         bool
	}{
		"plain":              {"Basic " + enc("cid:sec"), "cid", "sec", true},
		"extra spaces":       {"  Basic  " + enc("cid:sec") + " ", "cid", "sec", true},
		"lowercase scheme":   {"basic " + enc("cid:sec"), "cid", "sec", true},
		"trailing tab":       {"Basic " + enc("cid:sec") + "\t", "cid", "sec", true},
		"empty secret":       {"Basic " + enc("cid:"), "cid", "", true},
		"percent encoded id": {"Basic " + enc("a%40b%3Ac:s%2Bx"), "a@b:c", "s+x", true},
		"bad escape kept":    {"Basic " + enc("a%zz:b"), "a%zz", "b", true},
		"missing colon":      {"Basic " + enc("cid"), "", "", false},
		"bad base64":         {"Basic !!!", "", "", false},
		"other scheme":       {"Bearer abc", "", "", false},
		"no credential":      {"Basic", "", "", false},
		"absent":             {"", "", "", false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}

			id, secret, ok := basicauth.Parse(r)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.id, id)
			assert.Equal(t, tc.secret, secret)
		})
	}
}
