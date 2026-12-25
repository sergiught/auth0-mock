package admin0

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/tidwall/gjson"
)

// A misplaced brace must not drop the rest of the body without a word.
func TestPut_TextAfterTheJSONIs400(t *testing.T) {
	tests := []struct{ method, path, body, code string }{
		{"PUT", "/admin0/claims", `{"a":1},"b":2}`, "invalid_body"},
		{"PUT", "/admin0/claims/mappings", `{"a":"b"},"c":"d"}`, "invalid_body"},
		{"PUT", "/admin0/claims/id-token", `{"a":1},"b":2}`, "invalid_body"},
		{"PUT", "/admin0/claims/users/a", `{"id_token":{}},"access_token":{}}`, "invalid_body"},
		{"PUT", "/admin0/permissions/api", `["a"],["b"]`, "invalid_body"},
		{"PUT", "/admin0/mfa-required", `{"required":true}}`, "invalid_body"},
		{"PUT", "/admin0/mfa/users/alice", `{"required":true},"authenticators":[]}`, "invalid_body"},
		{"PUT", "/admin0/clock", `{"offset":"1h"},"now":"2030-01-01T00:00:00Z"}`, "invalid_clock_request"},
		{"POST", "/admin0/clock/advance", `{"by":"1h"} x`, "invalid_clock_request"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			d := newDeps()
			w := httptest.NewRecorder()
			newRouter(d).ServeHTTP(w, httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body)))

			assert.Equal(t, 400, w.Code)
			assert.Equal(t, tt.code, gjson.Get(w.Body.String(), "errorCode").String())
			assert.Equal(t, "decode body: unexpected data after the JSON value", gjson.Get(w.Body.String(), "message").String())
			assert.Empty(t, d.Claims.Get())
			assert.Empty(t, d.Claims.IDToken())
			assert.Empty(t, d.Claims.Users())
			assert.Empty(t, d.Permissions.All())
			assert.False(t, d.MFA.IsRequired())
			assert.Empty(t, d.MFA.Users())
		})
	}
}

func TestPutMFARequired_UnknownFieldIs400(t *testing.T) {
	d := newDeps()
	d.MFA.SetRequired(true)
	w := httptest.NewRecorder()
	newRouter(d).ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/mfa-required", strings.NewReader(`{"requird":true}`)))

	assert.Equal(t, 400, w.Code)
	assert.Contains(t, gjson.Get(w.Body.String(), "message").String(), `unknown field "requird"`)
	assert.True(t, d.MFA.IsRequired())
}
