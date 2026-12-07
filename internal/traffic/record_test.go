package traffic

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecord_RequestBody(t *testing.T) {
	enc := func(ct, body string) (json.RawMessage, bool) {
		return encodeRequestBody(ct, []byte(body), int64(len(body)))
	}

	raw, trunc := enc("application/json", "")
	assert.Nil(t, raw)
	assert.False(t, trunc)

	raw, _ = enc("application/json", `{"a":{"password":"p"},"client_secret":"s","x":1}`)
	assert.JSONEq(t, `{"a":{"password":"[REDACTED]"},"client_secret":"[REDACTED]","x":1}`, string(raw))

	raw, _ = enc("application/x-www-form-urlencoded", "client_id=c&client_secret=s&grant_type=password&password=p")

	var s string
	require.NoError(t, json.Unmarshal(raw, &s))

	vals, err := url.ParseQuery(s)
	require.NoError(t, err)
	assert.Equal(t, "[REDACTED]", vals.Get("client_secret"))
	assert.Equal(t, "[REDACTED]", vals.Get("password"))
	assert.Equal(t, "c", vals.Get("client_id"))

	raw, _ = enc("application/json", `{"client_secret":"s"`)
	assert.JSONEq(t, `"[unparseable body withheld]"`, string(raw))

	raw, _ = enc("application/x-www-form-urlencoded", "client%5Fsecret=SECRET1&x=%zz&client_id=c")
	assert.NotContains(t, string(raw), "SECRET1")
	assert.Contains(t, string(raw), "client_secret=%5BREDACTED%5D")

	raw, _ = enc("application/json", `{"client\u005fsecret":"SECRET2",}`)
	assert.JSONEq(t, `"[unparseable body withheld]"`, string(raw))

	raw, _ = enc("text/plain", "client%5Fsecret=SECRET3")
	assert.JSONEq(t, `"[unparseable body withheld]"`, string(raw))

	raw, _ = enc("application/json", `{"a":1`)
	assert.JSONEq(t, `"{\"a\":1"`, string(raw))

	big := "a=" + strings.Repeat("x", 17*1024-2)
	raw, trunc = encodeRequestBody("application/x-www-form-urlencoded", []byte(big)[:MaxBody+1], int64(len(big)))
	assert.JSONEq(t, `"[17408 bytes, application/x-www-form-urlencoded, too large to record]"`, string(raw))
	assert.True(t, trunc)

	raw, _ = enc("image/png", "12345")
	assert.JSONEq(t, `"[5 bytes, image/png]"`, string(raw))

	raw, _ = enc("multipart/form-data; boundary=x", "client_secret=s")
	assert.JSONEq(t, `"[15 bytes, multipart/form-data]"`, string(raw))
}

func jwt(payload string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"none"}`)) + "." + e([]byte(payload)) + ".sig"
}

func TestRecord_Summary(t *testing.T) {
	sum := func(r *http.Request, body string, status int, resp string) Entry {
		e := Entry{Path: r.URL.Path, Status: status}
		summarize(&e, r, []byte(body), true, []byte(resp), true)

		return e
	}

	r := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	e := sum(r, "grant_type=client_credentials&client_id=c", 200, "")
	assert.Equal(t, "client_credentials", e.GrantType)
	assert.Equal(t, "c", e.ClientID)

	e = sum(r, `{"grant_type":"password","client_id":"j"}`, 200, "")
	assert.Equal(t, "password", e.GrantType)
	assert.Equal(t, "j", e.ClientID)

	r2 := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	r2.SetBasicAuth("c2", "secret")
	e = sum(r2, "grant_type=client_credentials", 200, "")
	assert.Equal(t, "c2", e.ClientID)

	e = sum(r, "", 403, `{"error":"mfa_required","error_description":"Multifactor authentication required","mfa_token":"t"}`)
	assert.Equal(t, "mfa_required", e.Error)
	assert.Equal(t, "Multifactor authentication required", e.ErrorDescription)

	rm := httptest.NewRequest(http.MethodGet, "/api/v2/users", nil)
	e = sum(rm, "", 404, `{"statusCode":404,"error":"Not Found","message":"no stub"}`)
	assert.Equal(t, "Not Found", e.Error)
	assert.Equal(t, "no stub", e.ErrorDescription)

	e = sum(rm, "", 200, `{"error":"x"}`)
	assert.Empty(t, e.Error)
	assert.Empty(t, e.ErrorDescription)
}

func TestRecord_TokenClaims(t *testing.T) {
	tok := jwt(`{"sub":"u1"}`)

	r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+tok)

	e := Entry{Path: "/userinfo", Status: 200}
	summarize(&e, r, nil, true, nil, true)
	assert.Equal(t, "u1", e.TokenClaims["request"]["sub"])

	r = httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	resp := `{"access_token":"` + tok + `","id_token":"` + jwt(`{"sub":"u2"}`) + `"}`
	e = Entry{Path: "/oauth/token", Status: 200}
	summarize(&e, r, nil, true, []byte(resp), true)
	assert.Equal(t, "u1", e.TokenClaims["accessToken"]["sub"])
	assert.Equal(t, "u2", e.TokenClaims["idToken"]["sub"])

	e = Entry{Path: "/oauth/token", Status: 200}
	summarize(&e, r, nil, true, []byte(`{"access_token":"opaque"}`), true)
	assert.Nil(t, e.TokenClaims)

	e = Entry{Path: "/oauth/token", Status: 200}
	summarize(&e, r, nil, true, []byte(resp), false)
	assert.Nil(t, e.TokenClaims)
}

func TestRecord_SensitiveNames(t *testing.T) {
	for _, k := range []string{"client_secret", "password", "client_assertion", "otp", "binding_code", "recovery_code"} {
		raw, _ := encodeRequestBody("application/json", []byte(`{"`+k+`":"SECRET"}`), int64(len(k)+13))
		assert.JSONEq(t, `{"`+k+`":"[REDACTED]"}`, string(raw), k)
	}
}
