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

	"github.com/sergiught/auth0-mock/internal/matches"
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
	for _, k := range []string{"client_secret", "password", "client_assertion", "otp", "binding_code", "recovery_code", "password-reset", "re-enter-password"} {
		raw, _ := encodeRequestBody("application/json", []byte(`{"`+k+`":"SECRET"}`), int64(len(k)+13))
		assert.JSONEq(t, `{"`+k+`":"[REDACTED]"}`, string(raw), k)
	}
}

func TestRecord_ResetPasswordForm(t *testing.T) {
	body := "password-reset=SECRET&re-enter-password=SECRET&action=default"
	raw, _ := encodeRequestBody("application/x-www-form-urlencoded", []byte(body), int64(len(body)))
	var s string
	require.NoError(t, json.Unmarshal(raw, &s))
	vals, err := url.ParseQuery(s)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"password-reset": {"[REDACTED]"}, "re-enter-password": {"[REDACTED]"}, "action": {"default"},
	}, vals)
}

func TestRecord_NoSecretLeaks(t *testing.T) {
	marshalled := func(t *testing.T, e Entry) string {
		t.Helper()

		out, err := json.Marshal(e)
		require.NoError(t, err)

		return string(out)
	}

	t.Run("JSON in query value", func(t *testing.T) {
		q := url.Values{"payload": {`{"password":"SECRET"}`}}
		out, err := json.Marshal(Entry{Query: redactQuery(q)})
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET")
	})

	t.Run("JSON in form value", func(t *testing.T) {
		body := "payload=" + url.QueryEscape(`{"password":"SECRET"}`)
		raw, _ := encodeRequestBody("application/x-www-form-urlencoded", []byte(body), int64(len(body)))
		assert.NotContains(t, string(raw), "SECRET")
	})

	t.Run("header names in admin bodies", func(t *testing.T) {
		body := `{"request":{"headers":{"Authorization":"SECRET","Cookie":"SECRET"}},"response":{"headers":{"Set-Cookie":"SECRET"}}}`
		raw, _ := encodeRequestBody("application/json", []byte(body), int64(len(body)))
		assert.NotContains(t, string(raw), "SECRET")
	})

	t.Run("JSON inside strings in containers", func(t *testing.T) {
		body := `{"items":["{\"password\":\"SECRET\"}"]}`
		raw, _ := encodeRequestBody("application/json", []byte(body), int64(len(body)))
		assert.NotContains(t, string(raw), "SECRET")

		got := redactRaw("body", json.RawMessage(body))
		assert.NotContains(t, string(got), "SECRET")
	})

	t.Run("response body", func(t *testing.T) {
		body := `{"client_id":"c","client_secret":"SECRET"}`
		raw, _ := encodeResponseBody("application/json", []byte(body), int64(len(body)))
		assert.NotContains(t, string(raw), "SECRET")
		assert.Contains(t, string(raw), `"client_id":"c"`)

		form := "client_secret=SECRET&x=1"
		raw, _ = encodeResponseBody("application/x-www-form-urlencoded", []byte(form), int64(len(form)))
		assert.NotContains(t, string(raw), "SECRET")

		trunc := `{"client_secret":"SECRET","x":"aaaa`
		raw, truncated := encodeResponseBody("application/json", []byte(trunc), int64(len(trunc))+10)
		assert.NotContains(t, string(raw), "SECRET")
		assert.True(t, truncated)
	})

	t.Run("response tokens are kept", func(t *testing.T) {
		body := `{"access_token":"tok","id_token":"idt","refresh_token":"rt"}`
		raw, _ := encodeResponseBody("application/json", []byte(body), int64(len(body)))
		assert.JSONEq(t, body, string(raw))
	})

	t.Run("token claims", func(t *testing.T) {
		tok := jwt(`{"sub":"u1","nested":{"password":"SECRET"}}`)

		r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+tok)

		e := Entry{Path: "/userinfo", Status: 200}
		summarize(&e, r, nil, true, nil, true)
		assert.NotContains(t, marshalled(t, e), "SECRET")
		assert.Equal(t, "u1", e.TokenClaims["request"]["sub"])

		e = Entry{Path: "/oauth/token", Status: 200}
		summarize(&e, httptest.NewRequest(http.MethodPost, "/oauth/token", nil), nil, true, []byte(`{"access_token":"`+tok+`"}`), true)
		assert.NotContains(t, marshalled(t, e), "SECRET")
	})
}

func TestRecord_SummariesAndMalformedJSON(t *testing.T) {
	t.Run("malformed JSON in a string", func(t *testing.T) {
		body := `{"payload":"{\"password\":\"SECRET\""}`
		raw, _ := encodeRequestBody("application/json", []byte(body), int64(len(body)))
		assert.NotContains(t, string(raw), "SECRET")
	})

	t.Run("client id and grant type", func(t *testing.T) {
		body := "client_id=" + url.QueryEscape(`{"password":"SECRET"}`) + "&grant_type=" + url.QueryEscape(`{"password":"SECRET"}`)
		r := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
		e := Entry{Path: "/oauth/token", Status: 200}
		summarize(&e, r, []byte(body), true, nil, true)

		out, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET")
	})

	t.Run("error fields", func(t *testing.T) {
		resp := `{"error":"{\"password\":\"SECRET\"}","message":"{\"client_secret\":\"SECRET\""}`
		e := Entry{Path: "/api/v2/x", Status: 400}
		summarize(&e, httptest.NewRequest(http.MethodGet, "/api/v2/x", nil), nil, true, []byte(resp), true)

		out, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET")

		resp = `{"error_description":"{\"password\":\"SECRET\"}"}`
		e = Entry{Path: "/api/v2/x", Status: 400}
		summarize(&e, httptest.NewRequest(http.MethodGet, "/api/v2/x", nil), nil, true, []byte(resp), true)

		out, err = json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET")
	})

	t.Run("basic auth username is unescaped", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
		r.SetBasicAuth("client%2Bid", "pw")

		e := Entry{Path: "/oauth/token", Status: 200}
		summarize(&e, r, nil, true, nil, true)
		assert.Equal(t, "client+id", e.ClientID)
	})
}

func TestRecord_NestedEscapedKeysInFallbackScan(t *testing.T) {
	bodies := []string{
		`{"payload":"{\"client\\u005fsecret\":\"SECRET\"}"`,
		`{"a":"{\"b\":\"{\\\"client\\\\\\u005fsecret\\\":\\\"SECRET\\\"}\"}"`,
	}

	for _, b := range bodies {
		raw, _ := encodeRequestBody("application/json", []byte(b), int64(len(b))+100)

		out, err := json.Marshal(Entry{RequestBody: raw})
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET", b)

		raw, _ = encodeResponseBody("application/json", []byte(b), int64(len(b))+100)

		out, err = json.Marshal(Entry{ResponseBody: raw})
		require.NoError(t, err)
		assert.NotContains(t, string(out), "SECRET", b)
	}
}

func TestRecord_FormNamesAndPrefixedJSON(t *testing.T) {
	for _, b := range []string{`{"client_secret":"SECRET"}`, `{"client_secret":"SECRET"`} {
		raw, _ := encodeRequestBody("application/x-www-form-urlencoded", []byte(b), int64(len(b)))
		assert.NotContains(t, string(raw), "SECRET", b)

		raw, _ = encodeResponseBody("application/x-www-form-urlencoded", []byte(b), int64(len(b)))
		assert.NotContains(t, string(raw), "SECRET", b)
	}

	resp := `{"error":"unsupported_grant_type","error_description":"grant_type {\"password\":\"SECRET\"} is not supported"}`
	e := Entry{Path: "/oauth/token", Status: 400}
	e.ResponseBody, _ = encodeResponseBody("application/json", []byte(resp), int64(len(resp)))
	summarize(&e, httptest.NewRequest(http.MethodPost, "/oauth/token", nil), nil, true, []byte(resp), true)

	out, err := json.Marshal(e)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")

	assert.Equal(t, "Wrong email or password.", redactJSONValue("Wrong email or password."))
}

func TestRecord_FormWithEmbeddedNameWithheldWhole(t *testing.T) {
	b := `{"password":"prefix&TAILSECRET"}`
	ct := "application/x-www-form-urlencoded"

	req, _ := encodeRequestBody(ct, []byte(b), int64(len(b)))
	resp, _ := encodeResponseBody(ct, []byte(b), int64(len(b)))

	out, err := json.Marshal(Entry{RequestBody: req, ResponseBody: resp})
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.JSONEq(t, `"`+withheldBody+`"`, string(req))
	assert.JSONEq(t, `"`+withheldBody+`"`, string(resp))
}

func TestRecord_MalformedFormsAndQueriesWithheld(t *testing.T) {
	const raw = `{"password":"prefix%ZZ&TAILSECRET"}`

	check := func(t *testing.T, e Entry) {
		t.Helper()

		out, err := json.Marshal(e)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "TAILSECRET")
		assert.NotContains(t, string(out), "prefix")
	}

	ct := "application/x-www-form-urlencoded"
	req, _ := encodeRequestBody(ct, []byte(raw), int64(len(raw)))
	check(t, Entry{RequestBody: req})

	resp, _ := encodeResponseBody(ct, []byte(raw), int64(len(raw)))
	check(t, Entry{ResponseBody: resp})

	check(t, Entry{Query: redactRawQuery(raw)})

	// Well-formed input keeps the per-field behaviour.
	body := "client_id=x&client_secret=y"
	req, _ = encodeRequestBody(ct, []byte(body), int64(len(body)))
	assert.JSONEq(t, `"client_id=x&client_secret=%5BREDACTED%5D"`, string(req))
	assert.Equal(t, url.Values{"password": {"[REDACTED]"}}, redactRawQuery("password=x"))
}

func TestRecord_SensitiveNameOutsideParameterNameWithheld(t *testing.T) {
	const raw = `{"note":"a=b","password":"SECRET"}`

	ct := "application/x-www-form-urlencoded"
	req, _ := encodeRequestBody(ct, []byte(raw), int64(len(raw)))
	resp, _ := encodeResponseBody(ct, []byte(raw), int64(len(raw)))

	out, err := json.Marshal(Entry{RequestBody: req, ResponseBody: resp, Query: redactRawQuery(raw)})
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")

	// A sensitive word inside a benign value is withheld too.
	assert.Equal(t, url.Values{withheldBody: {"[REDACTED]"}}, redactRawQuery("note=reset+your+password"))
	assert.True(t, unreliableForm("note=reset+your+password"))
	assert.False(t, unreliableForm("client_id=x&client_secret=y"))
}

func TestRecord_ValueThatIsOnlyAFieldNameIsKept(t *testing.T) {
	assert.False(t, unreliableForm("grant_type=password&client_id=c"))
	assert.True(t, unreliableForm(`{"password":"SECRET=password`))
}

func TestRecord_NearMissArraysAndExactClaimNumbers(t *testing.T) {
	got := redactRaw("query.q", json.RawMessage(`["https://app/cb?password=SECRET","other"]`))

	out, err := json.Marshal(Entry{NearMisses: []matches.NearMiss{{Differences: []matches.Difference{{Field: "query.q", Got: got}}}}})
	require.NoError(t, err)
	assert.NotContains(t, string(out), "SECRET")
	assert.Contains(t, string(out), "other")

	tok := jwt(`{"sub":"u1","id":9007199254740993}`)
	r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+tok)

	e := Entry{Path: "/userinfo", Status: 200}
	summarize(&e, r, nil, true, []byte(`{"access_token":"`+tok+`"}`), true)

	out, err = json.Marshal(e)
	require.NoError(t, err)
	assert.Contains(t, string(out), "9007199254740993")
}

func TestRedactPathText(t *testing.T) {
	for in, want := range map[string]string{
		"body.user_metadata.password.SECRET":         "body.user_metadata.password.[REDACTED]",
		"body.user_metadata.password.p@ss/wörd":      "body.user_metadata.password.[REDACTED]",
		"body.password.p@ss wörd rest":               "body.password.[REDACTED]",
		"password[0]":                                "password.[REDACTED]",
		"password.p@ss wörd rest":                    "password.[REDACTED]",
		"differed on body.a.client_secret.X, body.b": "differed on body.a.client_secret.[REDACTED]",
		"body.items[0].password.x.y":                 "body.items[0].password.[REDACTED]",
		"headers.Authorization.Bearer":               "headers.Authorization.[REDACTED]",
		"body.PASSWORD.x":                            "body.PASSWORD.[REDACTED]",
		"body.user_metadata.password. SECRET":        "body.user_metadata.password.[REDACTED]",
		"body.user_metadata.password.\tSECRET":       "body.user_metadata.password.[REDACTED]",
		"body.password.":                             "body.password.[REDACTED]",
		"password. Retry":                            "password. Retry",
		"the password. is":                           "the password. is",
		"body.password":                              "body.password",
		"body.user.name":                             "body.user.name",
		"Wrong email or password.":                   "Wrong email or password.",
		"password. Please retry":                     "password. Please retry",
		"the password is wrong":                      "the password is wrong",
		"mypassword.x":                               "mypassword.x",
		"no registered match POST /api/v2/users":     "no registered match POST /api/v2/users",
		"":                                           "",
	} {
		assert.Equal(t, want, redactPathText(in), in)
	}
}

func TestRedactAssignments(t *testing.T) {
	for in, want := range map[string]string{
		"https://app/cb?password=SECRET":   "https://app/cb?password=[REDACTED]",
		"/bye?password=SECRET":             "/bye?password=[REDACTED]",
		"a=1&password=SECRET&b=2":          "a=1&password=[REDACTED]",
		"https://app/cb?password='SECRET'": "https://app/cb?password=[REDACTED]",
		"password=prefix,TAILSECRET":       "password=[REDACTED]",
		"password=prefix;TAILSECRET":       "password=[REDACTED]",
		`x password="SECRET"`:              "x password=[REDACTED]",
		"password=[REDACTED]SECRET":        "password=[REDACTED]",
		"password=[REDACTED]&x=SECRET":     "password=[REDACTED]",
		"x Password = SECRET y":            "x Password = [REDACTED]",
		"cb?client_secret=a;b":             "cb?client_secret=[REDACTED]",
		"password=[REDACTED]":              "password=[REDACTED]",
		"client%5Fsecret=X":                withheldBody,
		"cb?password%3DX":                  withheldBody,
		"cb?client\\u005fsecret=X":         withheldBody,
		"xpassword=SECRET":                 "xpassword=SECRET",
		"Wrong email or password.":         "Wrong email or password.",
		"password: too short":              "password: too short",
		"the password is wrong":            "the password is wrong",
		"https://app/cb?code=abc&state=s1": "https://app/cb?code=abc&state=s1",
	} {
		got, withheld := redactAssignments(in)
		assert.Equal(t, want, got, in)
		assert.Equal(t, want == withheldBody, withheld, in)
	}
}
