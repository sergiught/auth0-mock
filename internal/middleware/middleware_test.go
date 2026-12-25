package middleware

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/journal"
)

func TestRecovery_TurnsPanicInto500(t *testing.T) {
	log := zerolog.New(io.Discard)
	h := Recovery(log)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		panic("boom")
	}))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
	assert.Equal(t, 500, w.Code)
}

func TestRequestID_GeneratesWhenAbsent(t *testing.T) {
	var seen string
	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = RequestIDFromContext(r.Context())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/x", nil))
	assert.NotEmpty(t, seen)
	assert.Equal(t, seen, w.Header().Get("X-Request-Id"))
}

func TestRequestID_PassesIncomingHeader(t *testing.T) {
	var seen string
	h := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = RequestIDFromContext(r.Context())
	}))
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("X-Request-Id", "abc-123")
	h.ServeHTTP(w, req)
	assert.Equal(t, "abc-123", seen)
}

func TestMaxBodyBytes_RejectsOversize(t *testing.T) {
	t.Parallel()
	called := false
	h := MaxBodyBytes(8)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		called = true
		_, _ = io.ReadAll(r.Body) // Triggers the cap check.
	}))
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/x", strings.NewReader("payload-is-longer-than-eight-bytes"))
	h.ServeHTTP(w, req)
	assert.True(t, called, "handler must run; MaxBytesReader signals via the read error, not by short-circuiting")
}

func TestMaxBodyBytes_AllowsUnderCap(t *testing.T) {
	t.Parallel()
	h := MaxBodyBytes(64)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		_, _ = w.Write(body)
	}))
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/x", strings.NewReader("small"))
	h.ServeHTTP(w, req)
	assert.Equal(t, "small", w.Body.String())
}

func TestMaxBodyBytes_NoLimitIsNoop(t *testing.T) {
	t.Parallel()
	h := MaxBodyBytes(0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		_, _ = w.Write(body)
	}))
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/x", strings.NewReader(strings.Repeat("x", 4096)))
	h.ServeHTTP(w, req)
	assert.Equal(t, 4096, w.Body.Len())
}

func TestLogging_WritesOneLinePerRequest(t *testing.T) {
	// Action (method, path, status) goes in the message so a reader's
	// eye lands on it first instead of after the alphabetical field
	// wall. Bytes + latency stay as fields so they're greppable.
	var sb strings.Builder
	log := zerolog.New(&sb)

	h := Logging(log)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))

	out := sb.String()
	require.NotEmpty(t, out)
	assert.Contains(t, out, `"message":"GET /x 204"`,
		"action lives in the message — method, path, status, in that order")
	assert.Contains(t, out, `"bytes":0`)
	assert.Contains(t, out, `"latency":`)
	assert.NotContains(t, out, `"request_id"`,
		"rid is no longer dumped per-line; only echoed via X-Request-Id header")
}

func TestDebugDump_LogsRequestAndResponseMetadata(t *testing.T) {
	// The structured log line carries METADATA only (method, path,
	// query, headers, body_bytes). Body content prints separately as
	// an indented multi-line block to bodyOut, NOT as a field value —
	// otherwise zerolog escapes everything inside the field and JSON
	// turns into unreadable `\"`-soup.
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	log := zerolog.New(&sb)

	h := DebugDump(log, &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		assert.Equal(t, `{"hello":"world"}`, string(body),
			"DebugDump must restore the body so handlers can re-read it")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	req := httptest.NewRequest("POST", "/api/things?q=1", strings.NewReader(`{"hello":"world"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.aaaaaaaaaaaaaaaaaa")
	h.ServeHTTP(httptest.NewRecorder(), req)

	out := sb.String()
	// Action (method + path on request, +status on response) lives in
	// the message so the eye lands on it first.
	assert.Contains(t, out, `"message":"→ POST /api/things"`)
	assert.Contains(t, out, `"message":"← POST /api/things 201"`)
	// Per-direction body_bytes count + filtered headers + latency on
	// the response side.
	assert.Contains(t, out, `"query":"q=1"`)
	assert.Contains(t, out, `"body_bytes":17`)
	assert.Contains(t, out, `"latency":`)
	assert.Contains(t, out, `"body_bytes":11`)
	// Authorization redaction: the prefix "Bearer e" leaks (intentional —
	// signals scheme) but the rest is gone.
	assert.Contains(t, out, "Bearer e…<redacted>")
	assert.NotContains(t, out, "eyJhbGciOiJSUzI1NiJ9", "full JWT must not leak")
	// The body itself should NOT appear inside the structured field
	// area — that was the whole point of the rewrite.
	assert.NotContains(t, out, `\"hello\":\"world\"`,
		"raw escaped body must not appear in the structured field area")

	// And it SHOULD appear in the body buffer, pretty-printed because
	// Content-Type was application/json.
	bodyOut := bodyBuf.String()
	assert.Contains(t, bodyOut, "    {\n      \"hello\": \"world\"\n    }")
	assert.Contains(t, bodyOut, "    {\n      \"ok\": true\n    }")
	// And a trailing blank line so multi-request output stays scannable.
	assert.True(t, strings.HasSuffix(bodyOut, "\n\n"),
		"each request triplet must end with a blank-line separator")
}

func TestInterestingHeaders_FiltersNoise(t *testing.T) {
	t.Parallel()

	// Kept=true means the header survives the noise filter; kept=false
	// means it gets dropped. Sections grouped by why they're noisy.
	cases := []struct {
		name   string
		header string
		value  string
		kept   bool
	}{
		// Standard request noise (exact-match denylist).
		{"Accept", "Accept", "*/*", false},
		{"User-Agent", "User-Agent", "curl/8", false},
		{"Content-Length redundant with body_bytes", "Content-Length", "12", false},
		{"Host", "Host", "localhost", false},
		{"Origin", "Origin", "https://localhost", false},
		{"Referer", "Referer", "https://localhost/docs", false},
		{"Accept-Encoding", "Accept-Encoding", "gzip", false},
		{"Accept-Language", "Accept-Language", "en-US", false},
		{"Cache-Control", "Cache-Control", "no-cache", false},
		{"Connection", "Connection", "keep-alive", false},
		{"Upgrade-Insecure-Requests", "Upgrade-Insecure-Requests", "1", false},

		// Browser fingerprinting / privacy.
		{"DNT", "Dnt", "1", false},
		{"Sec-GPC", "Sec-Gpc", "1", false},
		{"Priority", "Priority", "u=0", false},
		{"Pragma", "Pragma", "no-cache", false},

		// Sec-Fetch-* family (prefix match).
		{"Sec-Fetch-Dest", "Sec-Fetch-Dest", "empty", false},
		{"Sec-Fetch-Mode", "Sec-Fetch-Mode", "cors", false},
		{"Sec-Fetch-Site", "Sec-Fetch-Site", "same-origin", false},
		{"Sec-Fetch-User", "Sec-Fetch-User", "?1", false},

		// Sec-Ch-Ua* family (prefix match).
		{"Sec-Ch-Ua", "Sec-Ch-Ua", `"Chromium";v="128"`, false},
		{"Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Mobile", "?0", false},
		{"Sec-Ch-Ua-Platform", "Sec-Ch-Ua-Platform", `"Linux"`, false},

		// Forwarding metadata (production-only).
		{"X-Request-Id already echoed", "X-Request-Id", "abc-123", false},
		{"X-Forwarded-For", "X-Forwarded-For", "1.2.3.4", false},
		{"X-Real-IP", "X-Real-Ip", "1.2.3.4", false},

		// Response-side noise.
		{"Date redundant with log timestamp", "Date", "Mon, 16 May 2026", false},
		{"Server", "Server", "auth0-mock", false},

		// Signal: must survive.
		{"Content-Type kept", "Content-Type", "application/json", true},
		{"Authorization kept (with redaction)", "Authorization", "Bearer xxxxxxxxxxxxx", true},
		{"Cookie kept (with redaction)", "Cookie", "session=xxxxxxxxxxxxxxx", true},
		{"Set-Cookie kept", "Set-Cookie", "auth=xxxxxxxxxxxxxxx", true},
		{"Custom X-* kept", "X-Custom-Trace", "yes", true},
		{"Location kept (redirects)", "Location", "https://app/cb", true},
		{"WWW-Authenticate kept (OAuth challenge)", "Www-Authenticate", "Bearer error=invalid_token", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := http.Header{}
			h.Set(c.header, c.value)
			got := interestingHeaders(h)
			if c.kept {
				assert.Contains(t, got, c.header+"=",
					"%s should have survived the filter", c.header)
			} else {
				assert.NotContains(t, got, c.header+"=",
					"%s should have been filtered as noise", c.header)
			}
		})
	}
}

// TestDebugDump_PreservesMaxBytesError locks a real bug we shipped: an
// earlier DebugDump pre-read the body and discarded any read error, so
// MaxBodyBytes' *http.MaxBytesError was silently swallowed and the
// handler saw a happy truncated body with err=nil. Now we replay the
// error via errReader so the handler still surfaces the cap.
func TestDebugDump_PreservesMaxBytesError(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	log := zerolog.New(&sb)

	// Capture what the inner handler saw on body read.
	var handlerErr error
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, handlerErr = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	})

	// Compose MaxBodyBytes(8) THEN DebugDump — same order as router.
	h := MaxBodyBytes(8)(DebugDump(log, &bodyBuf)(inner))
	req := httptest.NewRequest("POST", "/x", strings.NewReader(strings.Repeat("X", 32)))
	h.ServeHTTP(httptest.NewRecorder(), req)

	require.Error(t, handlerErr,
		"DebugDump must replay MaxBytesError to the handler — the cap is not optional")
	assert.Contains(t, handlerErr.Error(), "body too large")
}

// TestDebugDump_RedactsAcrossDisplayCap locks a real bug: when a
// sensitive field value straddled the display cap, the regex couldn't
// see the closing quote and the partial token leaked verbatim. The fix
// captures the full body (up to debugCaptureCap), redacts on the FULL
// buffer, and only truncates the rendered output.
func TestDebugDump_RedactsAcrossDisplayCap(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	log := zerolog.New(&sb)

	// Build a response where access_token starts in-window but extends
	// well past debugBodyCap (8 KiB).
	const tokenChar = "Y"
	hugeToken := strings.Repeat(tokenChar, 20*1024) // 20 KiB token.
	body := `{"prefix":"x","access_token":"` + hugeToken + `","trailing":true}`

	h := DebugDump(log, &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x", nil))

	out := bodyBuf.String()
	assert.NotContains(t, out, tokenChar+tokenChar+tokenChar+tokenChar+tokenChar+tokenChar,
		"a token value past the display cap must not leak — must be redacted on the full buffer first")
	assert.Contains(t, out, `"access_token": "<redacted>"`,
		"the JSON field is redacted")
}

func TestRecovery_PanicStackPrintsAsIndentedBlock(t *testing.T) {
	// The structured log line carries the panic value + locator; the
	// stack trace prints as a multi-line indented block to a separate
	// writer so a reader can actually see it (Bytes("stack", …) into
	// zerolog escaped every newline into `\n` soup).
	var logBuf strings.Builder
	var stackBuf bytes.Buffer
	prev := recoveryStackOut
	recoveryStackOut = &stackBuf
	t.Cleanup(func() { recoveryStackOut = prev })

	log := zerolog.New(&logBuf)
	h := Recovery(log)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("synthetic boom")
	}))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/explode", nil))

	// Wire response stays 500 with the JSON body.
	assert.Equal(t, 500, w.Code)
	assert.Contains(t, w.Body.String(), `"statusCode":500`)

	// Log line carries the panic value AND the location.
	logOut := logBuf.String()
	assert.Contains(t, logOut, `"panic":"synthetic boom"`)
	assert.Contains(t, logOut, `panic recovered: POST /explode`)
	assert.NotContains(t, logOut, `"stack"`,
		"stack must NOT live in the structured log field — it's printed separately")

	// Stack writer got a multi-line, indented block (every line prefixed
	// with 4 spaces, no escape-soup).
	stackOut := stackBuf.String()
	assert.Contains(t, stackOut, "goroutine ")
	assert.NotContains(t, stackOut, `\n`,
		"stack must be raw multi-line, not JSON-escaped")
	for line := range strings.SplitSeq(strings.TrimRight(stackOut, "\n"), "\n") {
		assert.True(t, strings.HasPrefix(line, "    "),
			"every stack line must be indented with 4 spaces; got %q", line)
	}
}

// writeBodyBlock is the function that prints the multi-line body block;
// the tests below exercise it directly because DebugDump writes to
// os.Stdout. The end-to-end visual is verified manually via `make watch`
// + DEBUG=true.
func TestWriteBodyBlock_JSONIsPrettyPrinted(t *testing.T) {
	var buf bytes.Buffer
	writeBodyBlock(&buf, []byte(`{"a":1,"b":[2,3],"c":{"d":"e"}}`), 31, "application/json")
	got := buf.String()
	// Indented two-space JSON, every line prefixed with 4 spaces.
	assert.Contains(t, got, "    {\n")
	assert.Contains(t, got, "      \"a\": 1")
	assert.Contains(t, got, "      \"b\": [")
}

func TestWriteBodyBlock_FormSplitsOneLinePerPair(t *testing.T) {
	var buf bytes.Buffer
	writeBodyBlock(&buf, []byte(`grant_type=password&client_id=abc&username=u`), 44,
		"application/x-www-form-urlencoded")
	got := buf.String()
	assert.Contains(t, got, "    grant_type=password\n")
	assert.Contains(t, got, "    client_id=abc\n")
	assert.Contains(t, got, "    username=u\n")
}

func TestWriteBodyBlock_TruncationSuffix(t *testing.T) {
	var buf bytes.Buffer
	// 100-byte captured slice, but totalLen says the wire response
	// was 16384 bytes — the suffix should reflect the true size.
	writeBodyBlock(&buf, []byte(strings.Repeat("x", 100)), 16384, "text/plain")
	got := buf.String()
	assert.Contains(t, got, "(truncated, 16384 bytes total)")
}

func TestWriteBodyBlock_EmptyBodyWritesNothing(t *testing.T) {
	var buf bytes.Buffer
	writeBodyBlock(&buf, nil, 0, "application/json")
	assert.Equal(t, "", buf.String())
}

func TestWriteBodyBlock_RedactionStillRuns(t *testing.T) {
	var buf bytes.Buffer
	writeBodyBlock(&buf, []byte(`{"access_token":"eyJhbGciOiJSUzI1NiJ9.aaa"}`),
		44, "application/json")
	got := buf.String()
	assert.NotContains(t, got, "eyJhbGciOiJSUzI1NiJ9")
	assert.Contains(t, got, `"access_token": "<redacted>"`)
}

func TestWriteBodyBlock_RedactsDeviceCode(t *testing.T) {
	var buf bytes.Buffer
	body := []byte(`{"device_code":"SECRETDEVICECODE123","user_code":"ABCD-EFGH"}`)
	writeBodyBlock(&buf, body, len(body), "application/json")
	assert.NotContains(t, buf.String(), "SECRETDEVICECODE123")
	assert.Contains(t, buf.String(), `"device_code": "<redacted>"`)

	buf.Reset()
	form := []byte("grant_type=device_code&device_code=SECRETDEVICECODE123&client_id=app")
	writeBodyBlock(&buf, form, len(form), "application/x-www-form-urlencoded")
	assert.NotContains(t, buf.String(), "SECRETDEVICECODE123")
	assert.Contains(t, buf.String(), "device_code=<redacted>")
}

// TestDebugDump_EndToEndRedaction exercises the full middleware against
// a realistic /oauth/token round-trip: form-encoded request with
// client_secret + refresh_token, JSON response with a minted JWT. Every
// known-sensitive field must be scrubbed both in the structured log
// (for queries + headers) and in the printed body block.
func TestDebugDump_EndToEndRedaction(t *testing.T) {
	const jwt = "eyJhbGciOiJSUzI1NiIsImtpZCI6Iko0M2RVajB0TkRJIn0.eyJleHAiOjE3NzkwNDU3MTd9.signaturepart"

	var sb strings.Builder
	var bodyBuf bytes.Buffer
	log := zerolog.New(&sb)

	h := DebugDump(log, &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"` + jwt + `","token_type":"Bearer","expires_in":86400}`))
	}))
	body := "grant_type=refresh_token&client_id=abc&client_secret=supersecret123&refresh_token=rt-abcdef"
	req := httptest.NewRequest("POST", "/oauth/token?access_token=should-not-leak&legit=value",
		strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+jwt)
	h.ServeHTTP(httptest.NewRecorder(), req)

	combined := sb.String() + bodyBuf.String()

	// Nothing sensitive in either stream.
	assert.NotContains(t, combined, jwt, "JWT must be scrubbed everywhere")
	assert.NotContains(t, combined, "supersecret123", "client_secret value leaks")
	assert.NotContains(t, combined, "rt-abcdef", "refresh_token value leaks")
	assert.NotContains(t, combined, "should-not-leak", "query token leaks")

	// Redactions DID happen.
	assert.Contains(t, sb.String(), "access_token=<redacted>",
		"query field scrubbed")
	assert.Contains(t, sb.String(), "Bearer e…<redacted>",
		"header bearer scrubbed")
	assert.Contains(t, bodyBuf.String(), "client_secret=<redacted>",
		"form body secret scrubbed")
	assert.Contains(t, bodyBuf.String(), "refresh_token=<redacted>",
		"form body token scrubbed")
	assert.Contains(t, bodyBuf.String(), `"access_token": "<redacted>"`,
		"JSON body access_token scrubbed (with pretty-print)")

	// Non-sensitive values still readable.
	assert.Contains(t, bodyBuf.String(), "client_id=abc")
	assert.Contains(t, bodyBuf.String(), `"token_type": "Bearer"`)
	assert.Contains(t, sb.String(), "legit=value")
}

// TestDebugDump_RedactsRevokeToken checks that the `token` field of an
// /oauth/revoke body (a refresh token) is scrubbed in form and JSON bodies.
func TestDebugDump_RedactsRevokeToken(t *testing.T) {
	cases := []struct {
		name, contentType, body, want string
	}{
		{"form", "application/x-www-form-urlencoded", "client_id=abc&token=rt-secret-123", "token=<redacted>"},
		{"json", "application/json", `{"client_id":"abc","token":"rt-secret-123"}`, `"token": "<redacted>"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sb strings.Builder
			var bodyBuf bytes.Buffer
			h := DebugDump(zerolog.New(&sb), &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest("POST", "/oauth/revoke", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			h.ServeHTTP(httptest.NewRecorder(), req)

			combined := sb.String() + bodyBuf.String()
			assert.NotContains(t, combined, "rt-secret-123", "revoke token value leaks")
			assert.Contains(t, bodyBuf.String(), tc.want)
			assert.Contains(t, bodyBuf.String(), "abc", "client_id stays readable")
		})
	}
}

// TestRedact_EncodedKeys checks that a sensitive key spelled with
// percent-encoding (form, query) or a JSON \u escape is still redacted.
func TestRedact_EncodedKeys(t *testing.T) {
	form := string(redactSensitiveInBody([]byte("client_id=abc&to%6Ben=rt-secret-1&refresh%5ftoken=rt-secret-2")))
	assert.NotContains(t, form, "rt-secret")
	assert.Contains(t, form, "client_id=abc")
	assert.Contains(t, form, "to%6Ben=<redacted>")

	query := scrubSensitiveQuery("legit=value&access%5Ftoken=at-secret")
	assert.NotContains(t, query, "at-secret")
	assert.Contains(t, query, "legit=value")

	js := string(redactSensitiveInBody([]byte(`{"client_id":"abc","token":"rt-secret-3"}`)))
	assert.NotContains(t, js, "rt-secret")
	assert.Contains(t, js, `"client_id":"abc"`)
}

// A body cut off by MaxBodyBytes or debugCaptureCap can end inside a
// sensitive string value, with no closing quote.
func TestRedact_TruncatedJSONValue(t *testing.T) {
	for _, body := range []string{
		`{"client_id":"abc","token":"rt-secret-tail`,
		`{"client_id":"abc","refresh_token": "rt-secret-esc\`,
		`{"client_id":"abc","password":"rt-secret-\"quoted`,
	} {
		js := string(redactSensitiveInBody([]byte(body)))
		assert.NotContains(t, js, "rt-secret", body)
		assert.Contains(t, js, `"client_id":"abc"`, body)
	}
}

// A sensitive key whose value is not a string (array, number, object, a
// truncated array) and the MFA code fields are redacted as well.
func TestRedact_NonStringAndMFAFields(t *testing.T) {
	for _, body := range []string{
		`{"client_id":"abc","password":["rt-secret-1"]}`,
		`{"client_id":"abc","password":{"a":["rt-secret-1"]},"x":1}`,
		`{"client_id":"abc","password":123456789}`,
		`{"client_id":"abc","recovery_codes":["rt-secret-1","rt-secret-2"]}`,
		`{"client_id":"abc","password":["rt-secret-1","rt`,
		`{"client_id":"abc","otp":"rt-secret-1","binding_code":"rt-secret-1","recovery_code":"rt-secret-1","oob_code":"rt-secret-1"}`,
		`{"client_id":"abc","secret":"rt-secret-1","barcode_uri":"otpauth://totp/x?secret=rt-secret-1"}`,
		"client_id=abc&otp=rt-secret-1&binding_code=rt-secret-1&recovery_code=rt-secret-1&oob_code=rt-secret-1",
		// Keys in any case, as encoding/json would decode them.
		`{"client_id":"abc","Password":"rt-secret-1","Client_Secret":"rt-secret-1","OTP":"rt-secret-1","Binding_Code":"rt-secret-1","RECOVERY_CODE":"rt-secret-1","Oob_Code":"rt-secret-1","SUBJECT_TOKEN":"rt-secret-1"}`,
		`{"client_id":"abc","n":{"PassWord":["rt-secret-1"]},"x":[{"OTP":123456789}],"Recovery_Codes":["rt-secret-1"],"Barcode_URI":"rt-secret-1"}`,
		"client_id=abc&Password=rt-secret-1&CLIENT_SECRET=rt-secret-1&OTP=rt-secret-1&Binding_Code=rt-secret-1&Recovery_Code=rt-secret-1&OOB_CODE=rt-secret-1&Subject_Token=rt-secret-1",
	} {
		out := string(redactSensitiveInBody([]byte(body)))
		assert.NotContains(t, out, "rt-secret", body)
		assert.NotContains(t, out, "123456789", body)
		assert.Contains(t, out, "abc", body)
	}
	out := string(redactSensitiveInBody([]byte(`{"password":[1],"after":"kept","n":[{"password":2}]}`)))
	assert.JSONEq(t, `{"password":"<redacted>","after":"kept","n":[{"password":"<redacted>"}]}`, out)
}

func TestFlatHeaders_RedactsAndSorts(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Authorization", "Bearer 1234567890abcdef")
	h.Set("Cookie", "session=topsecret")
	h.Set("X-Custom", "alpha")

	out := flatHeaders(h)
	// Sorted alphabetically by header name.
	assert.Regexp(t, `^Authorization=.*; Content-Type=application/json; Cookie=.*; X-Custom=alpha$`, out)
	assert.Contains(t, out, "Bearer 1…<redacted>")
	assert.Contains(t, out, "session=…<redacted>")
	assert.NotContains(t, out, "1234567890abcdef")
	assert.NotContains(t, out, "topsecret")
}

// TestDebugDump_RedactsStoredPassword guards the write-only password: a
// request the Management API store served must not leave its password in
// the DEBUG body block, matching what the journal records.
func TestDebugDump_RedactsStoredPassword(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	log := zerolog.New(&sb)

	h := DebugDump(log, &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		journal.MarkStored(r.Context())
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(`{"email":"a@x.io","password":"s3cret-pw"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), req)

	assert.NotContains(t, bodyBuf.String(), "s3cret-pw")
	assert.NotContains(t, sb.String(), "s3cret-pw")
	assert.Contains(t, bodyBuf.String(), "a@x.io")
	assert.Contains(t, sb.String(), `"message":"→ POST /api/v2/users"`)
}

// TestDebugDump_RedactsRejectedStoredWrite covers a store-handled write that
// fails validation: MarkRedact, not MarkStored, is all the handler called.
func TestDebugDump_RedactsRejectedStoredWrite(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	h := DebugDump(zerolog.New(&sb), &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		journal.MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	}))
	req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(`{"email":123,"password":"s3cret-pw"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), req)
	assert.NotContains(t, bodyBuf.String(), "s3cret-pw")
	assert.NotContains(t, sb.String(), "s3cret-pw")
}

// A malformed JSON body cannot be redacted key by key, so the DEBUG dump
// withholds it whole.
func TestDebugDump_WithholdsMalformedStoredJSON(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	h := DebugDump(zerolog.New(&sb), &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		journal.MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	}))
	req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(`{"connection":"c","password":"s3cret-pw",`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), req)
	assert.NotContains(t, bodyBuf.String(), "s3cret-pw")
	assert.NotContains(t, sb.String(), "s3cret-pw")
	assert.Contains(t, bodyBuf.String(), "unparseable body withheld")
}

func TestDebugDump_RedactsRejectedArrayBody(t *testing.T) {
	var sb strings.Builder
	var bodyBuf bytes.Buffer
	h := DebugDump(zerolog.New(&sb), &bodyBuf)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		journal.MarkRedact(r.Context())
		w.WriteHeader(http.StatusBadRequest)
	}))
	req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(`[{"password":"s3cret-pw"}]`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), req)
	assert.NotContains(t, bodyBuf.String(), "s3cret-pw")
	assert.NotContains(t, sb.String(), "s3cret-pw")
}

// A request flagged for redaction never reaches the journal or the DEBUG
// dump with its password, whatever Content-Type it declares: the body
// decides how it is redacted, and one that cannot be sanitized is withheld.
func TestRedactionChoosesByBodyNotContentType(t *testing.T) {
	multipart := "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\ns3cret-pw\r\n--b--\r\n"
	big := `{"pad":"` + strings.Repeat("x", journal.MaxStoredBody+10) + `","password":"s3cret-pw"}`
	cases := []struct{ name, ct, body string }{
		{"json with form type", "application/x-www-form-urlencoded", `{"email":"a@x.io","password":"s3cret-pw"}`},
		{"json with text/plain", "text/plain", `{"email":"a@x.io","password":"s3cret-pw"}`},
		{"json with no type", "", `{"email":"a@x.io","password":"s3cret-pw"}`},
		{"form with json type", "application/json", `email=a%40x.io&password=s3cret-pw`},
		{"multipart", "multipart/form-data; boundary=b", multipart},
		{"truncated json", "application/x-www-form-urlencoded", `{"email":"a@x.io","password":"s3cret-pw",`},
		{"oversize", "text/plain", big},
		{"nested", "text/plain", `{"user":{"password":"s3cret-pw"},"list":[{"password":"s3cret-pw"}]}`},
		{"plain text", "text/plain", `my password is s3cret-pw`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			j := journal.New(10)
			var logs strings.Builder
			var dump bytes.Buffer
			h := j.Middleware(DebugDump(zerolog.New(&logs), &dump)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				journal.MarkRedact(r.Context())
				w.WriteHeader(http.StatusBadRequest)
			})))
			req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(tc.body))
			if tc.ct != "" {
				req.Header.Set("Content-Type", tc.ct)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)

			es := j.List(journal.Filter{})
			require.Len(t, es, 1)
			assert.NotContains(t, string(es[0].Body), "s3cret-pw")
			assert.NotContains(t, dump.String(), "s3cret-pw")
			assert.NotContains(t, logs.String(), "s3cret-pw")
		})
	}
}

// deadlineWriter records SetWriteDeadline calls so tests can prove an
// http.ResponseController reached it through a wrapper's Unwrap.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (d *deadlineWriter) SetWriteDeadline(t time.Time) error {
	d.deadline = t
	return nil
}

func TestStatusRecorder_PassesThroughAndRecords(t *testing.T) {
	rec := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: rec}

	n, err := sr.Write([]byte("hello"))
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	n, err = sr.Write([]byte("!!"))
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	assert.Equal(t, http.StatusOK, sr.status, "implicit 200 on first Write")
	assert.Equal(t, 7, sr.bytes)
	assert.Equal(t, "hello!!", rec.Body.String())

	sr.Flush()
	assert.True(t, rec.Flushed)
	require.NoError(t, http.NewResponseController(sr).Flush())
}

func TestStatusRecorder_KeepsExplicitStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	sr := &statusRecorder{ResponseWriter: rec}
	sr.WriteHeader(http.StatusTeapot)
	_, err := sr.Write([]byte("x"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusTeapot, sr.status)
	assert.Equal(t, http.StatusTeapot, rec.Code)
}

func TestStatusRecorder_FlushWithoutFlusherIsNoop(t *testing.T) {
	sr := &statusRecorder{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}}
	assert.NotPanics(t, sr.Flush)
}

func TestStatusRecorder_UnwrapReachesUnderlyingWriter(t *testing.T) {
	dw := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	sr := &statusRecorder{ResponseWriter: dw}
	assert.Same(t, dw, sr.Unwrap())

	want := time.Unix(1700000000, 0)
	require.NoError(t, http.NewResponseController(sr).SetWriteDeadline(want))
	assert.Equal(t, want, dw.deadline)
}

func TestDebugRecorder_PassesThroughAndCaptures(t *testing.T) {
	rec := httptest.NewRecorder()
	d := &debugRecorder{ResponseWriter: rec, body: &bytes.Buffer{}}

	assert.Equal(t, http.StatusOK, d.statusOrOK(), "unset status reads as 200")

	n, err := d.Write([]byte("abc"))
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, http.StatusOK, d.status)
	assert.Equal(t, 3, d.totalLen)
	assert.Equal(t, "abc", d.body.String())
	assert.Equal(t, "abc", rec.Body.String())

	d.Flush()
	assert.True(t, rec.Flushed)
	require.NoError(t, http.NewResponseController(d).Flush())
}

func TestDebugRecorder_StatusOrOKReturnsExplicitStatus(t *testing.T) {
	d := &debugRecorder{ResponseWriter: httptest.NewRecorder(), body: &bytes.Buffer{}}
	d.WriteHeader(http.StatusBadGateway)
	assert.Equal(t, http.StatusBadGateway, d.statusOrOK())
}

func TestDebugRecorder_CapsCapturedBodyButCountsAll(t *testing.T) {
	rec := httptest.NewRecorder()
	d := &debugRecorder{ResponseWriter: rec, body: &bytes.Buffer{}}
	big := bytes.Repeat([]byte("a"), debugCaptureCap+10)
	_, err := d.Write(big)
	require.NoError(t, err)
	assert.Equal(t, debugCaptureCap, d.body.Len())
	assert.Equal(t, len(big), d.totalLen)
	assert.Equal(t, len(big), rec.Body.Len(), "client still receives the full body")
}

func TestDebugRecorder_FlushWithoutFlusherIsNoop(t *testing.T) {
	d := &debugRecorder{ResponseWriter: struct{ http.ResponseWriter }{httptest.NewRecorder()}, body: &bytes.Buffer{}}
	assert.NotPanics(t, d.Flush)
}

func TestDebugRecorder_UnwrapReachesUnderlyingWriter(t *testing.T) {
	dw := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	d := &debugRecorder{ResponseWriter: dw, body: &bytes.Buffer{}}
	assert.Same(t, dw, d.Unwrap())

	want := time.Unix(1700000001, 0)
	require.NoError(t, http.NewResponseController(d).SetWriteDeadline(want))
	assert.Equal(t, want, dw.deadline)
}

func TestRequestIDFromContext_AbsentIsEmpty(t *testing.T) {
	assert.Equal(t, "", RequestIDFromContext(context.Background()))
	ctx := context.WithValue(context.Background(), requestIDKey{}, "rid-1")
	assert.Equal(t, "rid-1", RequestIDFromContext(ctx))
}

func TestIsNoisyDumpPath(t *testing.T) {
	for path, want := range map[string]bool{
		"/healthz":       true,
		"/readyz":        true,
		"/openapi.json":  true,
		"/openapi.yaml":  true,
		"/docs/guide":    true,
		"/ui/app.js":     true,
		"/oauth/token":   false,
		"/api/v2/users":  false,
		"/openapi.json2": false,
	} {
		assert.Equal(t, want, isNoisyDumpPath(path), path)
	}
}

func TestLooksLikeJSON(t *testing.T) {
	for in, want := range map[string]bool{
		`{"a":1}`:     true,
		"  \t\r\n[1]": true,
		"plain":       false,
		"  x{":        false,
		"":            false,
		"   \n":       false,
	} {
		assert.Equal(t, want, looksLikeJSON([]byte(in)), "%q", in)
	}
}

func TestRedact_KeepsEightCharsOnly(t *testing.T) {
	assert.Equal(t, "<redacted>", redact(""))
	assert.Equal(t, "<redacted>", redact("12345678"))
	assert.Equal(t, "Bearer a…<redacted>", redact("Bearer abc.def.ghi"))
}

func TestRedactSensitiveInBody(t *testing.T) {
	assert.Empty(t, redactSensitiveInBody(nil))
	assert.Equal(t, []byte("<html>hi</html>"), redactSensitiveInBody([]byte("<html>hi</html>")))

	got := string(redactSensitiveInBody([]byte(`{"access_token":"sekret","keep":"ok"}`)))
	assert.NotContains(t, got, "sekret")
	assert.Contains(t, got, `"keep":"ok"`)

	form := string(redactSensitiveInBody([]byte("password=hunter2&user=bob")))
	assert.Equal(t, "password=<redacted>&user=bob", form)
}

func abort(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

func TestRecoveryPassesOnAbort(t *testing.T) {
	var logs bytes.Buffer
	h := Recovery(zerolog.New(&logs))(http.HandlerFunc(abort))

	rec := httptest.NewRecorder()
	assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	})
	assert.False(t, rec.Flushed)
	assert.Empty(t, rec.Body.String())
	assert.Empty(t, rec.Header())
	assert.Empty(t, logs.String())
}

func TestLoggingLogsADroppedRequest(t *testing.T) {
	var logs bytes.Buffer
	h := Logging(zerolog.New(&logs))(http.HandlerFunc(abort))

	assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
	})
	assert.Contains(t, logs.String(), `"message":"GET /x dropped"`)
}

func TestDebugDumpReportsADroppedRequest(t *testing.T) {
	var logs, bodies bytes.Buffer
	h := DebugDump(zerolog.New(&logs), &bodies)(http.HandlerFunc(abort))

	assert.PanicsWithError(t, http.ErrAbortHandler.Error(), func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
	})
	assert.Contains(t, logs.String(), `"message":"← GET /x dropped"`)
	assert.NotContains(t, logs.String(), "200")
}

func crash(http.ResponseWriter, *http.Request) { panic("boom") }

// serveCrash runs crash behind Recovery and mw, and returns the printed stack
// and the status sent.
func serveCrash(t *testing.T, log zerolog.Logger, mw func(http.Handler) http.Handler) (string, int) {
	t.Helper()
	var stack bytes.Buffer
	prev := recoveryStackOut
	recoveryStackOut = &stack
	t.Cleanup(func() { recoveryStackOut = prev })

	rec := httptest.NewRecorder()
	Recovery(log)(mw(http.HandlerFunc(crash))).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	return stack.String(), rec.Code
}

func TestLoggingDoesNotCallACrashDropped(t *testing.T) {
	var logs bytes.Buffer
	log := zerolog.New(&logs)

	stack, code := serveCrash(t, log, Logging(log))

	assert.Equal(t, http.StatusInternalServerError, code)
	assert.NotContains(t, logs.String(), "dropped")
	assert.NotContains(t, logs.String(), `"message":"GET /x`)
	assert.Contains(t, logs.String(), `"message":"panic recovered: GET /x"`)
	assert.Contains(t, stack, "middleware.crash(")
}

func TestDebugDumpDoesNotCallACrashDropped(t *testing.T) {
	var logs, bodies bytes.Buffer
	log := zerolog.New(&logs)

	stack, code := serveCrash(t, log, DebugDump(log, &bodies))

	assert.Equal(t, http.StatusInternalServerError, code)
	assert.NotContains(t, logs.String(), "dropped")
	assert.Contains(t, logs.String(), `"message":"← GET /x 200"`)
	assert.Contains(t, logs.String(), `"message":"panic recovered: GET /x"`)
	assert.Contains(t, stack, "middleware.crash(")
}
