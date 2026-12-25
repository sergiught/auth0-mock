// Package middleware contains shared net/http middleware.
package middleware

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/internal/journal"
)

type requestIDKey struct{}

// RequestIDFromContext returns the request_id stored in the context (or "").
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDKey{}).(string); ok {
		return v
	}
	return ""
}

// RequestID populates the context (and the X-Request-Id response header) with
// the incoming X-Request-Id header value, or a new UUID if absent.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rid := r.Header.Get("X-Request-Id")
		if rid == "" {
			rid = uuid.NewString()
		}
		w.Header().Set("X-Request-Id", rid)
		ctx := context.WithValue(r.Context(), requestIDKey{}, rid)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// recoveryStackOut is the destination for the pretty-printed stack
// trace block that Recovery emits when it catches a panic. Defaults
// to os.Stderr; tests swap it for a buffer.
var recoveryStackOut io.Writer = os.Stderr

// Recovery converts panics in downstream handlers into 500 responses.
// The panic value goes into the structured log line; the stack trace
// prints separately as an indented block — same reasoning as DebugDump's
// body printer (zerolog escapes a Bytes field into a single `\n`-soup
// line, useless for reading a stack).
//
// A panic with http.ErrAbortHandler is not converted: it goes on to net/http,
// which closes the connection without an answer.
func Recovery(log zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				rec := recover()
				if rec == nil {
					return
				}
				if isAbort(rec) {
					panic(rec)
				}
				log.Error().
					Interface("panic", rec).
					Msgf("panic recovered: %s %s", r.Method, r.URL.Path)
				_, _ = fmt.Fprintln(recoveryStackOut, indentLines(string(debug.Stack()), bodyIndent))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"statusCode":500,"error":"Internal Server Error","message":"unexpected panic"}`))
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// isAbort reports whether the recovered value asks net/http to close the
// connection without an answer.
func isAbort(rec any) bool {
	err, ok := rec.(error)
	return ok && errors.Is(err, http.ErrAbortHandler)
}

// statusRecorder wraps http.ResponseWriter to capture status code and bytes.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(b)
	sr.bytes += n
	return n, err
}

// Flush forwards to the wrapped writer if it supports flushing. The
// SSE endpoint (and any future streaming handler) needs Flush to push
// bytes to the client mid-response; without this passthrough the
// outer middleware would silently swallow the Flusher interface.
func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the wrapped writer so http.NewResponseController can
// reach the underlying response for SetWriteDeadline and friends. The
// SSE handler relies on this — without it ResponseController returns
// ErrNotSupported and the http.Server's WriteTimeout silently kills
// long-lived subscribers.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// MaxBodyBytes caps every incoming request body to limit bytes. Reads past
// the limit return *http.MaxBytesError from the wrapped reader; downstream
// handlers surface that to the client through their normal decode-error
// path (a 400 in this codebase). The cap exists to bound the per-request
// allocation that /admin0/expectations and /oauth/token would otherwise
// accept unbounded.
//
// Limit ≤ 0 is treated as "no limit" — the middleware is a no-op so callers
// can configure their way out of the cap if they really need to.
func MaxBodyBytes(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if limit <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// EscapedSlash keeps a slash inside an ID (%2F) apart from the slashes between
// path segments. URL.EscapedPath ignores a RawPath that holds a character the
// client should have escaped, such as the | in auth0|a%2Fb, and turns the %2F
// into a plain slash. Escaping the rest of RawPath too makes it count again.
func EscapedSlash(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.RawPath
		if strings.Contains(strings.ToUpper(raw), "%2F") && r.URL.EscapedPath() != raw {
			segments := strings.Split(raw, "/")
			for i, segment := range segments {
				s, _ := url.PathUnescape(segment) // RawPath always holds valid escapes.
				segments[i] = url.PathEscape(s)
			}
			u := *r.URL
			u.RawPath = strings.Join(segments, "/")
			r = r.WithContext(r.Context()) // A copy: the caller's request stays as it is.
			r.URL = &u
		}
		next.ServeHTTP(w, r)
	})
}

// debugBodyCap is the per-direction body byte cap for DebugDump's log
// output (NOT the request body cap — that's MaxBodyBytes). 8 KiB is
// generous enough for typical OAuth / Mgmt-API payloads and small enough
// that flooding the console is hard. Bodies larger than this are
// truncated with a "…(truncated, N bytes total)" suffix.
const debugBodyCap = 8 * 1024

// debugDumpMu serialises a "structured log line + pretty body block"
// pair so concurrent requests can't interleave a body half-way through
// another request's metadata.
var debugDumpMu sync.Mutex

// DebugDump logs every request (method, path, query, headers, body) and
// every response (status, headers, body) at INFO level. Off by default
// — enable via the DEBUG env var. Output shape per request:
//
//	21:39:28 INFO  → request  method=POST  path=/oauth/token  body_bytes=63
//	    grant_type=client_credentials
//	    client_id=docs
//	    client_secret=<redacted>
//	21:39:28 INFO  ← response  status=200  body_bytes=142
//	    {
//	      "access_token": "<redacted>",
//	      "token_type": "Bearer",
//	      "expires_in": 86400
//	    }
//
// Bodies print AFTER the structured line as indented multi-line blocks
// because zerolog escapes everything inside a field value (which turns
// nested JSON into unreadable `\"` soup). JSON bodies get
// pretty-printed; form-encoded bodies split one key=value per line;
// everything else prints as-is. Authorization/Cookie headers are
// redacted (first 8 chars + "…<redacted>"); JWT/secret field values
// inside bodies are redacted to `<redacted>`. Bodies are capped at
// debugBodyCap (8 KiB).
//
// NOT for production — buffering every request + response body and
// serialising through the logger costs an allocation and a synchronous
// write per request. Auth0-mock is local-dev / CI tooling, but even
// here you only want this on while actively debugging an SDK trace.
func DebugDump(log zerolog.Logger, bodyOut io.Writer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip the whole middleware when info-level logs are
			// filtered out — otherwise writeBodyBlock would still
			// flush the indented body block to bodyOut and leave a
			// "naked JSON" orphan with no log-line context. Cheap
			// fast-path; the whole point of the dump is INFO-level
			// observability.
			if !log.Info().Enabled() {
				next.ServeHTTP(w, r)
				return
			}
			// Skip static-asset paths entirely so a single browser
			// load of /ui doesn't flood the tail with HTML+CSS+font
			// bodies and drown the actual SDK trace.
			if isNoisyDumpPath(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}

			// Pre-read the request body so the dump can show it AND
			// preserve any error (e.g. *http.MaxBytesError when the
			// MaxBodyBytes middleware capped a too-large body) for the
			// downstream handler. ErrReader replays the error on first
			// Read so the handler still sees "body too large" and can
			// surface it as a 400 — without this, DebugDump silently
			// swallowed the MaxBytesError and the cap became a stealth
			// quality-of-service hit.
			reqBody, readErr := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if readErr != nil {
				r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(reqBody), &errReader{err: readErr}))
			} else {
				r.Body = io.NopCloser(bytes.NewReader(reqBody))
			}

			reqCT := r.Header.Get("Content-Type")
			start := time.Now()

			// The request block prints after the handler runs, because
			// only then is it known whether the store served the call
			// (and so whether the body holds a write-only password).
			ctx, stored := journal.TrackStored(r.Context())
			r = r.WithContext(ctx)

			rec := &debugRecorder{ResponseWriter: w, body: &bytes.Buffer{}}
			// Defer the response-side dump so a handler panic doesn't
			// swallow it: the defer runs and the blank-line separator
			// fires either way. A request aborted before its response
			// started is reported as dropped. The panic goes on to
			// Recovery, and its stack keeps the original frames.
			defer func() {
				p := recover()
				if p != nil {
					defer panic(p)
				}
				respCT := rec.Header().Get("Content-Type")
				debugDumpMu.Lock()
				defer debugDumpMu.Unlock()
				// Empty headers= / query= fields render as `key=` with no
				// value, which is visual noise and breaks key=value tooling
				// (jq's PromQL-ish filters in particular). Omit them when
				// there's nothing to say.
				reqHeaders := interestingHeaders(r.Header)
				reqQuery := scrubSensitiveQuery(r.URL.RawQuery)
				reqEvent := log.Info().Int("body_bytes", len(reqBody))
				if reqHeaders != "" {
					reqEvent = reqEvent.Str("headers", reqHeaders)
				}
				if reqQuery != "" {
					reqEvent = reqEvent.Str("query", reqQuery)
				}
				reqEvent.Msgf("→ %s %s", r.Method, r.URL.Path)
				shown := reqBody
				if stored() {
					shown = journal.RedactStoredBody(reqBody)
				}
				writeBodyBlock(bodyOut, shown, len(reqBody), reqCT)
				// Round latency to microsecond to drop the sub-µs jitter
				// — `123.456µs` becomes `123µs`, and durations under
				// 1µs collapse to `0s` (no µ character). Above 1ms, the
				// stdlib formatter switches to ms / s and the µ is gone.
				respHeaders := interestingHeaders(rec.Header())
				respEvent := log.Info().
					Int("body_bytes", rec.totalLen).
					Stringer("latency", time.Since(start).Round(time.Microsecond))
				if respHeaders != "" {
					respEvent = respEvent.Str("headers", respHeaders)
				}
				status := strconv.Itoa(rec.statusOrOK())
				if isAbort(p) && rec.status == 0 {
					status = "dropped"
				}
				respEvent.Msgf("← %s %s %s", r.Method, r.URL.Path, status)
				// Suppress static-asset body blocks (HTML, CSS, images,
				// fonts) — they're huge and never the SDK trace you
				// were looking for. Headers + status line stay so you
				// still see the request happened.
				if !isNoisyDumpContentType(respCT) {
					writeBodyBlock(bodyOut, rec.body.Bytes(), rec.totalLen, respCT)
				}
				// Blank line so multi-request output stays scannable.
				_, _ = fmt.Fprintln(bodyOut)
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// isNoisyDumpPath returns true for endpoints whose request/response is
// pure plumbing noise in a DEBUG dump — health probes that a poller
// hits every second, and the static-asset trees behind /ui, /docs and the
// OpenAPI exports. Skipping these whole-cloth means a forgotten
// /healthz poller can't drown the trace you actually wanted.
func isNoisyDumpPath(path string) bool {
	switch path {
	case "/healthz", "/readyz", "/openapi.json", "/openapi.yaml":
		return true
	}
	return strings.HasPrefix(path, "/docs") || strings.HasPrefix(path, "/ui")
}

// isNoisyDumpContentType returns true for response content types that
// are big, binary-ish, or otherwise not useful to dump in a DEBUG
// trace (HTML, CSS, JS bundles, images, fonts). JSON / form / plain
// text stay through.
func isNoisyDumpContentType(ct string) bool {
	ct = strings.ToLower(ct)
	switch {
	case strings.HasPrefix(ct, "text/html"),
		strings.HasPrefix(ct, "text/css"),
		strings.HasPrefix(ct, "application/javascript"),
		strings.HasPrefix(ct, "application/octet-stream"),
		strings.HasPrefix(ct, "image/"),
		strings.HasPrefix(ct, "font/"),
		strings.HasPrefix(ct, "audio/"),
		strings.HasPrefix(ct, "video/"):
		return true
	}
	return false
}

// errReader returns the same error on every Read. Used to replay an
// upstream read error (typically *http.MaxBytesError) through the
// body-capture-and-restore path so the downstream handler still sees
// it on the first Read after DebugDump exhausted the body once.
type errReader struct{ err error }

func (e *errReader) Read([]byte) (int, error) { return 0, e.err }

const bodyIndent = "    "

// writeBodyBlock renders the body for human eyeballs: redact sensitive
// fields against the FULL captured buffer (so a token straddling the
// display cap doesn't leak past the regex), pretty-print JSON,
// split form-encoded into one pair per line, truncate the rendered
// output at debugBodyCap, indent every line with bodyIndent, and
// append a truncation suffix when either the capture or the display
// dropped bytes. Empty bodies print nothing.
func writeBodyBlock(out io.Writer, captured []byte, totalLen int, contentType string) {
	if len(captured) == 0 {
		return
	}
	// Redaction runs on the full captured slice — NOT post-truncation.
	// Otherwise a sensitive-field value that started in-window and
	// continued past debugBodyCap would have its tail bytes survive
	// without the regex matching (no closing quote in the captured
	// slice).
	pretty := strings.TrimRight(prettyBody(redactSensitiveInBody(captured), contentType), "\n")
	// Truncate the rendered output for readability — this is the
	// display cap, separate from the capture cap. The pretty form
	// may be larger than the original (JSON indent adds whitespace),
	// so cap on the rendered string length, not the input.
	displayTruncated := false
	if len(pretty) > debugBodyCap {
		pretty = pretty[:debugBodyCap]
		displayTruncated = true
	}
	if totalLen > len(captured) || displayTruncated {
		pretty += "\n…(truncated, " + strconv.Itoa(totalLen) + " bytes total)"
	}
	// Best-effort write — if the body block can't be flushed (broken
	// pipe on a piped tail, full disk on a capture), we'd rather drop
	// the dump than crash the request path it decorates.
	_, _ = fmt.Fprintln(out, indentLines(pretty, bodyIndent))
}

// prettyBody pretty-prints JSON bodies (two-space indent) and splits
// form-encoded bodies one key=value per line. Everything else returns
// as-is. JSON parse failures fall back to raw — a truncated JSON body
// is invalid JSON but the partial content is still useful.
func prettyBody(body []byte, contentType string) string {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "json") || looksLikeJSON(body) {
		var buf bytes.Buffer
		if err := json.Indent(&buf, body, "", "  "); err == nil {
			return buf.String()
		}
	}
	if strings.Contains(ct, "x-www-form-urlencoded") {
		return strings.ReplaceAll(string(body), "&", "\n")
	}
	return string(body)
}

// looksLikeJSON does a cheap first-byte check so bodies without a
// Content-Type but with obvious JSON shape still get pretty-printed.
func looksLikeJSON(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '{', '[':
			return true
		default:
			return false
		}
	}
	return false
}

// indentLines prefixes every line of s with the given indent.
func indentLines(s, indent string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = indent + l
	}
	return strings.Join(lines, "\n")
}

// debugRecorder wraps http.ResponseWriter to capture status code and a
// copy of the body for DebugDump. The capture cap (debugCaptureCap,
// 1 MiB) is intentionally bigger than the display cap (debugBodyCap,
// 8 KiB) so redaction has the full secret-bearing context to work on
// — otherwise a sensitive field value that straddled the display cap
// would have its second half slip past the regex (no closing quote
// in the captured slice) and leak verbatim. TotalLen tracks the wire
// byte count regardless so the truncation suffix can report the true
// size.
type debugRecorder struct {
	http.ResponseWriter
	status   int
	body     *bytes.Buffer
	totalLen int
}

// debugCaptureCap is the hard ceiling on per-response body capture for
// DebugDump (1 MiB). Real Auth0 payloads fit in 64 KiB; the slack lets
// the redaction regex see the full secret-bearing context for any
// realistic response while bounding memory if a handler ever streams
// gigabytes back.
const debugCaptureCap = 1 << 20

func (d *debugRecorder) WriteHeader(code int) {
	d.status = code
	d.ResponseWriter.WriteHeader(code)
}

func (d *debugRecorder) Write(b []byte) (int, error) {
	if d.status == 0 {
		d.status = http.StatusOK
	}
	d.totalLen += len(b)
	if remaining := debugCaptureCap - d.body.Len(); remaining > 0 {
		if len(b) > remaining {
			d.body.Write(b[:remaining])
		} else {
			d.body.Write(b)
		}
	}
	return d.ResponseWriter.Write(b)
}

// Flush forwards to the wrapped writer if it supports flushing. The
// SSE endpoint (and any future streaming handler) needs Flush to push
// bytes to the client mid-response; without this passthrough DebugDump
// would silently swallow the Flusher interface.
func (d *debugRecorder) Flush() {
	if f, ok := d.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the wrapped writer so http.NewResponseController can
// reach the underlying response. See statusRecorder.Unwrap for the
// rationale — without this, SSE WriteTimeout bypass silently fails
// in DEBUG mode.
func (d *debugRecorder) Unwrap() http.ResponseWriter {
	return d.ResponseWriter
}

func (d *debugRecorder) statusOrOK() int {
	if d.status == 0 {
		return http.StatusOK
	}
	return d.status
}

// noisyHeaders is the exact-match set of HTTP headers that show up on
// nearly every request without telling the reader anything useful for
// debugging an SDK trace. Sec-Fetch-* / Sec-Ch-Ua* are handled by
// isNoisyHeader's prefix check instead because browsers keep adding
// new variants.
var noisyHeaders = map[string]bool{
	// Standard request noise.
	"accept":                    true,
	"accept-encoding":           true,
	"accept-language":           true,
	"cache-control":             true,
	"connection":                true,
	"content-length":            true,
	"host":                      true,
	"origin":                    true,
	"referer":                   true,
	"user-agent":                true,
	"te":                        true,
	"upgrade-insecure-requests": true,
	"via":                       true,
	// Browser fingerprinting / privacy headers.
	"dnt":      true, // Do-Not-Track.
	"sec-gpc":  true, // Global Privacy Control.
	"priority": true, // RFC 9218 request priority.
	"pragma":   true, // Legacy cache control.
	// Forwarding metadata — interesting in production, never in a mock.
	"x-request-id":      true, // We already echo via X-Request-Id header.
	"x-forwarded-for":   true,
	"x-forwarded-host":  true,
	"x-forwarded-proto": true,
	"x-real-ip":         true,
	// Common response noise.
	"date":         true, // The log line already has a timestamp.
	"server":       true,
	"x-powered-by": true,
}

// isNoisyHeader returns true when the header is one of the standard
// noise cases (exact-match noisyHeaders set) or a member of the
// Sec-Fetch-* / Sec-Ch-Ua* families that browsers keep extending.
func isNoisyHeader(k string) bool {
	lk := strings.ToLower(k)
	if noisyHeaders[lk] {
		return true
	}
	return strings.HasPrefix(lk, "sec-fetch-") || strings.HasPrefix(lk, "sec-ch-ua")
}

// interestingHeaders is flatHeaders minus the noisy-but-ubiquitous
// set. Keeps the structured log line short — Content-Type, any
// Authorization (with redaction), Cookie/Set-Cookie (redacted),
// Location, WWW-Authenticate, and any custom X-* header still
// surface. Use for the structured log; flatHeaders stays for any
// "give me everything" view (none today).
func interestingHeaders(h http.Header) string {
	filtered := make(http.Header, len(h))
	for k, v := range h {
		if isNoisyHeader(k) {
			continue
		}
		filtered[k] = v
	}
	return flatHeaders(filtered)
}

// flatHeaders renders an http.Header map as a sorted "k=v; k=v" string,
// redacting bearer tokens and cookies. Sorting keeps the dump diffable
// across runs.
func flatHeaders(h http.Header) string {
	keys := slices.Sorted(maps.Keys(h))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := strings.Join(h[k], ",")
		if isSensitiveHeader(k) {
			v = redact(v)
		}
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func isSensitiveHeader(k string) bool {
	switch strings.ToLower(k) {
	case "authorization", "cookie", "set-cookie", "proxy-authorization":
		return true
	}
	return false
}

// redact keeps the first 8 chars of a header value (enough to tell
// "Bearer" from "Basic") and replaces the rest with a marker. Short
// values get fully replaced.
func redact(v string) string {
	if len(v) <= 8 {
		return "<redacted>"
	}
	return v[:8] + "…<redacted>"
}

// sensitiveBodyFields are the Auth0/OAuth field names whose values look
// like secrets in transit. We scrub their values out of request and
// response bodies before logging so a `DEBUG=true` SDK trace doesn't
// commit a real (or mock-minted) bearer to the operator's terminal
// history / scrollback. /oauth/token responses live or die by this:
// without scrubbing, every minted JWT is one Ctrl-F away.
var sensitiveBodyFields = []string{
	"access_token", "id_token", "refresh_token", "mfa_token",
	"client_secret", "password", "code_verifier", "client_assertion",
	"password-reset", "re-enter-password", // The password reset form.
	"device_code",
	"token", // /oauth/revoke carries a refresh token under this name.
	// MFA codes and enrollment material: a typed or issued second factor is
	// as good as a password for the challenge it answers.
	"otp", "recovery_code", "binding_code", "oob_code", "subject_token",
	"secret", "barcode_uri", "recovery_codes",
}

// isSensitiveField reports whether name is one of sensitiveBodyFields, in any
// letter case: encoding/json and url.Values-based handlers read a key
// whatever its case, so a "Password" or "OTP" key carries a secret too.
func isSensitiveField(name string) bool {
	return slices.ContainsFunc(sensitiveBodyFields, func(f string) bool { return strings.EqualFold(f, name) })
}

// jsonPairRE matches "key":"value" inside JSON-encoded bodies. Both
// character classes `[^"\\]*(?:\\.[^"\\]*)*` skip over escapes such as
// `\"` and `\u006b`, so neither close-quote is mis-detected. The value
// may also run to the end of the body (a dangling `\` included): a body
// cut off by MaxBodyBytes or debugCaptureCap can end mid-value.
var jsonPairRE = regexp.MustCompile(
	`"([^"\\]*(?:\\.[^"\\]*)*)"(\s*:\s*)"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\z)`,
)

// formPairRE matches key=value inside x-www-form-urlencoded request
// bodies (and the same shape in URL query strings).
var formPairRE = regexp.MustCompile(`(^|&)([^=&]+)=([^&]+)`)

// redactJSON redacts the value of every JSON pair whose key, after
// decoding escapes like `\u006b`, is a sensitive field.
func redactJSON(b []byte) []byte {
	b = jsonPairRE.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := jsonPairRE.FindSubmatch(m)
		key, err := strconv.Unquote(`"` + string(sub[1]) + `"`)
		if err != nil || !isSensitiveField(key) {
			return m
		}
		return []byte(`"` + string(sub[1]) + `"` + string(sub[2]) + `"<redacted>"`)
	})
	return redactJSONNonString(b)
}

// jsonOtherKeyRE matches a JSON key whose value is not a string (an array,
// object, number, boolean or null), capturing where the value starts.
var jsonOtherKeyRE = regexp.MustCompile(`"([^"\\]*(?:\\.[^"\\]*)*)"\s*:\s*([\[{\-0-9tfn])`)

// redactJSONNonString redacts a sensitive key's non-string value (a password
// sent as an array or number is as secret as a string one). The value runs to
// its closing bracket; a body cut off mid-value is redacted to its end.
func redactJSONNonString(b []byte) []byte {
	var out []byte
	pos := 0
	for pos < len(b) {
		loc := jsonOtherKeyRE.FindSubmatchIndex(b[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[4]
		// The key's own quotes sit just outside its capture group.
		key, err := strconv.Unquote(string(b[pos+loc[2]-1 : pos+loc[3]+1]))
		if err != nil || !isSensitiveField(key) {
			// Keep scanning inside the value: it may hold sensitive keys.
			out = append(out, b[pos:start]...)
			pos = start
			continue
		}
		end := len(b)
		var raw json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(b[start:]))
		if dec.Decode(&raw) == nil {
			end = start + int(dec.InputOffset())
		}
		out = append(out, b[pos:start]...)
		out = append(out, `"<redacted>"`...)
		pos = end
	}
	if out == nil {
		return b
	}
	return append(out, b[pos:]...)
}

// redactForm redacts the value of every form pair whose key, after
// percent-decoding (so `to%6Ben` counts as `token`), is a sensitive field.
func redactForm(b []byte) []byte {
	return formPairRE.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := formPairRE.FindSubmatch(m)
		key, err := url.QueryUnescape(string(sub[2]))
		if err != nil || !isSensitiveField(key) {
			return m
		}
		return []byte(string(sub[1]) + string(sub[2]) + "=<redacted>")
	})
}

// redactSensitiveInBody replaces values of sensitiveBodyFields with
// "<redacted>" in both JSON and form-encoded bodies. Pass-through for
// any other content (binary, HTML, plain text).
func redactSensitiveInBody(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return redactForm(redactJSON(b))
}

// scrubSensitiveQuery applies form-style redaction to a URL query string
// (the `?...` portion). Mirrors redactSensitiveInBody so a sensitive
// field sneaking into the query (e.g. `?access_token=…`) gets the same
// treatment.
func scrubSensitiveQuery(q string) string {
	if q == "" {
		return ""
	}
	return string(redactForm([]byte(q)))
}

// Logging emits one structured log line per request. The action
// (method, path, status) lives in the message so the eye lands on it
// first instead of after an alphabetical wall of fields. Use when
// DEBUG is OFF; the DebugDump middleware emits its own pair of
// request/response lines that already carry latency + bytes, so
// router.New skips Logging when DebugDump is mounted.
//
// Note: the request ID is intentionally NOT dumped into the log line.
// It's still generated by RequestID middleware and echoed back via
// X-Request-Id (real-Auth0 behaviour), but for a local-dev mock the
// per-line rid was more noise than signal. Re-add if/when concurrent-
// request interleaving becomes a real source of confusion.
func Logging(log zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Nothing below is observable when info logging is filtered
			// out, so skip the recorder allocation and clock reads
			// entirely and hand the raw ResponseWriter straight through
			// (preserving its Flusher / Unwrap). Mirrors DebugDump's guard.
			if !log.Info().Enabled() {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			sr := &statusRecorder{ResponseWriter: w}
			// An aborted request is still logged. Any other panic is left
			// to Recovery, whose stack keeps the original frames.
			defer func() {
				p := recover()
				if p != nil {
					defer panic(p)
					if !isAbort(p) {
						return
					}
				}
				status := strconv.Itoa(sr.status)
				if p != nil && sr.status == 0 {
					status = "dropped"
				}
				log.Info().
					Int("bytes", sr.bytes).
					// Stringer renders the duration with its unit baked in
					// ("2.134ms", "1.5s") instead of zerolog's default
					// unit-less float — easier to read at a glance and
					// auto-scales across the millisecond / second boundary.
					// Round to microsecond to drop the sub-µs precision
					// noise (`123.456µs` → `123µs`).
					Stringer("latency", time.Since(start).Round(time.Microsecond)).
					Msgf("%s %s %s", r.Method, r.URL.Path, status)
			}()
			next.ServeHTTP(sr, r)
		})
	}
}
