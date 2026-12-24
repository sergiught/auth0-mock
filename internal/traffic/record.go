package traffic

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sergiught/auth0-mock/internal/basicauth"
	"github.com/sergiught/auth0-mock/internal/matches"
)

// withheldBody replaces a request body that may hold a secret but cannot be
// parsed to mask it.
const withheldBody = "[unparseable body withheld]"

var sensitiveKeys = []string{"client_secret", "password", "client_assertion", "otp", "binding_code", "recovery_code", "authorization", "cookie", "set-cookie", "password-reset", "re-enter-password"}

func isSensitive(key string) bool {
	for _, k := range sensitiveKeys {
		if strings.EqualFold(key, k) {
			return true
		}
	}

	return false
}

// containsSensitive reports whether b names a sensitive key, either as
// written or once lowercased and leniently percent- and \uXXXX-decoded.
// Runs of backslashes are collapsed and decoding is repeated, so keys
// escaped inside JSON held in strings are caught at any nesting depth.
func containsSensitive(b []byte) bool {
	for range 4 {
		if containsSensitiveRaw(b) {
			return true
		}

		b = normalise(backslashRun.ReplaceAll(b, []byte(`\`)))
	}

	return containsSensitiveRaw(b)
}

var backslashRun = regexp.MustCompile(`\\+`)

func containsSensitiveRaw(b []byte) bool {
	lower := bytes.ToLower(b)
	for _, k := range sensitiveKeys {
		if bytes.Contains(lower, []byte(k)) {
			return true
		}
	}

	return false
}

// unreliableForm reports whether raw form or query text names a sensitive
// field anywhere other than as an exact parameter name. Parsing would
// otherwise drop or split the secret (a JSON body sent as a form, a malformed
// pair) and keep part of it. Exact sensitive names are redacted per field, and a value that is
// only a field name is harmless.
func unreliableForm(raw string) bool {
	var rest []string

	for _, pair := range strings.Split(raw, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}

		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}

		// A value that is just a field name (grant_type=password) holds no secret.
		harmlessValue := isSensitive(value) && !containsSensitive([]byte(name))
		if !isSensitive(name) && !harmlessValue {
			rest = append(rest, pair)
		}
	}

	return containsSensitive([]byte(strings.Join(rest, "&")))
}

// redactRawQuery parses and redacts raw query text, or withholds it whole.
func redactRawQuery(raw string) url.Values {
	if unreliableForm(raw) {
		return url.Values{withheldBody: {matches.RedactedValue}}
	}

	q, _ := url.ParseQuery(raw)

	return redactQuery(q)
}

func redactQuery(q url.Values) url.Values {
	out := make(url.Values, len(q))
	for k, v := range q {
		if isSensitive(k) {
			out[k] = []string{matches.RedactedValue}
		} else {
			vs := make([]string, len(v))
			for i, s := range v {
				vs[i], _ = redactJSONValue(s).(string)
			}

			out[k] = vs
		}
	}

	return out
}

var unicodeEscape = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// normalise lowercases b and decodes percent and \uXXXX escapes, skipping
// malformed ones.
func normalise(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+2 < len(b) {
			if v, err := strconv.ParseUint(string(b[i+1:i+3]), 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, b[i])
	}
	out = unicodeEscape.ReplaceAllFunc(out, func(m []byte) []byte {
		if r, err := strconv.Unquote(`"` + string(m) + `"`); err == nil {
			return []byte(r)
		}

		return m
	})

	return bytes.ToLower(out)
}

func redactRequestHeaders(h http.Header) http.Header {
	out := h.Clone()
	for name := range out {
		if matches.IsRedactedHeader(name) {
			out[name] = []string{matches.RedactedValue}
		}
	}

	return redactHeaderValues(out)
}

// redactHeaderValues masks any header value that names a sensitive field
// (a redirect Location carrying ?password=..., for example). It edits the
// given recorded copy only.
func redactHeaderValues(h http.Header) http.Header {
	for name, vals := range h {
		for _, v := range vals {
			if containsSensitive([]byte(v)) {
				h[name] = []string{matches.RedactedValue}

				break
			}
		}
	}

	return h
}

func redactResponseHeaders(h http.Header) http.Header {
	out := h.Clone()
	if out == nil {
		out = http.Header{}
	}

	if _, ok := out["Set-Cookie"]; ok {
		out["Set-Cookie"] = []string{matches.RedactedValue}
	}

	return redactHeaderValues(out)
}

func mediaType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, _, _ = strings.Cut(ct, ";")
		mt = strings.TrimSpace(mt)
	}

	return strings.ToLower(mt)
}

func isForm(mt string) bool { return mt == "application/x-www-form-urlencoded" }

// validUTF8 reports whether b is valid UTF-8, ignoring a rune cut off at the
// end when the body was truncated.
func validUTF8(b []byte, truncated bool) bool {
	if utf8.Valid(b) {
		return true
	}

	if truncated {
		for i := 1; i <= 3 && i < len(b); i++ {
			if utf8.Valid(b[:len(b)-i]) {
				return true
			}
		}
	}

	return false
}

// isText reports whether a body with this media type is recorded as text.
func isText(mt string, body []byte, truncated bool) bool {
	switch {
	case mt == "":
		return validUTF8(body, truncated)
	case mt == "application/json", strings.HasSuffix(mt, "+json"),
		strings.HasPrefix(mt, "text/"), isForm(mt),
		mt == "application/xml", strings.HasSuffix(mt, "+xml"),
		mt == "application/javascript":
		return true
	}

	return false
}

// placeholderType returns the media type shown in a body placeholder: the
// parsed type without parameters, or nothing when it still looks sensitive.
func placeholderType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = ct
		if i := strings.IndexFunc(mt, func(r rune) bool { return r == ';' || unicode.IsSpace(r) }); i >= 0 {
			mt = mt[:i]
		}
	}

	mt = strings.ToLower(strings.TrimSpace(mt))
	if containsSensitive([]byte(mt)) {
		return ""
	}

	return mt
}

func placeholder(total int64, mt string) json.RawMessage {
	if mt == "" {
		return jsonString(fmt.Sprintf("[%d bytes]", total))
	}

	return jsonString(fmt.Sprintf("[%d bytes, %s]", total, mt))
}

func jsonString(s string) json.RawMessage {
	raw, _ := json.Marshal(s)

	return raw
}

func marshalNoEscape(v any) json.RawMessage {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)

	return bytes.TrimRight(buf.Bytes(), "\n")
}

// redactJSONValue masks sensitive fields in v in place, recursing into
// containers and into strings that hold a JSON object or array.
func redactJSONValue(v any) any {
	switch t := v.(type) {
	case string:
		t = redactPathText(t)

		t, withheld := redactAssignments(t)
		if withheld {
			return withheldBody
		}

		trimmed := strings.TrimSpace(t)
		if !strings.ContainsAny(strings.ReplaceAll(t, matches.RedactedValue, ""), "{[") {
			return t
		}

		if trimmed[0] != '{' && trimmed[0] != '[' {
			if containsSensitive([]byte(t)) {
				return withheldBody
			}

			return t
		}

		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()

		var inner any
		if dec.Decode(&inner) != nil || dec.More() {
			if containsSensitive([]byte(t)) {
				return withheldBody
			}

			return t
		}

		return string(marshalNoEscape(redactJSONValue(inner)))
	case map[string]any:
		for k, val := range t {
			if isSensitive(k) {
				t[k] = matches.RedactedValue
			} else {
				t[k] = redactJSONValue(val)
			}
		}
	case []any:
		for i := range t {
			t[i] = redactJSONValue(t[i])
		}
	}

	return v
}

// redactPathText masks everything below a sensitive segment of a dotted or
// bracketed path in free text: body.user_metadata.password.SECRET becomes
// body.user_metadata.password.[REDACTED]. What follows the segment may be
// part of the key, spaces included, so the rest of the string is dropped.
// A sensitive word that is not followed by a path ("the password is wrong",
// "password. Retry") stays as it is.
func redactPathText(s string) string {
	for i := 0; i < len(s); i++ {
		if i > 0 && !strings.ContainsRune(" \t\r\n.[]\"'(", rune(s[i-1])) {
			continue
		}

		// Inside a dotted path, whatever follows the next dot or bracket is part of
		// the key, even whitespace.
		inner := i > 0 && strings.ContainsRune(".[]", rune(s[i-1]))

		for _, k := range sensitiveKeys {
			end := i + len(k)
			if end >= len(s) || !strings.EqualFold(s[i:end], k) {
				continue
			}

			if s[end] != '.' && s[end] != '[' {
				continue
			}

			if inner || (end+1 < len(s) && !strings.ContainsRune(" \t\r\n", rune(s[end+1]))) {
				return s[:end] + "." + matches.RedactedValue
			}
		}
	}

	return s
}

var assignment = func() *regexp.Regexp {
	names := make([]string, len(sensitiveKeys))
	for i, k := range sensitiveKeys {
		names[i] = regexp.QuoteMeta(k)
	}

	return regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:` + strings.Join(names, "|") + `)\s*=\s*`)
}()

// redactAssignments masks a name=value assignment of a sensitive name in plain
// text (a URL query, a header value). The value may contain quotes, commas or
// anything else, so everything after the "=" is dropped. Only a string that
// already ends in exactly [REDACTED] stays as it is. A string that only names
// one once escaped (client%5Fsecret=x) is withheld whole, reported by the
// second result. Prose such as "password: too short" is left alone.
func redactAssignments(s string) (string, bool) {
	for _, loc := range assignment.FindAllStringIndex(s, -1) {
		if s[loc[1]:] != matches.RedactedValue {
			s = s[:loc[1]] + matches.RedactedValue

			break
		}
	}

	b := []byte(s)
	for range 4 {
		b = normalise(backslashRun.ReplaceAll(b, []byte(`\`)))
		for _, loc := range assignment.FindAllIndex(b, -1) {
			if !strings.EqualFold(string(b[loc[1]:]), matches.RedactedValue) {
				return withheldBody, true
			}
		}
	}

	return s, false
}

// cleanString masks secrets embedded in a summary string.
func cleanString(s string) string {
	out, _ := redactJSONValue(s).(string)

	return out
}

// encodeRequestBody turns the captured request body (at most MaxBody+1
// bytes of total) into the JSON recorded in an Entry. Secret values never
// survive: a body that cannot be masked is withheld.
func encodeRequestBody(contentType string, body []byte, total int64) (json.RawMessage, bool) {
	if total == 0 {
		return nil, false
	}

	mt := mediaType(contentType)
	if total > MaxBody {
		return jsonString(fmt.Sprintf("[%d bytes, %s, too large to record]", total, placeholderType(contentType))), true
	}

	if !isText(mt, body, false) {
		return placeholder(total, placeholderType(contentType)), false
	}

	if isForm(mt) {
		// ParseQuery returns the pairs it could parse alongside any error,
		// which is what a handler's FormValue sees; the bad pairs drop.
		if vals, _ := url.ParseQuery(string(body)); len(vals) > 0 {
			if unreliableForm(string(body)) {
				return jsonString(withheldBody), false
			}

			return jsonString(redactQuery(vals).Encode()), false
		}
	}

	if json.Valid(body) {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()

		var v any
		if dec.Decode(&v) == nil {
			return marshalNoEscape(redactJSONValue(v)), false
		}
	}

	if containsSensitive(body) {
		return jsonString(withheldBody), false
	}

	return jsonString(string(body)), false
}

// encodeResponseBody records a response body with sensitive fields masked.
// The body holds at most MaxBody bytes of total.
func encodeResponseBody(contentType string, body []byte, total int64) (json.RawMessage, bool) {
	if total == 0 {
		return nil, false
	}

	mt := mediaType(contentType)
	truncated := total > int64(len(body))

	if !isText(mt, body, truncated) {
		return placeholder(total, placeholderType(contentType)), false
	}

	if isForm(mt) {
		if vals, _ := url.ParseQuery(string(body)); len(vals) > 0 && !truncated {
			if unreliableForm(string(body)) {
				return jsonString(withheldBody), false
			}

			return jsonString(redactQuery(vals).Encode()), false
		}
	}

	if !truncated && json.Valid(body) {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()

		var v any
		if dec.Decode(&v) == nil {
			return marshalNoEscape(redactJSONValue(v)), false
		}
	}

	if containsSensitive(body) {
		return jsonString(withheldBody), truncated
	}

	return jsonString(string(body)), truncated
}

// parseParams reads form or JSON request parameters.
func parseParams(body []byte) map[string]string {
	out := map[string]string{}

	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		for k, v := range obj {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}

		return out
	}

	// Valid JSON that is not an object (an array, say) is never a form.
	if json.Valid(body) {
		return out
	}

	if vals, err := url.ParseQuery(string(body)); err == nil {
		for k := range vals {
			out[k] = vals.Get(k)
		}
	}

	return out
}

func jsonObject(body []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	var obj map[string]any
	if dec.Decode(&obj) != nil || dec.More() {
		return nil
	}

	return obj
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)

	return s
}

// jwtClaims decodes the payload of a JWT without checking the signature.
func jwtClaims(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}

	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil
	}

	return jsonObject(payload)
}

// summarize fills the summary fields and token claims of e from the raw
// (unredacted) request and response.
func summarize(e *Entry, r *http.Request, reqBody []byte, reqComplete bool, respBody []byte, respComplete bool) {
	if strings.HasPrefix(e.Path, "/oauth/") {
		if reqComplete {
			p := parseParams(reqBody)
			e.GrantType, e.ClientID = cleanString(p["grant_type"]), cleanString(p["client_id"])
		}

		if user, _, ok := basicauth.Parse(r); ok && e.ClientID == "" {
			e.ClientID = cleanString(user)
		}
	}

	var obj map[string]any
	if respComplete {
		obj = jsonObject(respBody)
	}

	if e.Status >= http.StatusBadRequest {
		e.Error = cleanString(str(obj, "error"))
		if e.ErrorDescription = str(obj, "error_description"); e.ErrorDescription == "" {
			e.ErrorDescription = str(obj, "message")
		}

		e.ErrorDescription = cleanString(e.ErrorDescription)
	}

	claims := map[string]map[string]any{}

	if scheme, tok, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		if c := jwtClaims(strings.TrimSpace(tok)); c != nil {
			claims["request"] = redactJSONValue(c).(map[string]any)
		}
	}

	for key, name := range map[string]string{"access_token": "accessToken", "id_token": "idToken"} {
		if c := jwtClaims(str(obj, key)); c != nil {
			claims[name] = redactJSONValue(c).(map[string]any)
		}
	}

	if len(claims) > 0 {
		e.TokenClaims = claims
	}
}
