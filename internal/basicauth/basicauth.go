// Package basicauth parses the client credentials of an HTTP Basic
// Authorization header the lenient way the token endpoint accepts them.
package basicauth

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

// Parse returns the client id and secret from a well-formed
// `Authorization: Basic` header. It trims the header, matches the scheme
// case-insensitively and trims the credential before decoding it. Per RFC 6749
// section 2.3.1 each half is form-unescaped, falling back to the raw value.
// The result is not ok for a missing or malformed header.
func Parse(r *http.Request) (id, secret string, ok bool) {
	scheme, cred, found := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}

	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return "", "", false
	}

	id, secret, found = strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}

	return unescape(id), unescape(secret), true
}

func unescape(v string) string {
	if u, err := url.QueryUnescape(v); err == nil {
		return u
	}

	return v
}
