// Package stubpath spells stub paths. The Go client uses it as well as the
// server, so it imports only the standard library.
package stubpath

import (
	"net/url"
	"regexp"
	"strings"
)

// escape matches one percent-escaped byte.
var escape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// segmentEscaper escapes what would change the meaning of a path if it stood
// unescaped in an ID: a slash, a brace, and the percent sign itself.
var segmentEscaper = strings.NewReplacer("%", "%25", "/", "%2F", "{", "%7B", "}", "%7D")

// IsTemplate reports whether path holds a {placeholder}. Escaped braces are
// part of an ID.
func IsTemplate(path string) bool { return strings.ContainsAny(path, "{}") }

// Canonical returns the one spelling of a concrete path that stubs are stored
// and looked up under, so auth0%7C1 and auth0|1 are the same ID. A slash inside
// an ID stays escaped: users/x%2Froles is a user, users/x/roles is not. A
// template is returned as it is.
func Canonical(path string) string {
	if IsTemplate(path) {
		return path
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		// A % that starts no valid escape is taken as it is.
		segment = escape.ReplaceAllStringFunc(segment, func(e string) string {
			s, _ := url.PathUnescape(e)
			return s
		})
		segments[i] = segmentEscaper.Replace(segment)
	}
	return strings.Join(segments, "/")
}
