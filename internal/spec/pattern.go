package spec

import (
	"time"

	"github.com/dlclark/regexp2/v2"
	"github.com/getkin/kin-openapi/openapi3"
)

// patternTimeout bounds one pattern match so a pathological pattern or input
// cannot hang a request.
const patternTimeout = 100 * time.Millisecond

// patternOption makes a schema check compile patterns with CompilePattern.
// Every VisitJSON call needs it: kin-openapi falls back to Go's regexp
// otherwise, which rejects the spec's lookaheads.
var patternOption = openapi3.SetSchemaRegexCompiler(CompilePattern)

// patternMatcher adapts regexp2 to kin-openapi's RegexMatcher.
type patternMatcher struct{ re *regexp2.Regexp }

// MatchString reports whether s matches. A match error (the timeout) counts as
// no match, so the value is rejected rather than waved through.
func (m patternMatcher) MatchString(s string) bool {
	ok, err := m.re.MatchString(s)
	return err == nil && ok
}

// CompilePattern compiles a schema pattern with regexp2 instead of Go's
// regexp. Auth0's spec uses Perl-style lookaheads (`(?!`, `(?=`) that Go's
// regexp rejects, and regexp2 enforces them faithfully.
func CompilePattern(expr string) (openapi3.RegexMatcher, error) {
	re, err := regexp2.Compile(expr, regexp2.RE2)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = patternTimeout
	return patternMatcher{re: re}, nil
}
