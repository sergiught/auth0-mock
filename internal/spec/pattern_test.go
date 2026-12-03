package spec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
)

func requestErr(t *testing.T, v *Validator, method, path, body string) error {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return v.ValidateRequest(req, Operation{})
}

func fullValidator(t *testing.T) *Validator {
	t.Helper()
	s, err := Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	v, err := NewValidator(s)
	require.NoError(t, err)
	return v
}

func TestValidateRequest_LookaheadPattern(t *testing.T) {
	v := fullValidator(t)
	const path = "/api/v2/experimentation/feature-flags"
	body := func(name string) string {
		return `{"name":"` + name + `","parameters":{"p":{"type":"boolean","value":true}}}`
	}

	assert.NoError(t, requestErr(t, v, http.MethodPost, path, body("my-flag")))
	assert.NoError(t, requestErr(t, v, http.MethodPost, path, body("a b c")))
	assert.Error(t, requestErr(t, v, http.MethodPost, path, body(" lead")))
	assert.Error(t, requestErr(t, v, http.MethodPost, path, body("trail ")))
}

func TestValidateRequest_CompilablePattern(t *testing.T) {
	v := fullValidator(t)
	const path = "/api/v2/log-streams"
	body := func(endpoint string) string {
		return `{"name":"s","type":"http","sink":{"httpEndpoint":"` + endpoint + `"}}`
	}

	assert.NoError(t, requestErr(t, v, http.MethodPost, path, body("https://example.com/logs")))
	assert.Error(t, requestErr(t, v, http.MethodPost, path, body("http://example.com/logs")))
}

// schemaValue visits value against components.schemas[name].properties[prop]
// with the regexp2 compiler, the way request validation does.
func schemaValue(t *testing.T, name, prop string, value any) error {
	t.Helper()
	s, err := Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	parent := s.Doc.Components.Schemas[name]
	require.NotNil(t, parent, name)
	field := parent.Value.Properties[prop]
	require.NotNil(t, field, prop)
	return field.Value.VisitJSON(value, openapi3.SetSchemaRegexCompiler(CompilePattern))
}

func TestPattern_BrandingThemeURL(t *testing.T) {
	for _, ok := range []string{"", "https://example.com/logo.png", "https://example.com:8443/a/b?x=1#f"} {
		assert.NoError(t, schemaValue(t, "BrandingThemeWidget", "logo_url", ok), ok)
	}
	for _, bad := range []string{"http://example.com/logo.png", "ftp://example.com/x", "https:/example.com", "https:///x"} {
		assert.Error(t, schemaValue(t, "BrandingThemeWidget", "logo_url", bad), bad)
	}
}

func TestPattern_ConnectionNamePrefixTemplate(t *testing.T) {
	s, err := Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	sch := s.Doc.Components.Schemas["ConnectionNamePrefixTemplate"]
	require.NotNil(t, sch)
	opt := openapi3.SetSchemaRegexCompiler(CompilePattern)
	for _, ok := range []string{"abc", "a-b", "{org_id}-x", "{org_name}"} {
		assert.NoError(t, sch.Value.VisitJSON(ok, opt), ok)
	}
	for _, bad := range []string{"-bad", "a--b", "a b"} {
		assert.Error(t, sch.Value.VisitJSON(bad, opt), bad)
	}
}

func TestPattern_TimeoutRejects(t *testing.T) {
	m, err := CompilePattern(`^(a+)+$`)
	require.NoError(t, err)
	assert.False(t, m.MatchString(strings.Repeat("a", 64)+"b"))
}

func TestPattern_KeepsGoRegexpSemantics(t *testing.T) {
	s, err := Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	opt := openapi3.SetSchemaRegexCompiler(CompilePattern)

	name := s.Doc.Components.Schemas["ConnectionName"]
	require.NotNil(t, name)
	assert.NoError(t, name.Value.VisitJSON("abc", opt))
	assert.Error(t, name.Value.VisitJSON("abc\n", opt), "$ must not match before a trailing newline")

	digits := s.Doc.Components.Schemas["ConnectionClientIdLine"]
	require.NotNil(t, digits)
	assert.NoError(t, digits.Value.VisitJSON("0123456789", opt))
	assert.Error(t, digits.Value.VisitJSON("٠١٢٣٤٥٦٧٨٩", opt), `\d must stay ASCII-only`)
}

func TestCompilePattern_InvalidPattern(t *testing.T) {
	m, err := CompilePattern("(")
	assert.Error(t, err)
	assert.Nil(t, m)
}
