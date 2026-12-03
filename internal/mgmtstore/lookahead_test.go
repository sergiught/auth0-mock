package mgmtstore

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/spec"
)

// validatedDo sends one request the way the HTTP handler does: the request
// validator runs first, and only a body it accepts reaches Serve.
func (h *harness) validatedDo(method, rawPath, body string) (int, map[string]any, []byte, error) {
	h.t.Helper()
	op, err := h.v.Resolve(method, rawPath)
	require.NoError(h.t, err)
	r := httptest.NewRequest(method, rawPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if err := h.v.ValidateRequest(r, op); err != nil {
		return 0, nil, nil, err
	}
	code, got, raw := h.do(method, rawPath, "", body)
	return code, got, raw, nil
}

// themeBody returns a small theme body the spec accepts, with logoURL as the
// widget's logo_url.
func themeBody(t *testing.T, h *harness, logoURL string) string {
	t.Helper()
	op, err := h.v.Resolve("POST", "/api/v2/branding/themes")
	require.NoError(t, err)
	body, _ := MinimalValue(op.Op.RequestBody.Value.Content["application/json"].Schema).(map[string]any)
	require.NotNil(t, body)
	fillColors(body)
	body["widget"].(map[string]any)["logo_url"] = logoURL
	return string(mustJSON(t, body))
}

// fillColors sets every empty string in m, at any depth, to a color, except
// the URL keys, which accept an empty string.
func fillColors(m map[string]any) {
	for k, v := range m {
		switch x := v.(type) {
		case map[string]any:
			fillColors(x)
		case string:
			if x == "" && !strings.HasSuffix(k, "_url") {
				m[k] = "#000000"
			}
		}
	}
}

// TestLookaheadCollectionsRefuseLookaheadBreaks sends bodies that break only
// a lookahead: a name with a NUL byte, and a theme URL of the form
// "http:host". The validator refuses both and the store keeps nothing.
func TestLookaheadCollectionsRefuseLookaheadBreaks(t *testing.T) {
	h := newHarness(t)
	_, _, _, err := h.validatedDo("POST", "/api/v2/experimentation/feature-flags",
		`{"name":"bad\u0000name","parameters":{"p":{"type":"boolean","value":true}}}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `Error at "/name": string doesn't match the regular expression`)
	_, _, _, err = h.validatedDo("POST", "/api/v2/branding/themes", themeBody(t, h, "http:example.com"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `Error at "/widget/logo_url": string doesn't match the regular expression`)
	assert.Empty(t, h.s.Export())
}

// TestLookaheadCollectionsRoundTrip stores one of each collection whose name
// or URL patterns use lookaheads, then reads, lists, patches and deletes it.
// Every response, its id included, matches the spec.
func TestLookaheadCollectionsRoundTrip(t *testing.T) {
	h := newHarness(t)
	create := func(path, body string, want int) map[string]any {
		t.Helper()
		code, got, raw, err := h.validatedDo("POST", path, body)
		require.NoError(t, err)
		require.Equal(t, want, code, string(raw))
		return got
	}
	flag := create("/api/v2/experimentation/feature-flags", `{"name":"new-login","parameters":{"p":{"type":"boolean","value":true}}}`, 201)
	flagPath := "/api/v2/experimentation/feature-flags/" + url.PathEscape(flag["id"].(string))
	variation := create(flagPath+"/variations", `{"name":"variant-a","overrides":{}}`, 201)
	assert.Equal(t, flag["id"], variation["feature_flag_id"])
	segment := create("/api/v2/experimentation/segments", `{"name":"beta-users","rules":[{"match":{"country":["RO"]}}]}`, 201)
	experiment := create("/api/v2/experimentation/experiments",
		`{"name":"login-test","feature_flag_id":"`+flag["id"].(string)+`","authentication_flow":"authentication","allocation_strategy":"percentage","allocations":[{"variation_id":"`+variation["id"].(string)+`","is_control":true}]}`, 201)
	theme := create("/api/v2/branding/themes", themeBody(t, h, "https://example.com/logo.png"), 200)

	// The variation goes first, so deleting the flag does not take it along.
	cases := []struct {
		name, path, idField, patch string
		obj                        map[string]any
		listed                     bool
	}{
		{"variation", flagPath + "/variations", "id", `{"description":"variant a"}`, variation, true},
		{"feature flag", "/api/v2/experimentation/feature-flags", "id", `{"description":"new login page"}`, flag, true},
		{"segment", "/api/v2/experimentation/segments", "id", `{"description":"beta users"}`, segment, true},
		{"experiment", "/api/v2/experimentation/experiments", "id", `{"description":"login test"}`, experiment, true},
		{"theme", "/api/v2/branding/themes", "themeId", themeBody(t, h, ""), theme, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, _ := c.obj[c.idField].(string)
			require.NotEmpty(t, id)
			item := c.path + "/" + url.PathEscape(id)

			code, got, raw := h.do("GET", item, "", "")
			require.Equal(t, 200, code, string(raw))
			assert.Equal(t, c.obj, got)

			if c.listed {
				code, _, raw = h.do("GET", c.path, "", "")
				require.Equal(t, 200, code, string(raw))
				assert.Contains(t, string(raw), id)
			}

			code, patched, raw, err := h.validatedDo("PATCH", item, c.patch)
			require.NoError(t, err)
			require.Equal(t, 200, code, string(raw))
			assert.Equal(t, id, patched[c.idField])

			code, _, raw = h.do("DELETE", item, "", "")
			require.Less(t, code, 300, string(raw))
			code, _, _ = h.do("GET", item, "", "")
			assert.Equal(t, 404, code)
		})
	}
}

// TestIDFormatsCoverPatternedIDs checks every stored collection whose
// response gives its id a pattern has an id format that fits the pattern, so
// a spec update adding one fails here rather than as a 400 on every create.
func TestIDFormatsCoverPatternedIDs(t *testing.T) {
	e, _, _ := loadShared(t)
	for _, r := range e.routes {
		if r.Kind != KindCreate {
			continue
		}
		_, resp, _ := e.schemas(r.Collection)
		prop := schemaProps(resp)[r.IDField]
		if prop == nil || prop.Value == nil || prop.Value.Pattern == "" {
			continue
		}
		f, ok := idFormats[prop.Value.Pattern]
		if !assert.True(t, ok, "%s: no id format for %s", r.Collection, prop.Value.Pattern) {
			continue
		}
		re, err := spec.CompilePattern(prop.Value.Pattern)
		require.NoError(t, err)
		assert.True(t, re.MatchString(f.generate()), r.Collection)
		assert.True(t, re.MatchString(f.minimal()), r.Collection)
	}
}

// TestSeededVariationTakesItsFlagID loads a variation under a seeded flag,
// with another flag's id in its body, and checks it carries the id of the
// flag it is seeded under, also after an export and reload.
func TestSeededVariationTakesItsFlagID(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(raw(t, `{
	  "experimentation/feature-flags": [{"id": "flg_seed", "name": "seeded", "parameters": {"p": {"type": "boolean", "value": true}}}],
	  "experimentation/feature-flags/flg_seed/variations": [{"id": "var_seed", "name": "variant", "overrides": {}, "feature_flag_id": "flg_other"}]
	}`)))
	code, got, raw := h.do("GET", "/api/v2/experimentation/feature-flags/flg_seed/variations/var_seed", "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, "flg_seed", got["feature_flag_id"])

	s2 := h.reloadExport()
	o, ok := s2.get("/experimentation/feature-flags/flg_seed/variations", "var_seed")
	require.True(t, ok)
	assert.Equal(t, "flg_seed", o["feature_flag_id"])
}

// TestSeededVariationNullFlagIDKeepsParent checks a null feature_flag_id in a
// variation seed is not taken as a removal: the variation still carries the
// id of the flag it is seeded under.
func TestSeededVariationNullFlagIDKeepsParent(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(raw(t, `{
	  "experimentation/feature-flags": [{"id": "flg_seed", "name": "seeded", "parameters": {"p": {"type": "boolean", "value": true}}}],
	  "experimentation/feature-flags/flg_seed/variations": [{"id": "var_seed", "name": "variant", "overrides": {}, "feature_flag_id": null}]
	}`)))
	code, got, raw := h.do("GET", "/api/v2/experimentation/feature-flags/flg_seed/variations/var_seed", "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, "flg_seed", got["feature_flag_id"])
}
