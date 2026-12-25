package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sharedBundle is bundle's output, built once for the tests that only read it.
var sharedBundle = sync.OnceValues(func() (*openapi3.T, error) { return bundle("http://localhost:8080") })

func TestBundleMergesEveryFragment(t *testing.T) {
	doc, err := sharedBundle()
	require.NoError(t, err)

	// Mgmt API base path survives and paths are prefixed with /api/v2 so that
	// the merged doc matches the routes the mock actually serves.
	assert.NotNil(t, doc.Paths.Value("/api/v2/users/{id}"),
		"base /api/v2/users/{id} should be present after prefixing")

	// Auth API fragment is merged.
	require.NotNil(t, doc.Paths.Value("/oauth/token"))
	assert.NotNil(t, doc.Paths.Value("/oauth/token").GetOperation("POST"))

	// The admin0 fragment is merged.
	require.NotNil(t, doc.Paths.Value("/admin0/reset"))
	assert.NotNil(t, doc.Paths.Value("/admin0/reset").GetOperation("POST"))

	// Service fragment is merged.
	require.NotNil(t, doc.Paths.Value("/healthz"))
	require.NotNil(t, doc.Paths.Value("/openapi.json"))
}

func TestBundleDetectsConflicts(t *testing.T) {
	// Pass a fragment that re-declares POST /oauth/token to force a conflict.
	conflicting := []byte(`openapi: 3.1.0
info: { title: bad, version: "1.0" }
paths:
  /oauth/token:
    post:
      summary: duplicate
      responses: { "200": { description: ok } }
`)
	_, err := bundleWithExtras("http://localhost:8080", [][]byte{conflicting})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "conflict")
	assert.Contains(t, err.Error(), "/oauth/token")
}

func TestBundleStripsUpstreamProse(t *testing.T) {
	doc, err := sharedBundle()
	require.NoError(t, err)

	// An upstream Auth0 operation: prose stripped, structure kept.
	usersGet := doc.Paths.Value("/api/v2/users/{id}").GetOperation("GET")
	require.NotNil(t, usersGet)
	assert.Empty(t, usersGet.Description, "upstream operation description must be blanked")
	assert.Empty(t, usersGet.Extensions, "upstream operation x- extensions must be dropped")
	assert.NotEmpty(t, usersGet.Summary, "summaries are kept — short factual labels")

	// Response.description is required by OpenAPI: blanked, not removed.
	resp200 := usersGet.Responses.Map()["200"]
	require.NotNil(t, resp200)
	require.NotNil(t, resp200.Value)
	require.NotNil(t, resp200.Value.Description,
		"Response.description is required — must stay non-nil after stripping")

	// Auth0-mock's own fragment prose, merged after the strip, survives.
	tokenPost := doc.Paths.Value("/oauth/token").GetOperation("POST")
	require.NotNil(t, tokenPost)
	assert.NotEmpty(t, tokenPost.Description,
		"auth0-mock's own fragment descriptions must be preserved")

	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	body := string(raw)
	// Auth0's documentation links and x-description prose are gone.
	assert.NotContains(t, body, "auth0.com/docs",
		"Auth0 documentation links must not survive in the merged spec")
	assert.NotContains(t, body, "x-description-",
		"Auth0's x-description-N prose extensions must be dropped")
	// OAuth grant-type URNs are protocol identifiers, not prose — kept.
	assert.Contains(t, body, "http://auth0.com/oauth/grant-type/",
		"grant-type URNs are protocol identifiers and must survive")
}

func TestRunStripDropsRefSiblingDescriptions(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw.json")
	out := filepath.Join(dir, "out.json")
	require.NoError(t, os.WriteFile(raw, []byte(`{
  "openapi": "3.1.0",
  "info": {"title": "Auth0 Management API", "version": "2.0"},
  "paths": {},
  "components": {"schemas": {
    "Mode": {"type": "string"},
    "Config": {"type": "object", "properties": {
      "mode": {"$ref": "#/components/schemas/Mode", "description": "Auth0 sibling prose"},
      "choice": {"oneOf": [{"$ref": "#/components/schemas/Mode", "description": "Auth0 array sibling prose"}]}
    }}
  }}
}`), 0o600))

	require.NoError(t, runStrip(raw, out))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "Auth0 sibling prose",
		"a description written next to $ref is Auth0 prose too")
	assert.NotContains(t, string(body), "Auth0 array sibling prose",
		"a $ref inside oneOf/allOf lists must be stripped as well")
	assert.Contains(t, string(body), `"$ref": "#/components/schemas/Mode"`)
}

func TestRunStripReportsBadInput(t *testing.T) {
	dir := t.TempDir()
	notJSON := filepath.Join(dir, "not-json.json")
	require.NoError(t, os.WriteFile(notJSON, []byte(`{"openapi":`), 0o600))
	valid := filepath.Join(dir, "valid.json")
	require.NoError(t, os.WriteFile(valid, []byte(
		`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{}}`), 0o600))

	tests := []struct {
		name, raw, out, wantErr string
	}{
		{"missing raw file", filepath.Join(dir, "missing.json"), filepath.Join(dir, "out.json"), "read raw spec"},
		{"raw file is not JSON", notJSON, filepath.Join(dir, "out.json"), "parse raw spec"},
		{"output directory missing", valid, filepath.Join(dir, "no-such-dir", "out.json"), "write "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runStrip(tt.raw, tt.out)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestBundleRewritesInfoForAuth0Mock(t *testing.T) {
	doc, err := sharedBundle()
	require.NoError(t, err)
	require.NotNil(t, doc.Info)

	// Title and description must be auth0-mock's, not Auth0's.
	assert.Equal(t, "auth0-mock API", doc.Info.Title)
	assert.Contains(t, doc.Info.Description, "auth0-mock")
	assert.NotContains(t, doc.Info.Description, "Auth0 Management API v2.",
		"info.description must not be the upstream Mgmt API blurb")

	// Auth0 Support contact + Auth0 ToS must be gone.
	require.NotNil(t, doc.Info.Contact)
	assert.Equal(t, "auth0-mock", doc.Info.Contact.Name)
	assert.NotEqual(t, "Auth0 Support", doc.Info.Contact.Name)
	assert.Empty(t, doc.Info.TermsOfService,
		"termsOfService must not be carried over from the upstream Auth0 spec")

	// License must be set so Scalar can render the project licence.
	require.NotNil(t, doc.Info.License)
	assert.Equal(t, "MIT", doc.Info.License.Name)

	// ExternalDocs must point at the project, not Auth0's Mgmt API docs.
	require.NotNil(t, doc.ExternalDocs)
	assert.NotContains(t, doc.ExternalDocs.URL, "auth0.com",
		"externalDocs.url must not be Auth0's; it shipped from the upstream spec")
	assert.Contains(t, doc.ExternalDocs.URL, "github.com/sergiught/auth0-mock")
}

func TestBundleMergesFragmentTagsIntoBase(t *testing.T) {
	doc, err := sharedBundle()
	require.NoError(t, err)
	names := map[string]string{}
	for _, t := range doc.Tags {
		if t == nil {
			continue
		}
		names[t.Name] = t.Description
	}
	// Every surface sub-tag must be merged in with a description from its
	// fragment so Scalar renders a real section header.
	surfaceTags := []string{
		"OAuth & OIDC", "Database Connections", "Passwordless",
		"Claims", "Permissions", "MFA", "Expectations",
		"Service",
	}
	for _, expected := range surfaceTags {
		desc, ok := names[expected]
		require.Truef(t, ok, "merged base.Tags must include fragment tag %q", expected)
		assert.NotEmptyf(t, desc, "tag %q must carry a description from its fragment", expected)
	}
}

func TestBundleAppliesTagGroupsForSidebar(t *testing.T) {
	doc, err := sharedBundle()
	require.NoError(t, err)
	require.NotNil(t, doc.Extensions)
	raw, ok := doc.Extensions["x-tagGroups"]
	require.True(t, ok, "merged doc must carry x-tagGroups for Scalar sidebar grouping")

	// Marshal/unmarshal so we get back a plain Go shape we can inspect regardless
	// of the source slice's typed elements.
	body, err := json.Marshal(raw)
	require.NoError(t, err)
	var groups []struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	require.NoError(t, json.Unmarshal(body, &groups))

	byName := map[string][]string{}
	for _, g := range groups {
		byName[g.Name] = g.Tags
	}
	require.Contains(t, byName, "Authentication API")
	require.Contains(t, byName, "Management API")
	require.Contains(t, byName, "admin0")
	require.Contains(t, byName, "Service")
	assert.NotContains(t, byName, "Mock Control",
		"there must be no separate Mock Control bucket — siblings inherit the parent's group")

	// Surface groups carry their fragment sub-tags so the group→tag nesting is
	// meaningful, not a redundant single-tag wrapper.
	assert.ElementsMatch(t,
		[]string{"OAuth & OIDC", "Database Connections", "Passwordless"},
		byName["Authentication API"])
	assert.ElementsMatch(t,
		[]string{
			"Claims", "Claim Mappings", "Permissions", "MFA", "Expectations", "Journal", "Traffic",
			"Authorize errors", "Faults", "Clock", "Signing key", "Event Producer", "Namespaces",
		},
		byName["admin0"])
	assert.Equal(t, []string{"Service"}, byName["Service"])
	assert.NotEmpty(t, byName["Management API"],
		"Management API group must contain the upstream Auth0 tags")
	// Only Auth0's own routes belong there: a fragment tag missing from
	// applyTagGroups ends up in this group too.
	for path, item := range doc.Paths.Map() {
		if strings.HasPrefix(path, "/api/v2/") {
			continue
		}
		for _, op := range item.Operations() {
			for _, tag := range op.Tags {
				assert.NotContainsf(t, byName["Management API"], tag,
					"tag %q of %s leaked into the Management API group", tag, path)
			}
		}
	}
	// Upstream Auth0 tags are title-cased ("client-grants" -> "Client Grants")
	// so the sidebar reads consistently with the Title Case fragment tags.
	for _, tag := range byName["Management API"] {
		require.NotEmpty(t, tag)
		assert.NotContainsf(t, tag, "-",
			"Management API tag %q must be title-cased, not kebab-case", tag)
		first := tag[0]
		assert.Truef(t, first >= 'A' && first <= 'Z',
			"Management API tag %q must start with an uppercase letter", tag)
	}

	// Critical x-tagGroups invariant: every tag used by an operation must
	// belong to exactly one group, else Scalar drops it from the sidebar.
	used := map[string]struct{}{}
	for _, item := range doc.Paths.Map() {
		for _, op := range item.Operations() {
			for _, tag := range op.Tags {
				used[tag] = struct{}{}
			}
		}
	}
	grouped := map[string]int{}
	for _, g := range groups {
		for _, tag := range g.Tags {
			grouped[tag]++
		}
	}
	for tag := range used {
		assert.Equalf(t, 1, grouped[tag],
			"tag %q must be in exactly one x-tagGroup (found in %d)", tag, grouped[tag])
	}
	for tag := range grouped {
		_, isUsed := used[tag]
		assert.Truef(t, isUsed, "x-tagGroups references tag %q that no operation uses", tag)
	}
}

func TestRunWritesMergedSpec(t *testing.T) {
	out := filepath.Join(t.TempDir(), "merged.json")

	require.NoError(t, run(out, "http://example.test:9999"))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	var doc struct {
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(body, &doc))
	require.NotEmpty(t, doc.Servers)
	assert.Equal(t, "http://example.test:9999", doc.Servers[0].URL)
	assert.Contains(t, doc.Paths, "/oauth/token")
	assert.Equal(t, byte('\n'), body[len(body)-1], "output ends with a newline")
}

func TestRunReportsWriteError(t *testing.T) {
	out := filepath.Join(t.TempDir(), "no-such-dir", "merged.json")

	err := run(out, "http://localhost:8080")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "write "+out)
}

func TestRunStripBlanksProseAcrossComponents(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw.json")
	out := filepath.Join(dir, "out.json")
	require.NoError(t, os.WriteFile(raw, []byte(`{
  "openapi": "3.1.0",
  "info": {"title": "Auth0 Management API", "version": "2.0", "description": "PROSE-info",
           "termsOfService": "https://example.test/tos", "contact": {"name": "PROSE-contact"},
           "license": {"name": "PROSE-license"}},
  "servers": [{"url": "https://{tenant}/api/v2", "description": "PROSE-server",
               "variables": {"tenant": {"default": "x", "description": "PROSE-var"}}}],
  "paths": {},
  "components": {
    "securitySchemes": {"oauth": {"type": "oauth2", "description": "PROSE-scheme",
      "flows": {"clientCredentials": {"tokenUrl": "https://example.test/t", "scopes": {}}}}},
    "parameters": {"P": {"name": "p", "in": "query", "description": "PROSE-param", "schema": {"type": "string", "description": "PROSE-pschema"}}},
    "headers": {"H": {"description": "PROSE-header", "schema": {"type": "string", "description": "PROSE-hschema"}}},
    "requestBodies": {"B": {"description": "PROSE-body", "content": {"application/json": {"schema": {"type": "object", "description": "PROSE-bschema"}}}}},
    "responses": {"R": {"description": "PROSE-response",
      "headers": {"X-Rate": {"description": "PROSE-rhdr", "schema": {"type": "integer", "description": "PROSE-rhschema"}}},
      "content": {"application/json": {"schema": {"type": "object", "description": "PROSE-rschema"}}}}}
  }
}`), 0o600))

	require.NoError(t, runStrip(raw, out))

	body, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "PROSE-", "every authored description must be gone")
	assert.Contains(t, string(body), "https://{tenant}/api/v2", "server URL is structural and kept")
	assert.Contains(t, string(body), "X-Rate", "structure survives")
}

func TestStripResponseRefBlanksButKeepsDescriptionField(t *testing.T) {
	stripResponseRef(nil) // Must not panic.

	desc := "prose"
	ref := &openapi3.ResponseRef{
		Extensions: map[string]any{"x-a": 1},
		Value: &openapi3.Response{
			Description: &desc,
			Extensions:  map[string]any{"x-b": 1},
			Headers: openapi3.Headers{
				"nil":     nil,
				"novalue": &openapi3.HeaderRef{},
				"full": &openapi3.HeaderRef{
					Extensions: map[string]any{"x-c": 1},
					Value: &openapi3.Header{Parameter: openapi3.Parameter{
						Description: "prose",
						Extensions:  map[string]any{"x-d": 1},
					}},
				},
			},
		},
	}
	stripResponseRef(ref)

	assert.Empty(t, ref.Extensions)
	assert.Empty(t, ref.Value.Extensions)
	require.NotNil(t, ref.Value.Description, "Response.description is required, so it is blanked, not dropped")
	assert.Equal(t, "", *ref.Value.Description)
	full := ref.Value.Headers["full"]
	assert.Empty(t, full.Extensions)
	assert.Empty(t, full.Value.Description)
	assert.Empty(t, full.Value.Extensions)

	// A ref with no resolved value only loses its extensions.
	bare := &openapi3.ResponseRef{Extensions: map[string]any{"x": 1}}
	stripResponseRef(bare)
	assert.Empty(t, bare.Extensions)
}

func TestMergeConflictsAndMismatches(t *testing.T) {
	scheme := func(typ, sch, format string) *openapi3.SecuritySchemeRef {
		return &openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: typ, Scheme: sch, BearerFormat: format}}
	}
	schemaDoc := func(names ...string) *openapi3.T {
		d := &openapi3.T{Components: &openapi3.Components{Schemas: openapi3.Schemas{}}}
		for _, n := range names {
			d.Components.Schemas[n] = &openapi3.SchemaRef{Value: &openapi3.Schema{}}
		}
		return d
	}
	secDoc := func(name string, ref *openapi3.SecuritySchemeRef) *openapi3.T {
		return &openapi3.T{Components: &openapi3.Components{SecuritySchemes: openapi3.SecuritySchemes{name: ref}}}
	}

	t.Run("duplicate schema", func(t *testing.T) {
		err := mergeSchemas(schemaDoc("User"), schemaDoc("User"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `schema "User"`)
	})
	t.Run("schemas initialise a bare base", func(t *testing.T) {
		base := &openapi3.T{}
		require.NoError(t, mergeSchemas(base, schemaDoc("User")))
		assert.Contains(t, base.Components.Schemas, "User")
	})
	t.Run("schemas with a nil base map", func(t *testing.T) {
		base := &openapi3.T{Components: &openapi3.Components{}}
		require.NoError(t, mergeSchemas(base, schemaDoc("User")))
		assert.Contains(t, base.Components.Schemas, "User")
	})
	t.Run("fragment without schemas is a no-op", func(t *testing.T) {
		base := schemaDoc("A")
		require.NoError(t, mergeSchemas(base, &openapi3.T{}))
		assert.Len(t, base.Components.Schemas, 1)
	})
	t.Run("different security scheme shape conflicts", func(t *testing.T) {
		err := mergeSecuritySchemes(secDoc("bearerAuth", scheme("http", "bearer", "JWT")),
			secDoc("bearerAuth", scheme("apiKey", "", "")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), `security scheme "bearerAuth"`)
	})
	t.Run("equivalent security scheme is skipped", func(t *testing.T) {
		base := secDoc("bearerAuth", scheme("http", "bearer", "jwt"))
		require.NoError(t, mergeSecuritySchemes(base, secDoc("bearerAuth", scheme("HTTP", "Bearer", "JWT"))))
		assert.Len(t, base.Components.SecuritySchemes, 1)
		assert.Equal(t, "jwt", base.Components.SecuritySchemes["bearerAuth"].Value.BearerFormat, "the base value is not overwritten")
		assert.Equal(t, "http", base.Components.SecuritySchemes["bearerAuth"].Value.Type)
	})
	t.Run("security schemes initialise a bare base", func(t *testing.T) {
		base := &openapi3.T{}
		require.NoError(t, mergeSecuritySchemes(base, secDoc("a", scheme("http", "bearer", ""))))
		assert.Contains(t, base.Components.SecuritySchemes, "a")
	})
	t.Run("security schemes with a nil base map", func(t *testing.T) {
		base := &openapi3.T{Components: &openapi3.Components{}}
		require.NoError(t, mergeSecuritySchemes(base, secDoc("a", scheme("http", "bearer", ""))))
		assert.Contains(t, base.Components.SecuritySchemes, "a")
	})
	t.Run("fragment without security schemes is a no-op", func(t *testing.T) {
		require.NoError(t, mergeSecuritySchemes(&openapi3.T{}, &openapi3.T{}))
	})

	t.Run("mergeFragment propagates each conflict", func(t *testing.T) {
		pathDoc := func() *openapi3.T {
			p := openapi3.NewPaths()
			p.Set("/x", &openapi3.PathItem{Get: &openapi3.Operation{}})
			return &openapi3.T{Paths: p}
		}
		withTag := func() *openapi3.T { return &openapi3.T{Tags: openapi3.Tags{{Name: "t"}}} }

		tests := []struct {
			name       string
			base, frag *openapi3.T
			wantErr    string
		}{
			{"path", pathDoc(), pathDoc(), "GET /x"},
			{"schema", schemaDoc("S"), schemaDoc("S"), `schema "S"`},
			{"security scheme",
				secDoc("s", scheme("http", "bearer", "")), secDoc("s", scheme("apiKey", "", "")), `security scheme "s"`},
			{"tag", withTag(), withTag(), `tag "t"`},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if tt.base.Paths == nil {
					tt.base.Paths = openapi3.NewPaths()
				}
				err := mergeFragment(tt.base, tt.frag)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			})
		}
	})
}

func TestSecuritySchemesEqual(t *testing.T) {
	ref := func(typ string) *openapi3.SecuritySchemeRef {
		return &openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: typ}}
	}
	tests := []struct {
		name string
		a, b *openapi3.SecuritySchemeRef
		want bool
	}{
		{"both nil", nil, nil, true},
		{"one nil", ref("http"), nil, false},
		{"both nil values", &openapi3.SecuritySchemeRef{}, &openapi3.SecuritySchemeRef{}, true},
		{"one nil value", ref("http"), &openapi3.SecuritySchemeRef{}, false},
		{"type differs", ref("http"), ref("apiKey"), false},
		{"case-insensitive match", ref("http"), ref("HTTP"), true},
		{"scheme differs",
			&openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: "http", Scheme: "bearer"}},
			&openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: "http", Scheme: "basic"}}, false},
		{"bearer format differs",
			&openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: "http", BearerFormat: "JWT"}},
			&openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: "http", BearerFormat: "opaque"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, securitySchemesEqual(tt.a, tt.b))
		})
	}
}
