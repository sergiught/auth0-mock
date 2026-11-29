package mgmtstore

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func raw(t *testing.T, s string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(s), &m))
	return m
}

const seedData = `{
  "users": [
    {"user_id": "auth0|u1", "email": "a@example.com", "connection": "Username-Password-Authentication", "password": "Secret123!"},
    {"email": "b@example.com", "connection": "Username-Password-Authentication"}
  ],
  "roles": [{"name": "admin"}],
  "organizations": [{"id": "org_1", "name": "acme"}],
  "organizations/org_1/invitations": [
    {"inviter": {"name": "Ann"}, "invitee": {"email": "c@example.com"}, "client_id": "abc"}
  ],
  "tenants/settings": {"friendly_name": "Mock"}
}`

func TestLoadAndExportRoundTrip(t *testing.T) {
	e, _ := loadEngine(t)
	s1 := e.NewStore(fixedNow)
	require.NoError(t, s1.Load(raw(t, seedData)))
	out1 := s1.Export()
	assert.Len(t, out1["users"], 2)
	assert.Contains(t, out1, "tenants/settings")
	assert.Contains(t, out1, "organizations/org_1/invitations")

	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))

	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
}

func TestLoadKeepsIDsAndStamps(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{"organizations": [{"id": "org_1", "name": "acme"}],
	  "organizations/org_1/invitations": [{"id": "inv_1", "created_at": "2020-01-01T00:00:00.000Z",
	    "inviter": {"name": "Ann"}, "invitee": {"email": "c@example.com"}, "client_id": "abc"}]}`)))
	o, ok := s.get("/organizations/org_1/invitations", "inv_1")
	require.True(t, ok)
	assert.Equal(t, "2020-01-01T00:00:00.000Z", o["created_at"])
}

func TestLoadErrorsNameItem(t *testing.T) {
	e, _ := loadEngine(t)
	err := e.NewStore(fixedNow).Load(raw(t, `{"users": [
	  {"email": "a@example.com", "connection": "c"},
	  {"email": 5, "connection": "c"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.users[1]: ")

	err = e.NewStore(fixedNow).Load(raw(t, `{"roles": [{"name": "a", "bogus": 1}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.roles[0]: ")
	assert.Contains(t, err.Error(), "bogus")

	err = e.NewStore(fixedNow).Load(raw(t, `{"organizations": [{"id": "x", "name": "a"}, {"id": "x", "name": "b"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.organizations[1]: ")
}

func TestLoadUnknownKey(t *testing.T) {
	e, _ := loadEngine(t)
	err := e.NewStore(fixedNow).Load(raw(t, `{"nope": []}`))
	require.Error(t, err)
	assert.Equal(t, `management."nope": not a stored collection or settings path`, err.Error())
}

func TestLoadNestedNeedsParent(t *testing.T) {
	e, _ := loadEngine(t)
	err := e.NewStore(fixedNow).Load(raw(t, `{"organizations/org_9/invitations": [
	  {"inviter": {"name": "Ann"}, "invitee": {"email": "c@example.com"}, "client_id": "abc"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `management."organizations/org_9/invitations"`)
}

func TestExportOmitsPassword(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, seedData)))
	u, ok := s.get("/users", "auth0|u1")
	require.True(t, ok)
	assert.NotContains(t, u, "password")
	pw, _ := s.password("auth0|u1")
	assert.Equal(t, "Secret123!", pw)
	for _, item := range s.Export()["users"].([]Object) {
		assert.NotContains(t, item, "password")
	}
}

func TestCheckSeedDoesNotTouchStore(t *testing.T) {
	e, _ := loadEngine(t)
	require.NoError(t, e.CheckSeed(raw(t, seedData)))
	assert.Error(t, e.CheckSeed(raw(t, `{"nope": []}`)))
}

func TestLoadFailureLeavesStoreUnchanged(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, seedData)))
	before := s.Export()

	// "roles" sorts before "users" and loads; "users" then fails.
	err := s.Load(raw(t, `{"roles": [{"name": "new"}], "users": [{"email": 5, "connection": "c"}]}`))
	require.Error(t, err)
	assert.Equal(t, before, s.Export())
}

func TestLoadStoresEncodedKeyWhereServeLooksIt(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(raw(t, `{"users": [{"user_id": "auth0|abc", "connection": "x"}],
	  "users/auth0%7Cabc/authentication-methods": [{"id": "am_1", "type": "totp"}]}`)))
	code, _, body := h.do("GET", "/api/v2/users/auth0%7Cabc/authentication-methods", "", "")
	assert.Equal(t, 200, code)
	assert.Contains(t, string(body), "am_1")
}

// exportJSON is the export as one JSON string, for substring checks.
func (s *Store) exportJSON(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(s.Export())
	require.NoError(t, err)
	return string(b)
}

func TestLoadRejectsBadResponseOnlyValue(t *testing.T) {
	e, _ := loadEngine(t)
	err := e.NewStore(fixedNow).Load(raw(t, `{"users": [{"user_id": "auth0|seeded", "connection": "c", "logins_count": "many"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.users[0]: ")
	assert.Contains(t, err.Error(), `"logins_count"`)

	require.NoError(t, e.NewStore(fixedNow).Load(raw(t, `{"users": [{"user_id": "auth0|seeded", "connection": "c", "logins_count": 3}]}`)))
}

func TestEmptiedSettingsRoundTrip(t *testing.T) {
	h := newHarness(t)
	code, _, body := h.do("PATCH", "/api/v2/tenants/settings", "", `{"friendly_name":"x"}`)
	require.Equal(t, 200, code, string(body))
	code, _, body = h.do("PATCH", "/api/v2/tenants/settings", "", `{"friendly_name":null}`)
	require.Equal(t, 200, code, string(body))
	out := h.s.Export()
	assert.Equal(t, Object{}, out["tenants/settings"])

	b, err := json.Marshal(out)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := h.s.engine.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out, s2.Export())
}

func TestExportRoundTripsEncodedParentID(t *testing.T) {
	e, _ := loadEngine(t)
	s1 := e.NewStore(fixedNow)
	require.NoError(t, s1.Load(raw(t, `{"users": [{"user_id": "auth0|100%", "connection": "x"}],
	  "users/auth0%7C100%25/authentication-methods": [{"id": "am_1", "type": "totp"}]}`)))
	out1 := s1.Export()
	require.Contains(t, out1, "users/auth0%7C100%25/authentication-methods")

	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
	am, ok := s2.get("/users/auth0%7C100%25/authentication-methods", "am_1")
	require.True(t, ok)
	assert.Equal(t, "totp", am["type"])
}

func TestLoadShapeErrors(t *testing.T) {
	e, _ := loadEngine(t)
	cases := map[string]string{
		`{"tenants/settings": 5}`:                           `management."tenants/settings": must be an object`,
		`{"tenants/settings": {"bogus": 1}}`:                "management.tenants/settings: ",
		`{"roles": {"name": "a"}}`:                          `management."roles": must be an array of objects`,
		`{"roles": [null]}`:                                 "management.roles[0]: must be an object",
		`{"roles": [{"name": 5}]}`:                          "management.roles[0]: ",
		`{"users/auth0%7Cnone/authentication-methods": []}`: "is not in the seed",
	}
	for in, want := range cases {
		err := e.NewStore(fixedNow).Load(raw(t, in))
		require.Error(t, err, in)
		assert.Contains(t, err.Error(), want, in)
	}
}

func TestLoadLimit(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	s.max = 1
	err := s.Load(raw(t, `{"roles": [{"name": "a"}, {"name": "b"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 objects is the most /roles holds")
}

func TestStoreCheckSeed(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.CheckSeed(raw(t, seedData)))
	assert.Empty(t, s.Export())
	assert.Error(t, s.CheckSeed(raw(t, `{"nope": []}`)))
}

func TestExportReloadsCustomUserField(t *testing.T) {
	h := newHarness(t)
	code, _, raw := h.do("POST", "/api/v2/users", "", `{"user_id":"auth0|c1","connection":"c","email":"a@b.co"}`)
	require.Equal(t, 201, code, string(raw))
	code, _, raw = h.do("PATCH", "/api/v2/users/auth0%7Cc1", "", `{"custom_flag":true}`)
	require.Equal(t, 200, code, string(raw))
	out1 := h.s.Export()
	assert.Contains(t, h.s.exportJSON(t), "custom_flag")
	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := h.s.engine.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
}

func TestExportReloadsRedactedSecrets(t *testing.T) {
	h := newHarness(t)
	code, _, raw := h.do("POST", "/api/v2/actions/modules", "", `{"name":"m","code":"x","secrets":[{"name":"API_KEY","value":"private-value"}]}`)
	require.Equal(t, 201, code, string(raw))
	out1 := h.s.Export()
	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := h.s.engine.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
	assert.NotContains(t, s2.exportJSON(t), "private-value")
	assert.NotContains(t, s2.exportJSON(t), `"value"`)
}

func TestLoadNestedSeedErrors(t *testing.T) {
	e, _ := loadEngine(t)
	// Nested response-only key with a bad value.
	err := e.NewStore(fixedNow).Load(raw(t, `{"actions/modules": [{"name":"m","code":"x","secrets":[{"name":"a","updated_at":5}]}]}`))
	require.Error(t, err)
	// Unknown key nested in an array item.
	err = e.NewStore(fixedNow).Load(raw(t, `{"actions/modules": [{"name":"m","code":"x","secrets":[{"name":"a","zzz":5}]}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "zzz")
}

func TestLoadValidatesPresentKeysWithoutRequestSchema(t *testing.T) {
	e, _ := loadEngine(t)
	const mod = `"actions/modules": [{"id": "m1", "name": "m", "code": "x"}], `
	err := e.NewStore(fixedNow).Load(raw(t, `{`+mod+`"actions/modules/m1/versions": [{"id": "v1", "version_number": "many"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.actions/modules/m1/versions[0]: ")
	assert.Contains(t, err.Error(), `"version_number"`)

	require.NoError(t, e.NewStore(fixedNow).Load(raw(t, `{`+mod+`"actions/modules/m1/versions": [{"id": "v1", "version_number": 2}]}`)))
}

func TestEncodedSlashParentIDKeepsChildren(t *testing.T) {
	const key = "users/auth0%7Ca%2Fb/authentication-methods"
	e, _ := loadEngine(t)
	s1 := e.NewStore(fixedNow)
	require.NoError(t, s1.Load(raw(t, `{"users": [{"user_id": "auth0|a/b", "connection": "x"}], "`+key+`": [{"id": "am_1", "type": "totp"}]}`)))
	out1 := s1.Export()
	require.Contains(t, out1, key)
	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
	assert.Contains(t, s2.exportJSON(t), "am_1")
}

func TestLoadChecksSettingsSeedAgainstReadSchema(t *testing.T) {
	e, _ := loadEngine(t)
	seed := func(n int) map[string]json.RawMessage {
		return raw(t, `{"guardian/factors/push-notification/providers/apns": {"bundle_id": "`+strings.Repeat("b", n)+`"}}`)
	}
	err := e.NewStore(fixedNow).Load(seed(21))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "guardian/factors/push-notification/providers/apns")
	assert.Contains(t, err.Error(), `"bundle_id"`)

	require.NoError(t, e.NewStore(fixedNow).Load(seed(20)))
}

func TestLoadRejectsNullCollection(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{"roles": [{"name": "keep"}]}`)))
	before := s.Export()
	err := s.Load(raw(t, `{"roles": null}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.\"roles\": must be an array of objects")
	assert.Equal(t, before, s.Export())
}

func TestLoadRejectsNullSettingsValue(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	err := s.Load(raw(t, `{"tenants/settings": {"allow_organization_name_in_authentication_api": null}}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenants/settings")
	assert.Contains(t, err.Error(), "allow_organization_name_in_authentication_api")
	assert.Empty(t, s.Export())

	require.NoError(t, s.Load(raw(t, `{"tenants/settings": {"friendly_name": "Mock"}, "roles": []}`)))
}

func TestLoadEnforcesSchemaPatterns(t *testing.T) {
	h := newHarness(t)
	seed := map[string]json.RawMessage{"log-streams": json.RawMessage(`[{"name":"x","type":"http","sink":{"httpEndpoint":"http://insecure.example","httpContentFormat":"JSONLINES","httpContentType":"application/json","httpAuthorization":"a"}}]`)}
	require.Error(t, h.s.engine.NewStore(fixedNow).Load(seed))
}

func TestDeviceCredentialExportKeepsListFields(t *testing.T) {
	h := newHarness(t)
	code, _, raw := h.do("POST", "/api/v2/device-credentials", "",
		`{"device_name":"phone","type":"public_key","value":"secretkey","device_id":"abc123","client_id":"c1"}`)
	require.Equal(t, 201, code, string(raw))
	_, _, list := h.do("GET", "/api/v2/device-credentials", "", "")
	assert.NotContains(t, string(list), "secretkey")
	out1 := h.s.Export()
	exported := h.s.exportJSON(t)
	for _, want := range []string{"device_id", "device_name", "public_key"} {
		assert.Contains(t, exported, want)
	}
	assert.NotContains(t, exported, "secretkey")
	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := h.s.engine.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	assert.Equal(t, out1, s2.Export())
}

func TestSeedMayOmitFieldsAnUpdateRemoves(t *testing.T) {
	e, _ := loadEngine(t)
	const key = "verifiable-credentials/verification/templates"
	tmpl := func(extra string) map[string]json.RawMessage {
		return raw(t, `{"`+key+`":[{`+extra+`"type":"t","dialect":"simplified/1.0","presentation":{"org.iso.18013.5.1.mDL":{"org.iso.18013.5.1":{"family_name":true}}},"well_known_trusted_issuers":"aamva"}]}`)
	}
	// The name is required on create but a PATCH can null it, so a seed may omit it.
	require.NoError(t, e.NewStore(fixedNow).Load(tmpl("")))
	require.NoError(t, e.NewStore(fixedNow).Load(tmpl(`"name":"n",`)))
	// A supplied invalid name is still validated.
	require.Error(t, e.NewStore(fixedNow).Load(tmpl(`"name":"",`)))
	// A required field no update can remove is still required.
	err := e.NewStore(fixedNow).Load(raw(t, `{"`+key+`":[{"name":"n"}]}`))
	require.Error(t, err)

	// Non-object values and a missing request schema are left alone.
	assert.Equal(t, 5, target{}.fillRemovable(5))
}

func TestSeedAcceptsValuesAnUpdateBodyAccepts(t *testing.T) {
	e, _ := loadEngine(t)
	load := func(client string) error {
		return e.NewStore(fixedNow).Load(raw(t, `{"clients":[`+client+`]}`))
	}
	// A PATCH takes an empty custom_login_page where create wants minLength 1.
	require.NoError(t, load(`{"name":"c","custom_login_page":""}`))
	// A value no write body accepts is still rejected, naming the key.
	err := load(`{"name":"c","custom_login_page":5}`)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "custom_login_page")
	// A required create key an update body loosens is replaced, not dropped.
	req := &openapi3.SchemaRef{Value: &openapi3.Schema{
		Type:       &openapi3.Types{"object"},
		Required:   []string{"k"},
		Properties: map[string]*openapi3.SchemaRef{"k": {Value: &openapi3.Schema{Type: &openapi3.Types{"string"}, MinLength: 1}}},
	}}
	loose := &openapi3.SchemaRef{Value: &openapi3.Schema{Type: &openapi3.Types{"string"}}}
	tg := target{request: req, updateProps: map[string][]*openapi3.SchemaRef{"k": {loose}}}
	assert.Equal(t, map[string]any{"k": "a"}, tg.acceptUpdateValues(map[string]any{"k": ""}))
	assert.Equal(t, map[string]any{"k": "a"}, tg.acceptUpdateValues(map[string]any{"k": "a"}))
	assert.Equal(t, 5, tg.acceptUpdateValues(5))
	// An optional key is dropped, an undeclared key is left, and a value the
	// update body rejects too is left for the create schema to report.
	req.Value.Properties["o"] = req.Value.Properties["k"]
	tg.updateProps["o"] = []*openapi3.SchemaRef{loose}
	tg.updateProps["n"] = []*openapi3.SchemaRef{loose}
	assert.Equal(t, map[string]any{"k": "a", "x": 1}, tg.acceptUpdateValues(map[string]any{"k": "a", "o": "", "x": 1}))
	assert.Equal(t, map[string]any{"k": 5}, tg.acceptUpdateValues(map[string]any{"k": 5}))
	assert.True(t, acceptsRequest(&openapi3.SchemaRef{}, 1))

	// A value an update body accepts but the read schema rejects is rejected.
	read := &openapi3.SchemaRef{Value: &openapi3.Schema{
		Type:       &openapi3.Types{"object"},
		Properties: map[string]*openapi3.SchemaRef{"k": {Value: &openapi3.Schema{Type: &openapi3.Types{"string"}, MinLength: 1}}},
	}}
	tg.read, tg.response = read, read
	require.NoError(t, tg.checkObject(Object{"k": "abc"}))
	require.Error(t, tg.checkObject(Object{"k": ""}))
}

const relationsSeed = `{
  "users": [{"user_id": "auth0|alice", "email": "a@example.com", "connection": "Username-Password-Authentication"}],
  "roles": [{"id": "rol_1", "name": "admin"}],
  "connections": [{"id": "con_1", "name": "db", "strategy": "auth0"}],
  "clients": [{"client_id": "cli_1", "name": "app", "app_type": "spa"}],
  "organizations": [{"id": "org_1", "name": "acme"}],
  "management_placeholder": null
}`

func relationsData(t *testing.T, rels string) map[string]json.RawMessage {
	t.Helper()
	m := raw(t, strings.Replace(relationsSeed, `,
  "management_placeholder": null`, "", 1))
	m["relations"] = json.RawMessage(rels)
	return m
}

func TestSeedRelations(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(relationsData(t, `{
	  "organizations/org_1/members/auth0|alice/roles": ["rol_1"],
	  "organizations/org_1/members": ["auth0|alice"],
	  "users/auth0|alice/roles": ["rol_1"],
	  "roles/rol_1/permissions": [{"resource_server_identifier":"https://api","permission_name":"read:x"}],
	  "users/auth0|alice/permissions": [{"resource_server_identifier":"https://api","permission_name":"write:x"}],
	  "organizations/org_1/enabled_connections": [{"connection_id":"con_1","assign_membership_on_login":true}],
	  "organizations/org_1/clients": [{"client_id":"cli_1","use_for_member_access":true}]
	}`)))
	assert.Equal(t, []string{"rol_1"}, h.ids("/api/v2/users/auth0%7Calice/roles", "", "", "id"))
	assert.Equal(t, []string{"auth0|alice"}, h.ids("/api/v2/roles/rol_1/users", "", "", "user_id"))
	assert.Equal(t, []string{"auth0|alice"}, h.ids("/api/v2/organizations/org_1/members", "", "", "user_id"))
	assert.Equal(t, []string{"rol_1"}, h.ids("/api/v2/organizations/org_1/members/auth0%7Calice/roles", "", "", "id"))
	assert.Equal(t, []string{"con_1"}, h.ids("/api/v2/organizations/org_1/connections", "", "", "connection_id"))
	assert.Equal(t, []string{"cli_1"}, h.ids("/api/v2/organizations/org_1/clients", "", "clients", "client_id"))
	assert.Equal(t, []string{"read:x"}, h.ids("/api/v2/roles/rol_1/permissions", "", "", "permission_name"))
	assert.Equal(t, []string{"write:x", "read:x"}, h.ids("/api/v2/users/auth0%7Calice/permissions", "", "", "permission_name"))

	e, _ := loadEngine(t)
	for rels, want := range map[string]string{
		`{"users/auth0|alice/roles": ["rol_9"]}`:                `management.relations."users/auth0|alice/roles"[0]: The role does not exist.`,
		`{"users/auth0|nobody/roles": ["rol_1"]}`:               `management.relations."users/auth0|nobody/roles": The user does not exist.`,
		`{"roles/rol_1/users": ["auth0|alice"]}`:                `management.relations."roles/rol_1/users"`,
		`{"users/auth0|alice/roles": [5]}`:                      `management.relations."users/auth0|alice/roles"[0]: `,
		`{"organizations/org_1/clients": [{"client_id": 5}]}`:   `management.relations."organizations/org_1/clients"[0]: `,
		`{"users/auth0|alice/roles": "rol_1"}`:                  `management.relations."users/auth0|alice/roles": must be an array`,
		`{"organizations/org_9/members/auth0|alice/roles": []}`: `management.relations."organizations/org_9/members/auth0|alice/roles": No organization found by that id or name`,
	} {
		s := e.NewStore(fixedNow)
		err := s.Load(relationsData(t, rels))
		require.Error(t, err, rels)
		assert.Contains(t, err.Error(), want, rels)
		assert.Empty(t, s.Export(), "all-or-nothing: "+rels)
	}
}

func TestSeedRelationKeyOutsideRelations(t *testing.T) {
	e, _ := loadEngine(t)
	for _, key := range []string{"users/auth0|alice/roles", "organizations/org_1/enabled_connections", "organizations/org_1/clients", "roles/rol_1/users"} {
		m := relationsData(t, `{}`)
		delete(m, "relations")
		m[key] = json.RawMessage(`[]`)
		err := e.NewStore(fixedNow).Load(m)
		require.Error(t, err, key)
		assert.Contains(t, err.Error(), key)
		assert.Contains(t, err.Error(), "management.relations")
	}
}

func TestExportRelationsRoundTrip(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(relationsData(t, `{
	  "organizations/org_1/members": ["auth0|alice"],
	  "organizations/org_1/members/auth0|alice/roles": ["rol_1"],
	  "users/auth0|alice/roles": ["rol_1"],
	  "roles/rol_1/permissions": [{"resource_server_identifier":"https://api","permission_name":"read:x"}],
	  "organizations/org_1/enabled_connections": [{"connection_id":"con_1","assign_membership_on_login":true}],
	  "organizations/org_1/clients": [{"client_id":"cli_1"}]
	}`)))
	code, _, b := h.do("POST", "/api/v2/users", "", `{"user_id":"auth0|bob","connection":"x","email":"b@b.co","password":"Secret123!"}`)
	require.Equal(t, 201, code, string(b))
	code, _, b = h.do("POST", "/api/v2/users/auth0%7Cbob/permissions", "", `{"permissions":[{"resource_server_identifier":"https://api","permission_name":"p"}]}`)
	require.Equal(t, 201, code, string(b))

	out1 := h.s.Export()
	rels, ok := out1["relations"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, []any{"rol_1"}, rels["users/auth0|alice/roles"])
	assert.Equal(t, []any{"auth0|alice"}, rels["organizations/org_1/members"])
	assert.Equal(t, []any{map[string]any{"connection_id": "con_1", "assign_membership_on_login": true, "is_signup_enabled": false, "show_as_button": true, "is_enabled": true}}, rels["organizations/org_1/enabled_connections"])
	assert.NotContains(t, rels, "organizations/org_1/connections")

	b, err := json.Marshal(out1)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "Secret123!")
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	e, _ := loadEngine(t)
	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	b2, err := json.Marshal(s2.Export())
	require.NoError(t, err)
	assert.JSONEq(t, string(b), string(b2))
}

func TestCheckSeedRelations(t *testing.T) {
	e, _ := loadEngine(t)
	require.NoError(t, e.CheckSeed(relationsData(t, `{"users/auth0|alice/roles": ["rol_1"]}`)))
	err := e.CheckSeed(relationsData(t, `{"users/auth0|alice/roles": ["rol_9"]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "The role does not exist.")
}

func TestExportReloadsSameEmailOnTwoConnections(t *testing.T) {
	h := newHarness(t)
	for _, conn := range []string{"conn-a", "conn-b"} {
		code, _, raw := h.do("POST", "/api/v2/users", "", `{"connection":"`+conn+`","email":"same@x.io","password":"pw-123456"}`)
		require.Equal(t, 201, code, string(raw))
	}
	b, err := json.Marshal(h.s.Export())
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := h.s.engine.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	users := s2.list("/users")
	require.Len(t, users, 2)
	conns := []any{}
	for _, u := range users {
		conns = append(conns, firstIdentityConnection(u))
	}
	assert.ElementsMatch(t, []any{"conn-a", "conn-b"}, conns)
}

func firstIdentityConnection(u Object) any {
	ids, _ := u["identities"].([]any)
	if len(ids) == 0 {
		return nil
	}
	m, _ := ids[0].(map[string]any)
	return m["connection"]
}

func TestSeedRelationsAreSchemaChecked(t *testing.T) {
	e, _ := loadEngine(t)
	base := `"roles":[{"id":"rol_1","name":"r"}],"clients":[{"client_id":"c1","name":"app"}],"connections":[{"id":"con_1","name":"db","strategy":"auth0"}],"organizations":[{"id":"org_1","name":"acme"}],`
	for name, rel := range map[string]string{
		"permission without a name":    `"roles/rol_1/permissions":[{"resource_server_identifier":"https://api"}]`,
		"permission of the wrong type": `"roles/rol_1/permissions":[{"resource_server_identifier":1,"permission_name":"read:x"}]`,
		"unknown connection field":     `"organizations/org_1/enabled_connections":[{"connection_id":"con_1","bogus":true}]`,
		"unknown client field":         `"organizations/org_1/clients":[{"client_id":"c1","bogus":true}]`,
	} {
		err := e.NewStore(fixedNow).Load(raw(t, `{`+base+`"relations":{`+rel+`}}`))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "management.relations.", name)
	}
}

func TestSeedRelationsRejectBadTypes(t *testing.T) {
	e, _ := loadEngine(t)
	base := `"connections":[{"id":"con_1","name":"db","strategy":"auth0"}],"organizations":[{"id":"org_1","name":"acme"}],"clients":[{"client_id":"c1","name":"app"}],`
	for name, rel := range map[string]string{
		"enum value":   `"organizations/org_1/connections":[{"connection_id":"con_1","organization_access_level":"root"}]`,
		"boolean type": `"organizations/org_1/enabled_connections":[{"connection_id":"con_1","is_enabled":"yes"}]`,
		"missing id":   `"organizations/org_1/connections":[{"is_enabled":true}]`,
		"client bool":  `"organizations/org_1/clients":[{"client_id":"c1","use_for_member_access":"x"}]`,
	} {
		err := e.NewStore(fixedNow).Load(raw(t, `{`+base+`"relations":{`+rel+`}}`))
		require.Error(t, err, name)
	}
}

func TestSettingsReadHonoursFields(t *testing.T) {
	h := newHarness(t)
	code, _, body := h.do("PATCH", "/api/v2/tenants/settings", "", `{"friendly_name":"x","picture_url":"https://a.example/p.png"}`)
	require.Equal(t, 200, code, string(body))
	code, _, body = h.do("GET", "/api/v2/tenants/settings", "fields=friendly_name", "")
	require.Equal(t, 200, code, string(body))
	var out map[string]any
	require.NoError(t, json.Unmarshal(body, &out))
	assert.Equal(t, map[string]any{"friendly_name": "x"}, out)
	code, _, body = h.do("GET", "/api/v2/tenants/settings", "fields=friendly_name&include_fields=false", "")
	require.Equal(t, 200, code, string(body))
	out = nil
	require.NoError(t, json.Unmarshal(body, &out))
	assert.NotContains(t, out, "friendly_name")
	assert.Contains(t, out, "picture_url")
}

// A default a PATCH removed stays removed across Export and Load, while an
// object never patched still gets its defaults from a seed without them.
func TestPatchRemovedDefaultsSurviveExportReload(t *testing.T) {
	h := newHarness(t)
	code, got, body := h.do("POST", "/api/v2/users", "", `{"connection":"Username-Password-Authentication","email":"a@x.io","password":"Passw0rd!"}`)
	require.Equal(t, 201, code, string(body))
	id := got["user_id"].(string)
	code, _, body = h.do("PATCH", "/api/v2/users/"+id, "", `{"name":null,"nickname":null,"picture":null}`)
	require.Equal(t, 200, code, string(body))
	_, patched, _ := h.do("GET", "/api/v2/users/"+id, "", "")
	for _, k := range []string{"name", "nickname", "picture"} {
		require.NotContains(t, patched, k)
	}

	h2 := &harness{t: t, s: h.reloadExport(), v: h.v}
	_, after, _ := h2.do("GET", "/api/v2/users/"+id, "", "")
	for _, k := range []string{"name", "nickname", "picture"} {
		assert.NotContains(t, after, k)
	}

	e, _, _ := loadShared(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{"users":[{"user_id":"auth0|u2","connection":"Username-Password-Authentication","email":"b@x.io"}]}`)))
	h3 := &harness{t: t, s: s, v: h.v}
	_, fresh, _ := h3.do("GET", "/api/v2/users/auth0|u2", "", "")
	assert.Equal(t, "b@x.io", fresh["name"])
	assert.Equal(t, "b", fresh["nickname"])
}

// A seed organization's enabled_connections become links, as POST does.
func TestLoadOrganizationEnabledConnections(t *testing.T) {
	e, _, _ := loadShared(t)
	s := e.NewStore(fixedNow)
	seed := `{"connections":[{"id":"con_1","name":"db","strategy":"auth0"}],
		"organizations":[{"id":"org_1","name":"acme","enabled_connections":[{"connection_id":"con_1","is_signup_enabled":true}]}]}`
	require.NoError(t, s.Load(raw(t, seed)))
	h := &harness{t: t, s: s, v: newHarness(t).v}
	_, _, body := h.do("GET", "/api/v2/organizations/org_1/enabled_connections", "", "")
	var list []map[string]any
	require.NoError(t, json.Unmarshal(body, &list), string(body))
	require.Len(t, list, 1)
	assert.Equal(t, "con_1", list[0]["connection_id"])
	assert.Equal(t, true, list[0]["is_signup_enabled"])
	assert.Equal(t, false, list[0]["assign_membership_on_login"])
	_, org, _ := h.do("GET", "/api/v2/organizations/org_1", "", "")
	assert.NotContains(t, org, "enabled_connections")
	h.reloadExport()

	// An older seed naming a connection it lacks still loads; the entry is
	// skipped with a warning and the others link.
	var logs strings.Builder
	s3 := e.NewStore(fixedNow)
	s3.WithLogger(zerolog.New(&logs))
	require.NoError(t, s3.Load(raw(t, `{"connections":[{"id":"con_1","name":"db","strategy":"auth0"}],
		"organizations":[{"id":"org_1","name":"acme","enabled_connections":[{"connection_id":"con_x"},{"connection_id":"con_1"}]}]}`)))
	assert.Contains(t, logs.String(), "con_x")
	assert.Contains(t, logs.String(), "org_1")
	h3 := &harness{t: t, s: s3, v: h.v}
	assert.Equal(t, []string{"con_1"}, h3.ids("/api/v2/organizations/org_1/enabled_connections", "", "", "connection_id"))
}
