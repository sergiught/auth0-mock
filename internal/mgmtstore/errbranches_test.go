package mgmtstore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNumberOfGoNumericTypes(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want float64
		ok   bool
	}{
		"float64":     {float64(1.5), 1.5, true},
		"float32":     {float32(2.5), 2.5, true},
		"int":         {7, 7, true},
		"int64":       {int64(-9), -9, true},
		"json.Number": {json.Number("3"), 0, false},
		"string":      {"3", 0, false},
		"nil":         {nil, 0, false},
	} {
		got, ok := numberOf(tc.in)
		assert.Equal(t, tc.ok, ok, name)
		assert.Equal(t, tc.want, got, name)
	}
}

func TestScalarStringKinds(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want string
		ok   bool
	}{
		"string":      {"x", "x", true},
		"bool":        {true, "true", true},
		"json.Number": {json.Number("1.50"), "1.50", true},
		"float64":     {float64(3), "3", true},
		"float32":     {float32(2.5), "2.5", true},
		"int":         {7, "7", true},
		"int64":       {int64(-9), "-9", true},
		"object":      {map[string]any{"a": 1}, "", false},
		"array":       {[]any{"a"}, "", false},
		"nil":         {nil, "", false},
	} {
		got, ok := scalarString(tc.in)
		assert.Equal(t, tc.ok, ok, name)
		assert.Equal(t, tc.want, got, name)
	}
}

func TestItemPropsNeedsAnArrayOfObjects(t *testing.T) {
	props := openapi3.Schemas{"a": schemaOf(&openapi3.Schema{})}
	items := schemaOf(&openapi3.Schema{Properties: props})
	assert.Equal(t, props, itemProps(schemaOf(&openapi3.Schema{Items: items})))
	for name, arr := range map[string]*openapi3.SchemaRef{
		"nil schema":      nil,
		"nil value":       {},
		"no items":        schemaOf(&openapi3.Schema{}),
		"items, no value": schemaOf(&openapi3.Schema{Items: &openapi3.SchemaRef{}}),
	} {
		assert.Nil(t, itemProps(arr), name)
	}
}

func TestAndMatchers(t *testing.T) {
	isA := func(o Object) bool { return o["k"] == "a" }
	isB := func(o Object) bool { return o["b"] == true }
	assert.Nil(t, andMatchers(nil, nil))
	assert.True(t, andMatchers(nil, isA)(Object{"k": "a"}))
	assert.False(t, andMatchers(nil, isA)(Object{"k": "z"}))
	both := andMatchers(isA, isB)
	assert.True(t, both(Object{"k": "a", "b": true}))
	assert.False(t, both(Object{"k": "a"}), "second matcher rejects")
	assert.False(t, both(Object{"b": true}), "first matcher rejects")
}

func TestUniqueErrNamesTheRule(t *testing.T) {
	s := newTestStore(t)
	rules := []uniqueRule{{keys: []string{"email"}, msg: "email taken", code: "dup"}}
	_, err := s.insert("/users", "user_id", Object{"user_id": "a", "email": "a@x"}, both, false, parentRef{}, rules, nil)
	require.NoError(t, err)
	_, err = s.insert("/users", "user_id", Object{"user_id": "b", "email": "a@x"}, both, false, parentRef{}, rules, nil)
	require.ErrorIs(t, err, errUnique)
	assert.EqualError(t, err, "mgmtstore: unique constraint: email taken")
}

func TestInsertNilObjectStoresEmpty(t *testing.T) {
	s := newTestStore(t)
	got, err := s.insert("/roles", "id", nil, both, false, parentRef{}, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Len(t, got, 3, "only the generated id and timestamps")
	assert.Contains(t, got, "id")
	assert.Contains(t, got, "created_at")
	assert.Contains(t, got, "updated_at")
	id, _ := got["id"].(string)
	stored, ok := s.get("/roles", id)
	require.True(t, ok)
	assert.Equal(t, got, stored)
}

func TestLoginLookupsOnMissingUsers(t *testing.T) {
	var nilStore *Store
	_, ok := nilStore.LoginUserByID("auth0|a")
	assert.False(t, ok)
	u, found, passwordOK := nilStore.AuthenticateLogin("c", "a@x.io", "pw")
	assert.Equal(t, LoginUser{}, u)
	assert.False(t, found)
	assert.False(t, passwordOK)

	s := newTestStore(t)
	_, ok = s.LoginUserByID("auth0|a")
	assert.False(t, ok, "no users collection yet")
	_, _, ok = s.Organization("acme")
	assert.False(t, ok, "no organizations collection yet")

	mkUser(t, s, `{"user_id":"auth0|a","connection":"c","email":"a@x.io","name":"Ann","blocked":true}`, nil)
	u, ok = s.LoginUserByID("auth0|a")
	require.True(t, ok)
	assert.Equal(t, "auth0|a", u.UserID)
	assert.Equal(t, "Ann", u.Profile["name"])
	assert.Equal(t, []string{"a@x.io"}, u.Logins)
	assert.True(t, u.Blocked)
	_, ok = s.LoginUserByID("auth0|ghost")
	assert.False(t, ok)
}

// Exercises a defensive guard: production always stores logins_count as json.Number.
func TestRecordLoginCountsFromGoInt(t *testing.T) {
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"c"}`, nil)
	s.colls["/users"].objs["auth0|a"]["logins_count"] = 4
	s.RecordLogin("auth0|a", s.gens["auth0|a"], "")
	o, ok := s.get("/users", "auth0|a")
	require.True(t, ok)
	assert.Equal(t, json.Number("5"), o["logins_count"])
}

func TestSignupUserRejectsInvalidFields(t *testing.T) {
	s := newTestStore(t)
	id, err := s.SignupUser(map[string]any{"connection": "c", "email": 5, "password": "x"})
	require.Error(t, err)
	assert.EqualError(t, err, `Error at "/email": value must be a string`)
	assert.NotErrorIs(t, err, ErrUserExists)
	assert.Empty(t, id)
	_, ok := s.FindLoginUser("c", "5")
	assert.False(t, ok, "an invalid signup stores nothing")
}

func TestBoolFilterIgnoresUnparsableValue(t *testing.T) {
	h := newHarness(t)
	for _, b := range []string{`{"name":"a","is_first_party":true}`, `{"name":"b","is_first_party":false}`} {
		code, _, raw := h.do("POST", "/api/v2/clients", "", b)
		require.Equal(t, 201, code, string(raw))
	}
	assert.Equal(t, []string{"a"}, h.names("/api/v2/clients", "is_first_party=true", "name"))
	assert.Equal(t, []string{"a", "b"}, h.names("/api/v2/clients", "is_first_party=maybe", "name"), "an unparsable bool filters nothing")
}

func TestQueryOnObjectValuedFieldMatchesNothing(t *testing.T) {
	h := newHarness(t)
	code, _, raw := h.do("POST", "/api/v2/users", "", `{"user_id":"auth0|a","connection":"c","email":"a@x.io","app_metadata":{"plan":"pro"}}`)
	require.Equal(t, 201, code, string(raw))
	assert.Equal(t, []string{"auth0|a"}, h.names("/api/v2/users", "q=app_metadata.plan:pro", "user_id"))
	assert.Empty(t, h.names("/api/v2/users", "q=app_metadata:pro", "user_id"), "an object is not a scalar to compare")
}

func TestLookupOnMissingCollection(t *testing.T) {
	h := newHarness(t)
	code, _, raw := h.do("GET", "/api/v2/users-by-email", "email=a@x.io", "")
	require.Equal(t, 200, code)
	assert.JSONEq(t, `[]`, string(raw), "no users stored yet")
}

func TestServePathOutsideTemplateIs404(t *testing.T) {
	h := newHarness(t)
	op, err := h.v.Resolve("GET", "/api/v2/users")
	require.NoError(t, err)
	// A path that does not fit the operation's template is not answered.
	w := httptest.NewRecorder()
	h.s.Serve(w, httptest.NewRequest("GET", "/api/v2/users/extra/segments", nil), op, nil)
	assert.Equal(t, http.StatusNotFound, w.Code)
	var m map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m))
	assert.Equal(t, resourceNotFoundMsg, m["message"])
	assert.Equal(t, resourceNotFoundCode, m["errorCode"])
}

func TestInvitationURLFollowsRequestScheme(t *testing.T) {
	h := newHarness(t)
	_, org, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	orgID, _ := org["id"].(string)
	op, err := h.v.Resolve("POST", "/api/v2/organizations/"+orgID+"/invitations")
	require.NoError(t, err)
	body := `{"inviter":{"name":"i"},"invitee":{"email":"a@x.io"},"client_id":"c"}`
	r := httptest.NewRequest("POST", "https://tenant.example/api/v2/organizations/"+orgID+"/invitations", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.s.Serve(w, r, op, []byte(body))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var m map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m))
	assert.Equal(t, "https://tenant.example/login?invitation="+m["ticket_id"].(string)+"&organization="+orgID+"&organization_name=acme", m["invitation_url"])
}

func TestCreateOrgWithLinksReportsNameClash(t *testing.T) {
	h := newHarness(t)
	conn := h.mkConn("db")
	code, _, raw := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	require.Equal(t, 201, code, string(raw))
	code, m, raw := h.do("POST", "/api/v2/organizations", "", `{"name":"acme","enabled_connections":[{"connection_id":"`+conn+`"}]}`)
	assert.Equal(t, http.StatusConflict, code, string(raw))
	assert.NotEmpty(t, m["message"])
	assert.Equal(t, []string{"acme"}, h.names("/api/v2/organizations", "", "name"), "the clashing create stored nothing")
}

func TestLinkWritesOnMissingOwnerAre404(t *testing.T) {
	h := newHarness(t)
	role := h.mkRole("admin")
	const noUser, noOrg = "The user does not exist.", "No organization found by that id or name"
	for _, tc := range []struct{ method, path, body, message string }{
		{"POST", "/api/v2/users/auth0%7Cghost/roles", `{"roles":["` + role + `"]}`, noUser},
		{"DELETE", "/api/v2/users/auth0%7Cghost/roles", `{"roles":["` + role + `"]}`, noUser},
		{"POST", "/api/v2/organizations/org_ghost/enabled_connections", `{"connection_id":"con_x"}`, noOrg},
		{"GET", "/api/v2/organizations/org_ghost/enabled_connections/con_x", "", noOrg},
	} {
		code, m, raw := h.do(tc.method, tc.path, "", tc.body)
		assert.Equal(t, http.StatusNotFound, code, tc.method+" "+tc.path+": "+string(raw))
		assert.Equal(t, "Not Found", m["error"], tc.path)
		assert.Equal(t, tc.message, m["message"], tc.path)
	}
}

func TestLinkBodiesMustBeObjects(t *testing.T) {
	h := newHarness(t)
	org := h.mkOrg("acme")
	conn := h.mkConn("db")
	code, _, raw := h.do("POST", "/api/v2/organizations/"+org+"/enabled_connections", "", `{"connection_id":"`+conn+`"}`)
	require.Less(t, code, 300, string(raw))
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/v2/organizations/" + org + "/members"},
		{"PATCH", "/api/v2/organizations/" + org + "/enabled_connections/" + conn},
	} {
		code, m, raw := h.do(tc.method, tc.path, "", `[1]`)
		assert.Equal(t, http.StatusBadRequest, code, tc.path+": "+string(raw))
		assert.Equal(t, notObjectMsg, m["message"], tc.path)
		assert.Equal(t, "invalid_body", m["errorCode"], tc.path)
	}
}

func TestLinkListRejectsForeignCursor(t *testing.T) {
	h := newHarness(t)
	org := h.mkOrg("acme")
	code, m, raw := h.do("GET", "/api/v2/organizations/"+org+"/members", "from=not-a-cursor&take=2", "")
	assert.Equal(t, http.StatusBadRequest, code, string(raw))
	assert.Equal(t, "from: not a cursor issued by this mock", m["message"])
	assert.Equal(t, "invalid_query_string", m["errorCode"])
}

func TestMemberRolesListNeedsStoredOrganization(t *testing.T) {
	h := newHarness(t)
	h.mkUser("auth0|m")
	code, m, raw := h.do("GET", "/api/v2/organizations/org_ghost/members/auth0%7Cm/roles", "", "")
	assert.Equal(t, http.StatusNotFound, code, string(raw))
	assert.Equal(t, "No organization found by that id or name", m["message"])
}

func TestRemovingMemberKeepsOtherMembersRoles(t *testing.T) {
	h := newHarness(t)
	org := h.mkOrg("acme")
	role := h.mkRole("admin")
	h.mkUser("auth0|a")
	h.mkUser("auth0|b")
	code, _, raw := h.do("POST", "/api/v2/organizations/"+org+"/members", "", `{"members":["auth0|a","auth0|b"]}`)
	require.Equal(t, 204, code, string(raw))
	for _, u := range []string{"auth0%7Ca", "auth0%7Cb"} {
		code, _, raw = h.do("POST", "/api/v2/organizations/"+org+"/members/"+u+"/roles", "", `{"roles":["`+role+`"]}`)
		require.Equal(t, 204, code, string(raw))
	}
	code, _, raw = h.do("DELETE", "/api/v2/organizations/"+org+"/members", "", `{"members":["auth0|a"]}`)
	require.Equal(t, 204, code, string(raw))
	assert.Empty(t, h.ids("/api/v2/organizations/"+org+"/members/auth0%7Ca/roles", "", "", "id"))
	assert.Equal(t, []string{role}, h.ids("/api/v2/organizations/"+org+"/members/auth0%7Cb/roles", "", "", "id"))
}

func TestDeletingResourceServerKeepsOtherPermissions(t *testing.T) {
	h := newHarness(t)
	role := h.mkRole("admin")
	var ids []string
	for _, ident := range []string{"https://a", "https://b"} {
		code, m, raw := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"`+ident+`"}`)
		require.Equal(t, 201, code, string(raw))
		ids = append(ids, m["id"].(string))
		code, _, raw = h.do("POST", "/api/v2/roles/"+role+"/permissions", "", `{"permissions":[{"resource_server_identifier":"`+ident+`","permission_name":"read:x"}]}`)
		require.Equal(t, 201, code, string(raw))
	}
	code, _, raw := h.do("DELETE", "/api/v2/resource-servers/"+ids[0], "", "")
	require.Less(t, code, 300, string(raw))
	var perms []map[string]any
	_, _, raw = h.do("GET", "/api/v2/roles/"+role+"/permissions", "", "")
	require.NoError(t, json.Unmarshal(raw, &perms))
	require.Len(t, perms, 1)
	assert.Equal(t, "https://b", perms[0]["resource_server_identifier"])
}

func TestSeedRelationErrors(t *testing.T) {
	e, _ := loadEngine(t)
	for rels, want := range map[string]string{
		`null`:                                  `management.relations: must be an object`,
		`{"organizations/org_1/clients":["x"]}`: `management.relations."organizations/org_1/clients"[0]: must be an object`,
	} {
		s := e.NewStore(fixedNow)
		err := s.Load(relationsData(t, rels))
		require.EqualError(t, err, want, rels)
		assert.Empty(t, s.Export(), "all-or-nothing: "+rels)
	}
}

func TestSeedOrganizationConnectionErrors(t *testing.T) {
	e, _ := loadEngine(t)
	s := e.NewStore(fixedNow)
	err := s.Load(raw(t, `{"connections":[{"id":"con_1","name":"db","strategy":"auth0"}],"organizations":[{"id":"org_1","name":"acme","enabled_connections":[{"connection_id":"con_1","bogus":1}]}]}`))
	require.EqualError(t, err, `management.organizations: organization "org_1" enabled_connections[0]: property "bogus" is unsupported`)
	assert.Empty(t, s.Export(), "all-or-nothing")
}

func TestFormBodyOnJSONOnlyOperationIs400(t *testing.T) {
	h := newHarness(t)
	code, m, raw := h.doType("POST", "/api/v2/organizations", "", "name=acme", "application/x-www-form-urlencoded")
	assert.Equal(t, http.StatusBadRequest, code, string(raw))
	assert.Equal(t, notObjectMsg, m["message"])
	assert.Equal(t, "invalid_body", m["errorCode"])
	assert.Empty(t, h.names("/api/v2/organizations", "", "name"))
}

func TestUserPermissionSkipsUnrelatedResourceServers(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|a")
	code, _, raw := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://other","name":"Other"}`)
	require.Equal(t, 201, code, string(raw))
	code, _, raw = h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://api","name":"Api","scopes":[{"value":"read:x","description":"Read"}]}`)
	require.Equal(t, 201, code, string(raw))
	h.addPerms("/api/v2/users/"+u+"/permissions", "read:x")
	var perms []map[string]any
	_, _, raw = h.do("GET", "/api/v2/users/"+u+"/permissions", "", "")
	require.NoError(t, json.Unmarshal(raw, &perms))
	require.Len(t, perms, 1)
	assert.Equal(t, "Api", perms[0]["resource_server_name"], "described by the matching server, not the first one")
	assert.Equal(t, "Read", perms[0]["description"])
}
