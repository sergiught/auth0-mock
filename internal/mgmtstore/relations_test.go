package mgmtstore

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (h *harness) mkUser(userID string) string {
	h.t.Helper()
	code, u, _ := h.do("POST", "/api/v2/users", "", `{"user_id":"`+userID+`","connection":"x","email":"`+userID[len(userID)-1:]+`@b.co"}`)
	require.Equal(h.t, 201, code)
	return u["user_id"].(string)
}

func (h *harness) mkRole(name string) string {
	h.t.Helper()
	code, r, _ := h.do("POST", "/api/v2/roles", "", `{"name":"`+name+`","description":"d"}`)
	require.Equal(h.t, 200, code)
	return r["id"].(string)
}

func (h *harness) ids(path, query, wrapper, key string) []string {
	h.t.Helper()
	code, m, raw := h.do("GET", path, query, "")
	require.Equal(h.t, 200, code, string(raw))
	var items []any
	if wrapper == "" {
		require.NoError(h.t, json.Unmarshal(raw, &items))
	} else {
		items, _ = m[wrapper].([]any)
	}
	out := []string{}
	for _, it := range items {
		out = append(out, it.(map[string]any)[key].(string))
	}
	return out
}

func TestClassifyRelationRoutes(t *testing.T) {
	e, _, v := loadShared(t)
	cases := []struct {
		method, path string
		kind         Kind
		reverse      bool
	}{
		{"GET", "/api/v2/users/x/roles", KindLinkList, false},
		{"POST", "/api/v2/users/x/roles", KindLinkAdd, false},
		{"DELETE", "/api/v2/users/x/roles", KindLinkRemove, false},
		{"GET", "/api/v2/roles/x/users", KindLinkList, true},
		{"POST", "/api/v2/roles/x/users", KindLinkAdd, true},
	}
	for _, c := range cases {
		op, err := v.Resolve(c.method, c.path)
		require.NoError(t, err)
		r, ok := e.Route(op)
		require.True(t, ok, c.method+" "+c.path)
		assert.Equal(t, c.kind, r.Kind, c.method+" "+c.path)
		require.NotNil(t, r.Link)
		assert.Equal(t, "user-roles", r.Link.Rel.Name)
		assert.Equal(t, c.reverse, r.Link.Reverse)
	}
	assert.Contains(t, e.Describe(), "GET\t/api/v2/users/{id}/roles\tlink-list\tlink=user-roles")
}

func TestUserRoles(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|u")
	r1, r2 := h.mkRole("r1"), h.mkRole("r2")

	code, _, raw := h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r1+`","`+r2+`"]}`)
	assert.Equal(t, 204, code)
	assert.Empty(t, raw)

	assert.Equal(t, []string{r1, r2}, h.ids("/api/v2/users/"+u+"/roles", "", "", "id"))
	_, _, raw = h.do("GET", "/api/v2/users/"+u+"/roles", "", "")
	var items []map[string]any
	require.NoError(t, json.Unmarshal(raw, &items))
	assert.ElementsMatch(t, []string{"id", "name", "description"}, keysOf(items[0]))

	code, m, _ := h.do("GET", "/api/v2/users/"+u+"/roles", "include_totals=true", "")
	assert.Equal(t, 200, code)
	assert.EqualValues(t, 2, m["total"])
	assert.EqualValues(t, 0, m["start"])
	assert.Len(t, m["roles"], 2)

	u2 := h.mkUser("auth0|w")
	code, _, _ = h.do("POST", "/api/v2/roles/"+r1+"/users", "", `{"users":["`+u2+`"]}`)
	assert.Equal(t, 200, code)
	assert.Equal(t, []string{u, u2}, h.ids("/api/v2/roles/"+r1+"/users", "", "", "user_id"))
	// A one-user page of two has a next cursor; the last page would match both
	// oneOf branches of the spec, so only the first is fetched.
	_, m, _ = h.do("GET", "/api/v2/roles/"+r1+"/users", "from=0&take=1", "")
	assert.Len(t, m["users"], 1)
	assert.Equal(t, "1", m["next"])
	user := m["users"].([]any)[0].(map[string]any)
	assert.ElementsMatch(t, []string{"user_id", "email", "name", "picture"}, keysOf(user))

	for i := 0; i < 2; i++ {
		code, _, _ = h.do("POST", "/api/v2/roles/"+r2+"/users", "", `{"users":["`+u+`"]}`)
		assert.Equal(t, 200, code)
	}
	assert.Equal(t, []string{r1, r2}, h.ids("/api/v2/users/"+u+"/roles", "", "", "id"))

	code, _, _ = h.do("DELETE", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r1+`"]}`)
	assert.Equal(t, 204, code)
	assert.Equal(t, []string{r2}, h.ids("/api/v2/users/"+u+"/roles", "", "", "id"))
}

func keysOf(o map[string]any) []string {
	out := []string{}
	for k := range o {
		out = append(out, k)
	}
	return out
}

func TestRelationIntegrity(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|u")
	r1, r2 := h.mkRole("r1"), h.mkRole("r2")

	code, body, _ := h.do("GET", "/api/v2/users/auth0|nobody/roles", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "The user does not exist.", body["message"])

	code, body, _ = h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r1+`","rol_missing"]}`)
	assert.Equal(t, 404, code)
	assert.Equal(t, "The role does not exist.", body["message"])
	assert.Empty(t, h.ids("/api/v2/users/"+u+"/roles", "", "", "id"))

	code, body, _ = h.do("POST", "/api/v2/roles/"+r1+"/users", "", `{"users":["`+u+`","auth0|ghost"]}`)
	assert.Equal(t, 404, code)
	assert.Equal(t, "The user does not exist.", body["message"])
	assert.Empty(t, h.ids("/api/v2/roles/"+r1+"/users", "", "", "user_id"))

	code, _, _ = h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r1+`","`+r2+`"]}`)
	require.Equal(t, 204, code)
	code, _, _ = h.do("DELETE", "/api/v2/roles/"+r2, "", "")
	require.Equal(t, 200, code)
	assert.Equal(t, []string{r1}, h.ids("/api/v2/users/"+u+"/roles", "", "", "id"))

	code, _, _ = h.do("DELETE", "/api/v2/users/"+u, "", "")
	require.Equal(t, 204, code)
	assert.Empty(t, h.ids("/api/v2/roles/"+r1+"/users", "", "", "user_id"))
	assert.Empty(t, h.s.links[relKey(relations[0], "")])
}

func TestRelationPipeIDs(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|alice")
	r := h.mkRole("r")
	code, _, _ := h.do("POST", "/api/v2/users/auth0%7Calice/roles", "", `{"roles":["`+r+`"]}`)
	require.Equal(t, 204, code)
	assert.Equal(t, []string{r}, h.ids("/api/v2/users/auth0%7Calice/roles", "", "", "id"))
	assert.Equal(t, []string{r}, h.ids("/api/v2/users/auth0|alice/roles", "", "", "id"))
	assert.Equal(t, []string{u}, h.ids("/api/v2/roles/"+r+"/users", "", "", "user_id"))
	code, _, _ = h.do("DELETE", "/api/v2/users/auth0%7Calice/roles", "", `{"roles":["`+r+`"]}`)
	assert.Equal(t, 204, code)
	assert.Empty(t, h.ids("/api/v2/users/auth0|alice/roles", "", "", "id"))
}

func TestClearDropsLinks(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|u")
	r := h.mkRole("r")
	code, _, _ := h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	require.Equal(t, 204, code)
	require.NotEmpty(t, h.s.links)
	h.s.Clear()
	assert.Empty(t, h.s.links)
}

func (h *harness) addPerms(path string, perms ...string) {
	h.t.Helper()
	var items []string
	for _, p := range perms {
		items = append(items, `{"resource_server_identifier":"https://api","permission_name":"`+p+`"}`)
	}
	code, _, raw := h.do("POST", path, "", `{"permissions":[`+strings.Join(items, ",")+`]}`)
	require.Equal(h.t, 201, code, string(raw))
}

func TestRolePermissions(t *testing.T) {
	h := newHarness(t)
	r := h.mkRole("editor")
	path := "/api/v2/roles/" + r + "/permissions"
	h.addPerms(path, "read:x")
	assert.Equal(t, []string{"read:x"}, h.ids(path, "", "", "permission_name"))
	_, _, raw := h.do("GET", path, "", "")
	assert.JSONEq(t, `[{"resource_server_identifier":"https://api","permission_name":"read:x"}]`, string(raw))

	code, _, raw := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://api","name":"My API","scopes":[{"value":"read:x","description":"Read x"}]}`)
	require.Equal(t, 201, code, string(raw))
	_, _, raw = h.do("GET", path, "", "")
	assert.JSONEq(t, `[{"resource_server_identifier":"https://api","permission_name":"read:x","resource_server_name":"My API","description":"Read x"}]`, string(raw))

	code, _, _ = h.do("DELETE", path, "", `{"permissions":[{"resource_server_identifier":"https://api","permission_name":"read:x"}]}`)
	assert.Equal(t, 200, code)
	assert.Empty(t, h.ids(path, "", "", "permission_name"))
}

func TestPermissionLinksDropWithOwner(t *testing.T) {
	h := newHarness(t)
	r, u := h.mkRole("editor"), h.mkUser("auth0|1")
	h.addPerms("/api/v2/roles/"+r+"/permissions", "read:x")
	h.addPerms("/api/v2/users/"+u+"/permissions", "read:x")
	h.s.mu.Lock()
	assert.Len(t, h.s.links[relKey(relRolePermissions, "")], 1)
	assert.Len(t, h.s.links[relKey(relUserPermissions, "")], 1)
	h.s.mu.Unlock()

	code, _, _ := h.do("DELETE", "/api/v2/roles/"+r, "", "")
	require.Equal(t, 200, code)
	code, _, _ = h.do("DELETE", "/api/v2/users/"+u, "", "")
	require.Equal(t, 204, code)
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	assert.Empty(t, h.s.links[relKey(relRolePermissions, "")])
	assert.Empty(t, h.s.links[relKey(relUserPermissions, "")])
}

func TestUserPermissionSources(t *testing.T) {
	h := newHarness(t)
	u, r := h.mkUser("auth0|1"), h.mkRole("editor")
	h.addPerms("/api/v2/users/"+u+"/permissions", "read:x")
	h.addPerms("/api/v2/roles/"+r+"/permissions", "read:x", "write:x")
	code, _, _ := h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	require.Equal(t, 204, code)

	_, _, raw := h.do("GET", "/api/v2/users/"+u+"/permissions", "", "")
	assert.JSONEq(t, `[
	 {"resource_server_identifier":"https://api","permission_name":"read:x","sources":[
	   {"source_id":"","source_name":"","source_type":"DIRECT"},
	   {"source_id":"`+r+`","source_name":"editor","source_type":"ROLE"}]},
	 {"resource_server_identifier":"https://api","permission_name":"write:x","sources":[
	   {"source_id":"`+r+`","source_name":"editor","source_type":"ROLE"}]}]`, string(raw))
}

func TestEffectivePermissions(t *testing.T) {
	h := newHarness(t)
	u, r := h.mkUser("auth0|1"), h.mkRole("editor")
	h.addPerms("/api/v2/users/"+u+"/permissions", "read:x")
	h.addPerms("/api/v2/roles/"+r+"/permissions", "read:x", "write:x")
	h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r+`"]}`)

	assert.Equal(t, []string{"read:x", "write:x"}, h.s.effectivePermissions(u, "https://api", ""))
	assert.Equal(t, []string{"read:x", "write:x"}, h.s.effectivePermissions(u, "", ""))
	assert.Equal(t, []string{}, h.s.effectivePermissions(u, "https://other", ""))

	h.do("DELETE", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	assert.Equal(t, []string{"read:x"}, h.s.effectivePermissions(u, "https://api", ""))
}

func (h *harness) mkOrg(name string) string {
	h.t.Helper()
	code, o, raw := h.do("POST", "/api/v2/organizations", "", `{"name":"`+name+`"}`)
	require.Equal(h.t, 201, code, string(raw))
	return o["id"].(string)
}

func TestOrgMembers(t *testing.T) {
	h := newHarness(t)
	o := h.mkOrg("acme")
	u1, u2 := h.mkUser("auth0|1"), h.mkUser("auth0|2")
	code, _, raw := h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u1+`","`+u2+`"]}`)
	require.Equal(t, 204, code, string(raw))
	assert.Equal(t, []string{u1, u2}, h.ids("/api/v2/organizations/"+o+"/members", "", "", "user_id"))
	assert.Equal(t, []string{u1}, h.ids("/api/v2/organizations/"+o+"/members", "from=0&take=1", "members", "user_id"))
	// An offset page also satisfies the spec's checkpoint shape (a spec
	// ambiguity), so it is read without response validation.
	op, err := h.v.Resolve("GET", "/api/v2/organizations/"+o+"/members")
	require.NoError(t, err)
	w := httptest.NewRecorder()
	h.s.Serve(w, httptest.NewRequest("GET", "/api/v2/organizations/"+o+"/members?page=1&per_page=1&include_totals=true", nil), op, nil)
	require.Equal(t, 200, w.Code)
	var page struct {
		Members      []map[string]any
		Start, Total int
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Members, 1)
	assert.Equal(t, u2, page.Members[0]["user_id"])
	assert.Equal(t, [2]int{1, 2}, [2]int{page.Start, page.Total})
	assert.Equal(t, []string{o}, h.ids("/api/v2/users/"+u1+"/organizations", "", "", "id"))
	assert.True(t, h.s.isMember(o, u1))
	code, _, raw = h.do("DELETE", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u1+`"]}`)
	require.Equal(t, 204, code, string(raw))
	assert.Equal(t, []string{u2}, h.ids("/api/v2/organizations/"+o+"/members", "", "", "user_id"))
	assert.False(t, h.s.isMember(o, u1))
}

func TestOrgMemberRoles(t *testing.T) {
	h := newHarness(t)
	o, o2 := h.mkOrg("acme"), h.mkOrg("beta")
	u, r := h.mkUser("auth0|1"), h.mkRole("editor")
	h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
	h.do("POST", "/api/v2/organizations/"+o2+"/members", "", `{"members":["`+u+`"]}`)
	code, _, raw := h.do("POST", "/api/v2/organizations/"+o+"/members/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	require.Equal(t, 204, code, string(raw))
	assert.Equal(t, []string{r}, h.ids("/api/v2/organizations/"+o+"/members/"+u+"/roles", "", "", "id"))
	assert.Equal(t, []string{u}, h.ids("/api/v2/organizations/"+o+"/roles/"+r+"/members", "", "members", "user_id"))
	assert.Empty(t, h.ids("/api/v2/organizations/"+o2+"/members/"+u+"/roles", "", "", "id"))
	assert.Empty(t, h.ids("/api/v2/organizations/"+o2+"/roles/"+r+"/members", "", "members", "user_id"))

	memberRoles := func() int {
		h.s.mu.Lock()
		defer h.s.mu.Unlock()
		n := 0
		for k, ls := range h.s.links {
			if strings.HasPrefix(k, relOrgMemberRoles.Name+"\x00") {
				n += len(ls)
			}
		}
		return n
	}
	reset := func() {
		h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
		h.do("POST", "/api/v2/organizations/"+o+"/members/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
		require.Equal(t, 1, memberRoles())
	}

	h.do("DELETE", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
	assert.Equal(t, 0, memberRoles(), "removing the member drops their roles")
	reset()
	assert.Equal(t, 200, func() int { c, _, _ := h.do("DELETE", "/api/v2/roles/"+r, "", ""); return c }())
	assert.Equal(t, 0, memberRoles(), "deleting the role")
	r = h.mkRole("editor")
	reset()
	h.do("DELETE", "/api/v2/users/"+u, "", "")
	assert.Equal(t, 0, memberRoles(), "deleting the user")
	assert.Empty(t, h.s.linksOf(relOrgMembers, "", u, true))
	u = h.mkUser("auth0|1")
	reset()
	h.do("DELETE", "/api/v2/organizations/"+o, "", "")
	assert.Equal(t, 0, memberRoles(), "deleting the org")
	assert.Empty(t, h.s.linksOf(relOrgMembers, "", o, false))
}

// The mock does not check membership: assigning a role to a user who is not
// a member succeeds, while an unknown organization is a 404.
func TestOrgMemberRolesAcceptNonMember(t *testing.T) {
	h := newHarness(t)
	o := h.mkOrg("acme")
	u, r := h.mkUser("auth0|1"), h.mkRole("editor")
	code, _, _ := h.do("POST", "/api/v2/organizations/"+o+"/members/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	assert.Equal(t, 204, code)
	code, body, _ := h.do("POST", "/api/v2/organizations/org_missing/members/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	assert.Equal(t, 404, code)
	assert.Equal(t, "No organization found by that id or name", body["message"])
}

func TestEffectivePermissionsWithOrg(t *testing.T) {
	h := newHarness(t)
	o := h.mkOrg("acme")
	u, r, r2 := h.mkUser("auth0|1"), h.mkRole("editor"), h.mkRole("viewer")
	h.addPerms("/api/v2/users/"+u+"/permissions", "read:x")
	h.addPerms("/api/v2/roles/"+r+"/permissions", "write:x", "read:x")
	h.addPerms("/api/v2/roles/"+r2+"/permissions", "admin:x")
	h.do("POST", "/api/v2/users/"+u+"/roles", "", `{"roles":["`+r2+`"]}`)
	h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
	h.do("POST", "/api/v2/organizations/"+o+"/members/"+u+"/roles", "", `{"roles":["`+r+`"]}`)
	assert.Equal(t, []string{"read:x", "admin:x"}, h.s.effectivePermissions(u, "", ""))
	assert.Equal(t, []string{"read:x", "admin:x", "write:x"}, h.s.effectivePermissions(u, "", o))
	assert.Equal(t, []string{"read:x", "admin:x"}, h.s.effectivePermissions(u, "", "org_other"))
}

func (h *harness) mkConn(name string) string {
	h.t.Helper()
	code, c, raw := h.do("POST", "/api/v2/connections", "", `{"name":"`+name+`","strategy":"auth0"}`)
	require.Equal(h.t, 201, code, string(raw))
	return c["id"].(string)
}

func (h *harness) mkClient(name string) string {
	h.t.Helper()
	code, c, raw := h.do("POST", "/api/v2/clients", "", `{"name":"`+name+`","app_type":"spa"}`)
	require.Equal(h.t, 201, code, string(raw))
	return c["client_id"].(string)
}

func TestOrgEnabledConnections(t *testing.T) {
	h := newHarness(t)
	o, c := h.mkOrg("acme"), h.mkConn("db")
	base := "/api/v2/organizations/" + o
	code, m, raw := h.do("POST", base+"/enabled_connections", "", `{"connection_id":"`+c+`","assign_membership_on_login":true}`)
	require.Equal(t, 201, code, string(raw))
	assert.Equal(t, c, m["connection_id"])
	assert.Equal(t, true, m["assign_membership_on_login"])
	assert.Equal(t, map[string]any{"name": "db", "strategy": "auth0"}, m["connection"])

	code, m, raw = h.do("GET", base+"/enabled_connections/"+c, "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, true, m["assign_membership_on_login"])
	assert.Equal(t, true, m["show_as_button"])

	code, m, raw = h.do("PATCH", base+"/enabled_connections/"+c, "", `{"show_as_button":false}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, false, m["show_as_button"])
	assert.Equal(t, true, m["assign_membership_on_login"])

	// The other path serves the same link.
	code, m, raw = h.do("GET", base+"/connections/"+c, "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, false, m["show_as_button"])
	assert.Equal(t, []string{c}, h.ids(base+"/enabled_connections", "", "", "connection_id"))
	assert.Equal(t, []string{c}, h.ids(base+"/connections", "", "", "connection_id"))
	code, m, raw = h.do("PATCH", base+"/connections/"+c, "", `{"organization_access_level":"full","is_enabled":null}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, "full", m["organization_access_level"])
	_, m, _ = h.do("GET", base+"/enabled_connections/"+c, "", "")
	assert.Equal(t, false, m["show_as_button"])

	code, _, raw = h.do("POST", base+"/enabled_connections", "", `{"connection_id":"con_nope"}`)
	require.Equal(t, 404, code, string(raw))
	assert.Contains(t, string(raw), "The connection does not exist")

	code, _, raw = h.do("DELETE", base+"/enabled_connections/"+c, "", "")
	require.Equal(t, 204, code, string(raw))
	assert.Empty(t, h.ids(base+"/enabled_connections", "", "", "connection_id"))
	assert.Empty(t, h.ids(base+"/connections", "", "", "connection_id"))
	code, _, _ = h.do("GET", base+"/connections/"+c, "", "")
	assert.Equal(t, 404, code)
	code, _, _ = h.do("DELETE", base+"/connections/"+c, "", "")
	assert.Equal(t, 404, code)

	// Deleting the connection removes its link.
	h.do("POST", base+"/connections", "", `{"connection_id":"`+c+`"}`)
	require.Len(t, h.ids(base+"/connections", "", "", "connection_id"), 1)
	code, _, raw = h.do("DELETE", "/api/v2/connections/"+c, "", "")
	require.Equal(t, 202, code, string(raw))
	assert.Empty(t, h.ids(base+"/connections", "", "", "connection_id"))
}

func TestOrgClients(t *testing.T) {
	h := newHarness(t)
	o, k := h.mkOrg("acme"), h.mkClient("app")
	base := "/api/v2/organizations/" + o
	code, _, raw := h.do("POST", base+"/clients", "", `{"clients":[{"client_id":"`+k+`","use_for_member_access":true}]}`)
	require.Equal(t, 201, code, string(raw))
	var created []map[string]any
	require.NoError(t, json.Unmarshal(raw, &created))
	require.Len(t, created, 1)
	assert.Equal(t, k, created[0]["client_id"])
	assert.Equal(t, true, created[0]["use_for_member_access"])
	client := created[0]["client"].(map[string]any)
	assert.Equal(t, "app", client["name"])
	assert.Equal(t, "spa", client["app_type"])

	assert.Equal(t, []string{k}, h.ids(base+"/clients", "", "clients", "client_id"))
	code, m, raw := h.do("GET", base+"/clients/"+k, "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, true, m["use_for_member_access"])
	code, m, raw = h.do("PATCH", base+"/clients/"+k, "", `{"use_for_member_access":false}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, false, m["use_for_member_access"])

	code, _, raw = h.do("POST", base+"/clients", "", `{"clients":[{"client_id":"nope","use_for_member_access":true}]}`)
	require.Equal(t, 404, code, string(raw))
	assert.Contains(t, string(raw), "The client does not exist")

	code, _, raw = h.do("DELETE", base+"/clients", "", `{"clients":["`+k+`"]}`)
	require.Equal(t, 204, code, string(raw))
	assert.Empty(t, h.ids(base+"/clients", "", "clients", "client_id"))
	code, _, _ = h.do("GET", base+"/clients/"+k, "", "")
	assert.Equal(t, 404, code)
}

func TestOrgClientsDedupesIDsInOneRequest(t *testing.T) {
	h := newHarness(t)
	o, k := h.mkOrg("acme"), h.mkClient("app")
	base := "/api/v2/organizations/" + o
	code, _, raw := h.do("POST", base+"/clients", "", `{"clients":[{"client_id":"`+k+`"},{"client_id":"`+k+`","use_for_member_access":true}]}`)
	require.Equal(t, 201, code, string(raw))
	var created []map[string]any
	require.NoError(t, json.Unmarshal(raw, &created))
	require.Len(t, created, 1)
	assert.Equal(t, k, created[0]["client_id"])
	assert.Equal(t, []string{k}, h.ids(base+"/clients", "", "clients", "client_id"))
}

func TestPR1OrgConnectionsSeedStillLoads(t *testing.T) {
	e, _, _ := loadShared(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{
	  "connections": [{"id": "con_1", "name": "db", "strategy": "auth0"}],
	  "organizations": [{"id": "org_1", "name": "acme"}],
	  "organizations/org_1/connections": [{"connection_id": "con_1", "assign_membership_on_login": true}]
	}`)))
	s.mu.Lock()
	defer s.mu.Unlock()
	ls := s.linksOf(relOrgConnections, "", "org_1", false)
	require.Len(t, ls, 1)
	assert.Equal(t, "con_1", ls[0].b)
	assert.Equal(t, true, ls[0].fields["assign_membership_on_login"])
	assert.Equal(t, true, ls[0].fields["show_as_button"])

	err := e.NewStore(fixedNow).Load(raw(t, `{"organizations": [{"id": "org_1", "name": "acme"}],
	  "organizations/org_1/connections": [{"connection_id": "con_9"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "The connection does not exist")
}

// A PATCH that nulls a defaulted field of an organization connection removes
// it; exporting and reloading must reproduce that, not restore the default.
func TestOrgConnectionNullPatchSurvivesExportReload(t *testing.T) {
	h := newHarness(t)
	o, c := h.mkOrg("acme"), h.mkConn("db")
	base := "/api/v2/organizations/" + o + "/enabled_connections"
	code, _, body := h.do("POST", base, "", `{"connection_id":"`+c+`"}`)
	require.Equal(t, 201, code, string(body))
	code, _, body = h.do("PATCH", base+"/"+c, "", `{"is_enabled":null}`)
	require.Equal(t, 200, code, string(body))
	_, before, _ := h.do("GET", base+"/"+c, "", "")
	assert.NotContains(t, before, "is_enabled")

	exported, err := json.Marshal(h.s.Export())
	require.NoError(t, err)
	var data map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(exported, &data))
	e, _, _ := loadShared(t)
	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(data))

	h2 := &harness{t: t, s: s2, v: h.v}
	_, after, _ := h2.do("GET", base+"/"+c, "", "")
	assert.Equal(t, before, after)
	again, err := json.Marshal(s2.Export())
	require.NoError(t, err)
	assert.JSONEq(t, string(exported), string(again))
}

func TestOrgConnectionReloadDropsNullField(t *testing.T) {
	e, _, _ := loadShared(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{
	  "connections": [{"id":"con_1","name":"db","strategy":"auth0"}],
	  "organizations": [{"id":"org_1","name":"acme"}],
	  "relations": {"organizations/org_1/enabled_connections": [{"connection_id":"con_1","is_enabled":null}]}
	}`)))
	fields := s.links[relKey(relOrgConnections, "")][0].fields
	assert.NotContains(t, fields, "is_enabled")
	assert.Equal(t, true, fields["show_as_button"])
}

// The snapshot holds the linked objects and the relations from one state:
// a delete after it cannot leave the relation without its endpoint, and the
// snapshot keeps both even once the live store has dropped them.
func TestSnapshotKeepsObjectsAndRelationsTogether(t *testing.T) {
	h := newHarness(t)
	o, c := h.mkOrg("acme"), h.mkConn("db")
	code, _, body := h.do("POST", "/api/v2/organizations/"+o+"/enabled_connections", "", `{"connection_id":"`+c+`"}`)
	require.Equal(t, 201, code, string(body))

	snap := h.s.snapshot()
	code, _, body = h.do("DELETE", "/api/v2/connections/"+c, "", "")
	require.Equal(t, 202, code, string(body))

	require.Len(t, snap.colls["/connections"], 1)
	rels, _ := snap.rels["organizations/"+o+"/enabled_connections"].([]any)
	assert.Len(t, rels, 1)
	assert.Empty(t, h.s.snapshot().rels)
}

// The permission pair accepts any string, so two pairs that join to the same
// text with a bare separator must still be two links.
func TestPermissionPairsWithSeparatorsDoNotCollide(t *testing.T) {
	h := newHarness(t)
	r := h.mkRole("editor")
	path := "/api/v2/roles/" + r + "/permissions"
	a := `{"resource_server_identifier":"https://api","permission_name":"read\nitems"}`
	b := `{"resource_server_identifier":"https://api\nread","permission_name":"items"}`
	code, _, raw := h.do("POST", path, "", `{"permissions":[`+a+`,`+b+`]}`)
	require.Equal(t, 201, code, string(raw))
	assert.Len(t, h.ids(path, "", "", "permission_name"), 2)

	code, _, raw = h.do("DELETE", path, "", `{"permissions":[`+a+`]}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, []string{"items"}, h.ids(path, "", "", "permission_name"))

	exported, err := json.Marshal(h.s.Export())
	require.NoError(t, err)
	var data map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(exported, &data))
	e, _, _ := loadShared(t)
	require.NoError(t, e.NewStore(fixedNow).Load(data))
}

func TestResourceServerDeleteDropsPermissions(t *testing.T) {
	h := newHarness(t)
	r := h.mkRole("editor")
	u := h.mkUser("auth0|alice")
	code, _, raw := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://api","name":"A"}`)
	require.Equal(t, 201, code)
	var rs struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(raw, &rs))
	rolePath := "/api/v2/roles/" + r + "/permissions"
	userPath := "/api/v2/users/" + u + "/permissions"
	h.addPerms(rolePath, "read:x")
	h.addPerms(userPath, "write:y")
	assert.Equal(t, []string{"read:x"}, h.ids(rolePath, "", "", "permission_name"))

	code, _, _ = h.do("DELETE", "/api/v2/resource-servers/"+rs.ID, "", "")
	require.Equal(t, 204, code)
	assert.Empty(t, h.ids(rolePath, "", "", "permission_name"))
	assert.Empty(t, h.ids(userPath, "", "", "permission_name"))
	assert.Empty(t, h.s.EffectivePermissions(u, "https://api", ""))
}

// reloadExport exports h's store, loads the result into a fresh store and
// returns it, failing the test when the export does not reload or does not
// export the same again.
func (h *harness) reloadExport() *Store {
	h.t.Helper()
	exported, err := json.Marshal(h.s.Export())
	require.NoError(h.t, err)
	var data map[string]json.RawMessage
	require.NoError(h.t, json.Unmarshal(exported, &data))
	e, _, _ := loadShared(h.t)
	s2 := e.NewStore(fixedNow)
	require.NoError(h.t, s2.Load(data))
	again, err := json.Marshal(s2.Export())
	require.NoError(h.t, err)
	assert.JSONEq(h.t, string(exported), string(again))
	return s2
}

// The /connections alias stores fields /enabled_connections' POST lacks;
// they must export and reload.
func TestOrgConnectionAliasFieldsSurviveExportReload(t *testing.T) {
	h := newHarness(t)
	o, c := h.mkOrg("acme"), h.mkConn("db")
	base := "/api/v2/organizations/" + o
	code, _, body := h.do("POST", base+"/connections", "", `{"connection_id":"`+c+`","organization_connection_name":"acme-db","organization_access_level":"full"}`)
	require.Equal(t, 201, code, string(body))
	code, _, body = h.do("PATCH", base+"/connections/"+c, "", `{"organization_member_access_level":"readonly"}`)
	require.Equal(t, 200, code, string(body))
	h.reloadExport()
}

// Every relation, written through every path with the richest body its
// routes accept, exports to a seed that loads and exports the same again.
func TestEveryRelationRoundTripsItsRichestBody(t *testing.T) {
	h := newHarness(t)
	u1, u2 := h.mkUser("auth0|a"), h.mkUser("auth0|b")
	r1, r2 := h.mkRole("one"), h.mkRole("two")
	o := h.mkOrg("acme")
	c1, c2 := h.mkConn("db"), h.mkConn("db2")
	cl := h.mkClient("app")
	org := "/api/v2/organizations/" + o
	must := func(method, path, body string) {
		t.Helper()
		code, _, raw := h.do(method, path, "", body)
		require.Less(t, code, 300, "%s %s: %s", method, path, raw)
	}
	must("POST", "/api/v2/users/"+u1+"/roles", `{"roles":["`+r1+`"]}`)
	must("POST", "/api/v2/roles/"+r2+"/users", `{"users":["`+u2+`"]}`)
	h.addPerms("/api/v2/roles/"+r1+"/permissions", "read:x", "write:x")
	h.addPerms("/api/v2/users/"+u1+"/permissions", "read:x")
	must("POST", org+"/members", `{"members":["`+u1+`"]}`)
	must("POST", org+"/members/"+u1+"/roles", `{"roles":["`+r1+`"]}`)
	rich := `"assign_membership_on_login":true,"is_signup_enabled":true,"show_as_button":false,"organization_connection_name":"n","organization_access_level":"limited","organization_member_access_level":"full"`
	must("POST", org+"/enabled_connections", `{"connection_id":"`+c1+`","assign_membership_on_login":true,"is_signup_enabled":true,"show_as_button":false}`)
	must("PATCH", org+"/enabled_connections/"+c1, `{"is_enabled":false,"organization_connection_name":"p","organization_access_level":"readonly","organization_member_access_level":"none"}`)
	must("POST", org+"/connections", `{"connection_id":"`+c2+`",`+rich+`,"is_enabled":false}`)
	must("POST", org+"/clients", `{"clients":[{"client_id":"`+cl+`","use_for_member_access":true}]}`)
	must("PATCH", org+"/clients/"+cl, `{"use_for_member_access":false}`)

	rels, _ := h.s.Export()[relationsKey].(map[string]any)
	seen := map[string]bool{}
	for k := range rels {
		if rp, _, ok := h.s.engine.relPathAt("/" + k); ok {
			seen[rp.Rel.Name] = true
		}
	}
	for _, rel := range relations {
		assert.True(t, seen[rel.Name], "relation %s exported nothing", rel.Name)
	}
	h.reloadExport()
}

// A PATCH on an organization connection never stores what Export cannot
// reload: unknown keys are dropped, a mistyped known key is a 400.
func TestOrgConnectionPatchKeepsExportLoadable(t *testing.T) {
	for _, alias := range []string{"enabled_connections", "connections"} {
		t.Run(alias, func(t *testing.T) {
			h := newHarness(t)
			o, c := h.mkOrg("acme"), h.mkConn("db")
			base := "/api/v2/organizations/" + o + "/" + alias
			code, _, body := h.do("POST", base, "", `{"connection_id":"`+c+`"}`)
			require.Equal(t, 201, code, string(body))

			code, got, body := h.do("PATCH", base+"/"+c, "", `{"bogus":1,"connection":{"name":"zz"},"connection_id":"other"}`)
			require.Equal(t, 200, code, string(body))
			assert.NotContains(t, got, "bogus")
			assert.NotEqual(t, "zz", got["connection"].(map[string]any)["name"])
			h.reloadExport()

			_, before, _ := h.do("GET", base+"/"+c, "", "")
			code, got, body = h.do("PATCH", base+"/"+c, "", `{"is_enabled":"yes"}`)
			assert.Equal(t, 400, code, string(body))
			assert.Equal(t, "invalid_body", got["errorCode"])
			_, after, _ := h.do("GET", base+"/"+c, "", "")
			assert.Equal(t, before, after)

			code, _, body = h.do("PATCH", base+"/"+c, "", `{"assign_membership_on_login":true}`)
			require.Equal(t, 200, code, string(body))
			s2 := h.reloadExport()
			h2 := &harness{t: t, s: s2, v: h.v}
			_, again, _ := h2.do("GET", base+"/"+c, "", "")
			assert.Equal(t, true, again["assign_membership_on_login"])
		})
	}
}

// An organization created with enabled_connections links them like the link
// POST does, all or nothing with the organization itself.
func TestOrgCreateWithEnabledConnections(t *testing.T) {
	h := newHarness(t)
	c := h.mkConn("db")
	code, got, body := h.do("POST", "/api/v2/organizations", "", `{"name":"acme","enabled_connections":[{"connection_id":"`+c+`","is_signup_enabled":true}]}`)
	require.Equal(t, 201, code, string(body))
	assert.NotContains(t, got, "enabled_connections")
	o := got["id"].(string)

	_, _, raw := h.do("GET", "/api/v2/organizations/"+o+"/enabled_connections", "", "")
	var list []map[string]any
	require.NoError(t, json.Unmarshal(raw, &list), string(raw))
	require.Len(t, list, 1, string(raw))
	assert.Equal(t, c, list[0]["connection_id"])
	assert.Equal(t, true, list[0]["is_signup_enabled"])
	assert.Equal(t, true, list[0]["show_as_button"])
	assert.Equal(t, false, list[0]["assign_membership_on_login"])
	h.reloadExport()

	code, got, body = h.do("POST", "/api/v2/organizations", "", `{"name":"globex","enabled_connections":[{"connection_id":"`+c+`"},{"connection_id":"con_missing"}]}`)
	missing, _, mbody := h.do("POST", "/api/v2/organizations/"+o+"/enabled_connections", "", `{"connection_id":"con_missing"}`)
	assert.Equal(t, missing, code, string(body))
	assert.Equal(t, 404, code)
	var want map[string]any
	require.NoError(t, json.Unmarshal(mbody, &want))
	assert.Equal(t, want["message"], got["message"])
	assert.Len(t, h.ids("/api/v2/organizations", "", "", "name"), 1)
}

// is_enabled filters the /connections list before paging.
func TestOrgConnectionsListFiltersIsEnabled(t *testing.T) {
	h := newHarness(t)
	o, c1, c2 := h.mkOrg("acme"), h.mkConn("one"), h.mkConn("two")
	base := "/api/v2/organizations/" + o + "/connections"
	for _, c := range []string{c1, c2} {
		code, _, b := h.do("POST", base, "", `{"connection_id":"`+c+`"}`)
		require.Equal(t, 201, code, string(b))
	}
	code, _, b := h.do("PATCH", base+"/"+c2, "", `{"is_enabled":false}`)
	require.Equal(t, 200, code, string(b))

	list := func(q string) (int, []any) {
		_, got, b := h.do("GET", base, q, "")
		var items []any
		if v, ok := got["connections"].([]any); ok {
			items = v
		} else {
			require.NoError(t, json.Unmarshal(b, &items), string(b))
		}
		total, _ := got["total"].(float64)
		return int(total), items
	}
	total, items := list("is_enabled=true&include_totals=true")
	assert.Equal(t, 1, total)
	require.Len(t, items, 1)
	assert.Equal(t, c1, items[0].(map[string]any)["connection_id"])
	total, items = list("is_enabled=false&include_totals=true")
	assert.Equal(t, 1, total)
	require.Len(t, items, 1)
	assert.Equal(t, c2, items[0].(map[string]any)["connection_id"])
	total, items = list("include_totals=true")
	assert.Equal(t, 2, total)
	assert.Len(t, items, 2)
}
