package mgmtstore

import (
	"encoding/json"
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
