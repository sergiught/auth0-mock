package mgmtstore

import (
	"encoding/json"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sortedKeys(o map[string]any) []string {
	out := make([]string, 0, len(o))
	for k := range o {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestFieldsOnList(t *testing.T) {
	h := newHarness(t)
	h.mkUser("auth0|1")

	var items []map[string]any
	_, _, raw := h.do("GET", "/api/v2/users", "fields=email,user_id", "")
	require.NoError(t, json.Unmarshal(raw, &items))
	require.Len(t, items, 1)
	assert.Equal(t, []string{"email", "user_id"}, sortedKeys(items[0]))

	_, _, raw = h.do("GET", "/api/v2/users", "fields=email,user_id&include_fields=false", "")
	items = nil
	require.NoError(t, json.Unmarshal(raw, &items))
	assert.NotContains(t, items[0], "email")
	assert.NotContains(t, items[0], "user_id")
	assert.Contains(t, items[0], "created_at")

	_, _, raw = h.do("GET", "/api/v2/users", "fields=nope", "")
	items = nil
	require.NoError(t, json.Unmarshal(raw, &items))
	assert.Equal(t, []map[string]any{{}}, items)

	_, m, _ := h.do("GET", "/api/v2/users", "fields=email&include_totals=true", "")
	assert.Contains(t, m, "total")
	wrapped, _ := m["users"].([]any)
	require.Len(t, wrapped, 1)
	assert.Equal(t, map[string]any{"email": "1@b.co"}, wrapped[0])
}

func TestFieldsOnRead(t *testing.T) {
	h := newHarness(t)
	u := h.mkUser("auth0|1")
	_, m, _ := h.do("GET", "/api/v2/users/"+u, "fields=email", "")
	assert.Equal(t, map[string]any{"email": "1@b.co"}, m)
}

func TestFieldsIgnoredWhenNotDeclared(t *testing.T) {
	h := newHarness(t)
	h.mkRole("admin")
	_, _, plain := h.do("GET", "/api/v2/roles", "", "")
	code, _, withFields := h.do("GET", "/api/v2/roles", "fields=name", "")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, string(plain), string(withFields))
}

func TestFieldsOnRelationList(t *testing.T) {
	h := newHarness(t)
	o := h.mkOrg("acme")
	u := h.mkUser("auth0|1")
	h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
	var items []map[string]any
	_, _, raw := h.do("GET", "/api/v2/organizations/"+o+"/members", "fields=user_id", "")
	require.NoError(t, json.Unmarshal(raw, &items))
	assert.Equal(t, []map[string]any{{"user_id": u}}, items)
}
