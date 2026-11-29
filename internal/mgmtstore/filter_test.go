package mgmtstore

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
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

func (h *harness) names(path, query, key string) []string {
	h.t.Helper()
	code, _, raw := h.do("GET", path, query, "")
	require.Equal(h.t, 200, code, string(raw))
	var items []map[string]any
	require.NoError(h.t, json.Unmarshal(raw, &items))
	out := []string{}
	for _, it := range items {
		out = append(out, it[key].(string))
	}
	return out
}

func TestRoleNameFilter(t *testing.T) {
	h := newHarness(t)
	h.mkRole("Admin")
	h.mkRole("admin-lite")
	h.mkRole("viewer")
	assert.Equal(t, []string{"Admin", "admin-lite"}, h.names("/api/v2/roles", "name_filter=adm", "name"))
	assert.Equal(t, []string{"admin-lite"}, h.names("/api/v2/roles", "name_filter=LITE", "name"))
	_, m, _ := h.do("GET", "/api/v2/roles", "name_filter=adm&include_totals=true", "")
	assert.EqualValues(t, 2, m["total"])
}

func TestConnectionFilters(t *testing.T) {
	h := newHarness(t)
	h.mkConn("Username-Password-Authentication")
	h.do("POST", "/api/v2/connections", "", `{"name":"google","strategy":"google-oauth2"}`)
	h.do("POST", "/api/v2/connections", "", `{"name":"gh","strategy":"github"}`)
	assert.Equal(t, []string{"Username-Password-Authentication"}, h.names("/api/v2/connections", "strategy=auth0", "name"))
	assert.Equal(t, []string{"Username-Password-Authentication", "google"}, h.names("/api/v2/connections", "strategy=auth0&strategy=google-oauth2", "name"))
	assert.Equal(t, []string{"Username-Password-Authentication"}, h.names("/api/v2/connections", "name=Username-Password-Authentication", "name"))
	assert.Empty(t, h.names("/api/v2/connections", "name=Username", "name"))
}

func TestClientFilters(t *testing.T) {
	h := newHarness(t)
	h.mkClient("spa1")
	h.do("POST", "/api/v2/clients", "", `{"name":"nat","app_type":"native"}`)
	h.do("POST", "/api/v2/clients", "", `{"name":"m2m","app_type":"non_interactive","is_first_party":false}`)
	assert.Equal(t, []string{"spa1", "nat"}, h.names("/api/v2/clients", "app_type=spa,native", "name"))
	assert.Equal(t, []string{"m2m"}, h.names("/api/v2/clients", "is_first_party=false", "name"))
	assert.Equal(t, []string{"spa1", "nat"}, h.names("/api/v2/clients", "is_first_party=true", "name"))
}

func TestIgnoredFilterLogs(t *testing.T) {
	h := newHarness(t)
	var buf bytes.Buffer
	h.s.log = zerolog.New(&buf).Level(zerolog.DebugLevel)
	h.mkClient("a")
	h.mkClient("b")
	buf.Reset()
	assert.Len(t, h.names("/api/v2/clients", "is_global=true&app_type=spa&q=x&fields=name", "name"), 2)
	out := buf.String()
	assert.Equal(t, 1, strings.Count(out, "\n"), out)
	assert.Contains(t, out, "is_global")
	assert.NotContains(t, out, "app_type")
	assert.Contains(t, out, `"q"`)
	assert.Contains(t, out, `"level":"debug"`)
}

func TestSort(t *testing.T) {
	h := newHarness(t)
	mk := func(id, email string, extra string) {
		code, _, raw := h.do("POST", "/api/v2/users", "", `{"user_id":"`+id+`","connection":"x"`+email+extra+`}`)
		require.Equal(t, 201, code, string(raw))
	}
	mk("auth0|1", `,"email":"b@x.co"`, ``)
	mk("auth0|2", `,"email":"A@x.co"`, ``)
	mk("auth0|3", ``, ``)
	mk("auth0|4", `,"email":"c@x.co"`, ``)
	mk("auth0|5", ``, ``)
	asc := h.names("/api/v2/users", "sort=email:1", "user_id")
	assert.Equal(t, []string{"auth0|2", "auth0|1", "auth0|4", "auth0|3", "auth0|5"}, asc)
	desc := h.names("/api/v2/users", "sort=email:-1", "user_id")
	assert.Equal(t, []string{"auth0|4", "auth0|1", "auth0|2", "auth0|3", "auth0|5"}, desc)
	assert.Equal(t, []string{"auth0|1", "auth0|2", "auth0|3", "auth0|4", "auth0|5"}, h.names("/api/v2/users", "", "user_id"))

	// Times compare as times.
	h.s.now = func() time.Time { return fixedNow().Add(time.Hour) }
	mk("auth0|6", `,"email":"z@x.co"`, ``)
	got := h.names("/api/v2/users", "sort=created_at:-1", "user_id")
	assert.Equal(t, "auth0|6", got[0])

	// Paging follows the sort.
	_, m, _ := h.do("GET", "/api/v2/users", "sort=email:1&per_page=2&include_totals=true", "")
	assert.EqualValues(t, 6, m["total"])
	first := m["users"].([]any)[0].(map[string]any)
	assert.Equal(t, "auth0|2", first["user_id"])

	code, m, _ := h.do("GET", "/api/v2/users", "sort=bad", "")
	assert.Equal(t, 400, code)
	assert.Equal(t, "Bad Request", m["error"])
	assert.Equal(t, "invalid_query_string", m["errorCode"])
	assert.Equal(t, "sort: expected field:1 or field:-1", m["message"])
	for _, bad := range []string{"email:2", ":1", "email:"} {
		code, _, _ = h.do("GET", "/api/v2/users", "sort="+bad, "")
		assert.Equal(t, 400, code, bad)
	}
}

func TestSortIgnoredWhenNotDeclared(t *testing.T) {
	h := newHarness(t)
	h.mkRole("b")
	h.mkRole("a")
	assert.Equal(t, []string{"b", "a"}, h.names("/api/v2/roles", "sort=name:1", "name"))
	code, _, _ := h.do("GET", "/api/v2/roles", "sort=bad", "")
	assert.Equal(t, 200, code)
}

func TestSortLessNumbersAndTimes(t *testing.T) {
	less := sortLess("n", false)
	assert.True(t, less(Object{"n": json.Number("9")}, Object{"n": json.Number("10")}))
	assert.False(t, less(Object{"n": json.Number("10")}, Object{"n": json.Number("9")}))
	assert.True(t, less(Object{"n": 2.5}, Object{"n": json.Number("10")}))
	assert.True(t, less(Object{"n": 1.0}, Object{}))
	assert.False(t, less(Object{}, Object{"n": 1.0}))
	desc := sortLess("n", true)
	assert.True(t, desc(Object{"n": json.Number("10")}, Object{"n": json.Number("9")}))
	assert.True(t, desc(Object{"n": json.Number("1")}, Object{}))
	assert.False(t, desc(Object{}, Object{"n": json.Number("1")}))

	tl := sortLess("t", false)
	assert.True(t, tl(Object{"t": "2026-01-01T10:00:00.000Z"}, Object{"t": "2026-01-01T09:00:00-02:00"}))
}

func TestCompareValuesDateOnly(t *testing.T) {
	if c := compareValues("2026-01-01", "2026-06-01T00:00:00Z"); c >= 0 {
		t.Fatalf("date-only should sort before later RFC 3339 date, got %d", c)
	}
	if c := compareValues("2026-01-01T00:00:00Z", "2026-01-01"); c != 0 {
		t.Fatalf("equal instants should compare 0, got %d", c)
	}
}

func userSearchHarness(t *testing.T, n int) *harness {
	h := newHarness(t)
	for i := 0; i < n; i++ {
		code, _, raw := h.do("POST", "/api/v2/users", "", fmt.Sprintf(`{"user_id":"auth0|a%d","connection":"x","email":"u%d@acme.com"}`, i, i))
		require.Equal(t, 201, code, string(raw))
	}
	code, _, raw := h.do("POST", "/api/v2/users", "", `{"user_id":"auth0|other","connection":"y","email":"o@other.org"}`)
	require.Equal(t, 201, code, string(raw))
	return h
}

func TestUserSearchHTTP(t *testing.T) {
	h := userSearchHarness(t, 3)
	got := h.names("/api/v2/users", "q=email:*@acme.com&search_engine=v3", "user_id")
	assert.Equal(t, []string{"auth0|a0", "auth0|a1", "auth0|a2"}, got)
	assert.Len(t, h.names("/api/v2/users", "q=", "user_id"), 4)
	assert.Equal(t, []string{"auth0|other"}, h.names("/api/v2/users", "q=email:*@acme.com%20OR%20email:o*&email=x", "user_id")[3:])
}

func TestUserSearchPaging(t *testing.T) {
	h := userSearchHarness(t, 7)
	_, m, _ := h.do("GET", "/api/v2/users", "q=email:*@acme.com&per_page=3&page=1&include_totals=true", "")
	var ids []any
	for _, u := range m["users"].([]any) {
		ids = append(ids, u.(map[string]any)["user_id"])
	}
	assert.Equal(t, []any{"auth0|a3", "auth0|a4", "auth0|a5"}, ids)
	assert.EqualValues(t, 7, m["total"])
	assert.EqualValues(t, 3, m["start"])
}

func TestUserSearchSorted(t *testing.T) {
	h := userSearchHarness(t, 3)
	got := h.names("/api/v2/users", "q=email:*@acme.com&sort=user_id:-1", "user_id")
	assert.Equal(t, []string{"auth0|a2", "auth0|a1", "auth0|a0"}, got)
}

func TestUserSearchUnsupported(t *testing.T) {
	h := userSearchHarness(t, 1)
	code, m, _ := h.do("GET", "/api/v2/users", "q=name:jo~", "")
	assert.Equal(t, 400, code)
	assert.Equal(t, "Bad Request", m["error"])
	assert.Equal(t, "invalid_query_string", m["errorCode"])
	assert.Equal(t, "query syntax not supported by auth0-mock: fuzzy match (~)", m["message"])
}

func TestUserSearchEngineIgnored(t *testing.T) {
	h := userSearchHarness(t, 2)
	var buf bytes.Buffer
	h.s.log = zerolog.New(&buf).Level(zerolog.DebugLevel)
	assert.Len(t, h.names("/api/v2/users", "q=email:*@acme.com&search_engine=v1", "user_id"), 2)
	assert.Contains(t, buf.String(), "search_engine")
	buf.Reset()
	h.names("/api/v2/users", "q=email:*@acme.com&search_engine=v3", "user_id")
	assert.NotContains(t, buf.String(), "search_engine")
}

// Auth0 documents connection as applying only with search_engine=v1; with v3
// users filter with q=identities.connection:"name".
func TestUserSearchConnectionParam(t *testing.T) {
	h := userSearchHarness(t, 2)
	var buf bytes.Buffer
	h.s.log = zerolog.New(&buf).Level(zerolog.DebugLevel)
	assert.Len(t, h.names("/api/v2/users", "connection=y", "user_id"), 3)
	assert.Contains(t, buf.String(), "connection")
	assert.Equal(t, []string{"auth0|other"}, h.names("/api/v2/users", `q=identities.connection:"y"`, "user_id"))
}

func TestIgnoredQAndSearchEngineLogs(t *testing.T) {
	h := userSearchHarness(t, 1)
	h.mkClient("a")
	var buf bytes.Buffer
	h.s.log = zerolog.New(&buf).Level(zerolog.DebugLevel)
	h.names("/api/v2/clients", "q=x", "name")
	assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
	assert.Contains(t, buf.String(), `"q"`)
	buf.Reset()
	h.names("/api/v2/users", "search_engine=v1", "user_id")
	assert.Contains(t, buf.String(), "search_engine")
	buf.Reset()
	h.names("/api/v2/users", "q=email:*@acme.com&search_engine=v1", "user_id")
	assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
	buf.Reset()
	h.names("/api/v2/users", "q=email:*@acme.com", "user_id")
	assert.Empty(t, buf.String())
}

func TestClassifyLookups(t *testing.T) {
	e, _, _ := loadShared(t)
	lines := e.Describe()
	want := map[string]string{
		"GET\t/api/v2/users-by-email":            "GET\t/api/v2/users-by-email\tlookup\tlookup=/users.email",
		"GET\t/api/v2/organizations/name/{name}": "GET\t/api/v2/organizations/name/{name}\tlookup\tlookup=/organizations.name",
	}
	for _, l := range lines {
		for prefix, full := range want {
			if strings.HasPrefix(l, prefix+"\t") {
				assert.Equal(t, full, l)
				delete(want, prefix)
			}
		}
	}
	assert.Empty(t, want)
}

func TestUsersByEmail(t *testing.T) {
	h := newHarness(t)
	for _, b := range []string{
		`{"user_id":"auth0|a","connection":"x","email":"Jo@Acme.com"}`,
		`{"user_id":"auth0|b","connection":"y","email":"jo@acme.com"}`,
		`{"user_id":"auth0|c","connection":"x","email":"other@acme.com"}`,
	} {
		code, _, raw := h.do("POST", "/api/v2/users", "", b)
		require.Equal(t, 201, code, string(raw))
	}
	code, _, raw := h.do("GET", "/api/v2/users-by-email", "email=JO@acme.COM", "")
	require.Equal(t, 200, code, string(raw))
	var items []map[string]any
	require.NoError(t, json.Unmarshal(raw, &items))
	require.Len(t, items, 2)
	assert.Equal(t, "auth0|a", items[0]["user_id"])
	assert.Equal(t, "auth0|b", items[1]["user_id"])

	var picked []map[string]any
	_, _, raw = h.do("GET", "/api/v2/users-by-email", "email=jo@acme.com&fields=user_id", "")
	require.NoError(t, json.Unmarshal(raw, &picked))
	assert.Equal(t, []string{"user_id"}, sortedKeys(picked[0]))
	var dropped []map[string]any
	_, _, raw = h.do("GET", "/api/v2/users-by-email", "email=jo@acme.com&fields=email,identities&include_fields=false", "")
	require.NoError(t, json.Unmarshal(raw, &dropped))
	assert.NotContains(t, dropped[0], "email")
	assert.Contains(t, dropped[0], "user_id")

	code, _, raw = h.do("GET", "/api/v2/users-by-email", "email=nobody@acme.com", "")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, `[]`, string(raw))
}

func TestOrganizationByName(t *testing.T) {
	h := newHarness(t)
	id := h.mkOrg("acme")
	h.mkOrg("other")
	code, o, raw := h.do("GET", "/api/v2/organizations/name/acme", "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, id, o["id"])
	// Auth0 organization names are lowercase only, so a case-insensitive match is harmless.
	code, o, _ = h.do("GET", "/api/v2/organizations/name/ACME", "", "")
	assert.Equal(t, 200, code)
	assert.Equal(t, id, o["id"])
	code, o, _ = h.do("GET", "/api/v2/organizations/name/missing", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "No organization found by that id or name", o["message"])
}

func TestCompareValuesIsStrictWeakOrder(t *testing.T) {
	a, b, c := "2026-01-01T00:00:00+02:00", "2025-12-31T23:00:00Z", "2026"
	vals := []any{a, b, c, "zeta", "Alpha", "2026-06-01", 1.0, json.Number("5"), 100.0, true, false, map[string]any{}}
	for _, x := range vals {
		for _, y := range vals {
			for _, z := range vals {
				if compareValues(x, y) < 0 && compareValues(y, z) < 0 {
					assert.Negative(t, compareValues(x, z), "%v < %v < %v", x, y, z)
				}
			}
		}
	}
	assert.False(t, compareValues(a, b) < 0 && compareValues(b, c) < 0 && compareValues(c, a) < 0)

	order := func(seed int64) []any {
		objs := make([]Object, len(vals))
		for i, v := range vals {
			objs[i] = Object{"v": v}
		}
		r := rand.New(rand.NewSource(seed))
		r.Shuffle(len(objs), func(i, j int) { objs[i], objs[j] = objs[j], objs[i] })
		sort.SliceStable(objs, func(i, j int) bool { return sortLess("v", false)(objs[i], objs[j]) })
		out := make([]any, len(objs))
		for i, o := range objs {
			out[i] = o["v"]
		}
		return out
	}
	want := order(1)
	for seed := int64(2); seed < 20; seed++ {
		got := order(seed)
		for i := range want {
			assert.Zero(t, compareValues(want[i], got[i]), "seed %d position %d", seed, i)
		}
	}
}

func TestJSONNumberPrecision(t *testing.T) {
	hi, lo := json.Number("9007199254740993"), json.Number("9007199254740992")
	assert.Positive(t, compareValues(hi, lo))
	assert.Negative(t, compareValues(lo, hi))
	s, ok := scalarString(hi)
	assert.True(t, ok)
	assert.Equal(t, "9007199254740993", s)
	assert.True(t, sortLess("n", false)(Object{"n": lo}, Object{"n": hi}))

	match := func(q string, v any) bool {
		p, err := parseQuery(q)
		require.NoError(t, err)
		return p.match(Object{"n": v})
	}
	assert.True(t, match("n:9007199254740993", hi))
	assert.False(t, match("n:9007199254740993", lo))
	assert.True(t, match("n:[9007199254740993 TO *]", hi))
	assert.False(t, match("n:[9007199254740993 TO *]", lo))
	assert.False(t, match("n:{9007199254740992 TO *]", lo))
	assert.True(t, match("n:{9007199254740992 TO *]", hi))
}
