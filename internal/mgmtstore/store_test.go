package mgmtstore

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var fixedNow = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }

const fixedStamp = "2026-01-02T03:04:05.000Z"

var both = stamp{created: true, updated: true}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	e, _ := loadEngine(t)
	return e.NewStore(fixedNow)
}

func TestCreateGeneratesHexID(t *testing.T) {
	s := newTestStore(t)
	got, err := s.create("/organizations", "id", Object{"name": "a"}, both)
	require.NoError(t, err)
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{24}$`), got["id"])
	assert.Equal(t, fixedStamp, got["created_at"])
	assert.Equal(t, fixedStamp, got["updated_at"])
}

func TestCreateKeepsClientID(t *testing.T) {
	s := newTestStore(t)
	got, err := s.create("/organizations", "id", Object{"id": "mine"}, both)
	require.NoError(t, err)
	assert.Equal(t, "mine", got["id"])
	_, ok := s.get("/organizations", "mine")
	assert.True(t, ok)
}

func TestCreateDuplicateConflict(t *testing.T) {
	s := newTestStore(t)
	_, err := s.create("/organizations", "id", Object{"id": "x"}, both)
	require.NoError(t, err)
	_, err = s.create("/organizations", "id", Object{"id": "x"}, both)
	assert.ErrorIs(t, err, errConflict)
}

func TestCreateLimit(t *testing.T) {
	s := newTestStore(t)
	s.max = 2
	for _, id := range []string{"a", "b"} {
		_, err := s.create("/c", "id", Object{"id": id}, both)
		require.NoError(t, err)
	}
	_, err := s.create("/c", "id", Object{"id": "c"}, both)
	assert.ErrorIs(t, err, errLimit)
	assert.Len(t, s.list("/c"), 2)
}

func TestMergeShallowAndNullRemoves(t *testing.T) {
	s := newTestStore(t)
	later := time.Date(2026, 2, 2, 3, 4, 5, 0, time.UTC)
	_, err := s.create("/c", "id", Object{"id": "1", "a": 1, "b": Object{"x": 1}}, both)
	require.NoError(t, err)
	s.now = func() time.Time { return later }
	got, err := s.merge("/c", "1", "id", Object{"b": Object{"y": 2}, "a": nil, "id": "other", "created_at": "zzz"}, both, writeSchemas{}, nil, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, Object{"id": "1", "b": Object{"y": 2}, "created_at": fixedStamp, "updated_at": "2026-02-02T03:04:05.000Z"}, got)
	_, err = s.merge("/c", "nope", "id", Object{}, both, writeSchemas{}, nil, nil, nil)
	assert.ErrorIs(t, err, errNotFound)
}

func TestReplaceKeepsIDAndCreatedAt(t *testing.T) {
	s := newTestStore(t)
	_, err := s.create("/c", "id", Object{"id": "1", "a": 1}, both)
	require.NoError(t, err)
	s.now = func() time.Time { return fixedNow().Add(time.Hour) }
	got, err := s.replace("/c", "1", "id", Object{"id": "zz", "b": 2, "created_at": "zzz"}, both, nil, nil)
	require.NoError(t, err)
	assert.Equal(t, Object{"id": "1", "b": 2, "created_at": fixedStamp, "updated_at": "2026-01-02T04:04:05.000Z"}, got)
	_, err = s.replace("/c", "nope", "id", Object{}, both, nil, nil)
	assert.ErrorIs(t, err, errNotFound)
}

func TestRemoveCascades(t *testing.T) {
	s := newTestStore(t)
	for _, o := range []string{"o1", "o2"} {
		_, err := s.create("/organizations", "id", Object{"id": o}, both)
		require.NoError(t, err)
		_, err = s.create("/organizations/"+o+"/invitations", "id", Object{"id": "i"}, both)
		require.NoError(t, err)
		_, _ = s.replaceSettings("/organizations/"+o+"/cfg", Object{"k": 1}, parentRef{})
	}
	assert.True(t, s.remove("/organizations", "o1"))
	assert.False(t, s.remove("/organizations", "o1"))
	assert.Empty(t, s.list("/organizations/o1/invitations"))
	assert.Len(t, s.list("/organizations/o2/invitations"), 1)
	assert.Equal(t, Object{"d": 1}, s.getSettings("/organizations/o1/cfg", Object{"d": 1}))
	assert.Equal(t, Object{"k": 1}, s.getSettings("/organizations/o2/cfg", Object{"d": 1}))
}

func TestDeepCopy(t *testing.T) {
	s := newTestStore(t)
	in := Object{"id": "1", "n": Object{"x": 1}, "l": []any{Object{"y": 1}}}
	out, err := s.create("/c", "id", in, both)
	require.NoError(t, err)
	in["n"].(Object)["x"] = 99
	out["n"].(Object)["x"] = 98
	out["l"].([]any)[0].(Object)["y"] = 97
	got, _ := s.get("/c", "1")
	assert.Equal(t, Object{"x": 1}, got["n"])
	assert.Equal(t, []any{Object{"y": 1}}, got["l"])
	got["n"].(Object)["x"] = 5
	again := s.list("/c")[0]
	assert.Equal(t, Object{"x": 1}, again["n"])
}

func TestConcurrentCreates(t *testing.T) {
	s := newTestStore(t)
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.create("/c", "id", Object{}, both)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	ids := map[string]bool{}
	for _, o := range s.list("/c") {
		ids[fmt.Sprint(o["id"])] = true
	}
	assert.Len(t, ids, 50)
	assert.Len(t, s.list("/c"), 50)
}

func TestSettingsInitialMergeReplaceReset(t *testing.T) {
	s := newTestStore(t)
	initial := Object{"a": 1}
	got := s.getSettings("/p", initial)
	assert.Equal(t, initial, got)
	got["a"] = 2
	assert.Equal(t, 1, initial["a"])
	assert.Equal(t, Object{"a": 1}, s.getSettings("/p", initial))

	got, _ = s.mergeSettings("/p", initial, Object{"b": 2}, parentRef{}, writeSchemas{})
	assert.Equal(t, Object{"a": 1, "b": 2}, got)
	got, _ = s.mergeSettings("/p", initial, Object{"a": nil}, parentRef{}, writeSchemas{})
	assert.Equal(t, Object{"b": 2}, got)
	got, _ = s.replaceSettings("/p", Object{"c": 3}, parentRef{})
	assert.Equal(t, Object{"c": 3}, got)
	s.resetSettings("/p")
	assert.Equal(t, Object{"a": 1}, s.getSettings("/p", initial))
	s.Clear()
}

func TestInsertUnderMissingParent(t *testing.T) {
	s := newTestStore(t)
	p := parentRef{"/organizations", "o1"}
	_, err := s.insert("/organizations/o1/invitations", "id", Object{"id": "i"}, both, false, p, nil, nil)
	assert.ErrorIs(t, err, errNotFound)
	assert.Empty(t, s.list("/organizations/o1/invitations"))

	_, err = s.create("/organizations", "id", Object{"id": "o1"}, both)
	require.NoError(t, err)
	_, err = s.insert("/organizations/o1/invitations", "id", Object{"id": "i"}, both, false, p, nil, nil)
	require.NoError(t, err)
}

func TestCreateStampsAreEqual(t *testing.T) {
	s := newTestStore(t)
	got, err := s.create("/c", "id", Object{"id": "1"}, both)
	require.NoError(t, err)
	assert.Equal(t, got["created_at"], got["updated_at"])
}

func TestRemoveCascadeKeepsPrefixSibling(t *testing.T) {
	s := newTestStore(t)
	for _, o := range []string{"o1", "o10"} {
		_, err := s.create("/organizations", "id", Object{"id": o}, both)
		require.NoError(t, err)
		_, err = s.create("/organizations/"+o+"/invitations", "id", Object{"id": "i"}, both)
		require.NoError(t, err)
	}
	assert.True(t, s.remove("/organizations", "o1"))
	assert.Len(t, s.list("/organizations/o10/invitations"), 1)
}

func TestSettingsWriteUnderMissingParent(t *testing.T) {
	s := newTestStore(t)
	p := parentRef{"/organizations", "o1"}
	_, err := s.mergeSettings("/organizations/o1/cfg", nil, Object{"a": 1}, p, writeSchemas{})
	assert.ErrorIs(t, err, errNotFound)
	_, err = s.replaceSettings("/organizations/o1/cfg", Object{"a": 1}, p)
	assert.ErrorIs(t, err, errNotFound)
	assert.Empty(t, s.settings)

	_, err = s.create("/organizations", "id", Object{"id": "o1"}, both)
	require.NoError(t, err)
	got, err := s.mergeSettings("/organizations/o1/cfg", nil, Object{"a": 1}, p, writeSchemas{})
	require.NoError(t, err)
	assert.Equal(t, Object{"a": 1}, got)
	got, err = s.replaceSettings("/organizations/o1/cfg", Object{"b": 2}, p)
	require.NoError(t, err)
	assert.Equal(t, Object{"b": 2}, got)
}

func TestRemoveCascadeKeepsLiteralSiblingRoute(t *testing.T) {
	s := newTestStore(t)
	for _, c := range [][2]string{{"/flows", "vault"}, {"/flows/vault/connections", "c1"}} {
		_, err := s.create(c[0], "id", Object{"id": c[1]}, both)
		require.NoError(t, err)
	}
	assert.True(t, s.remove("/flows", "vault"))
	_, ok := s.get("/flows", "vault")
	assert.False(t, ok)
	_, ok = s.get("/flows/vault/connections", "c1")
	assert.True(t, ok, "the vault connections collection is a separate route")
}

func TestOnUserDelete(t *testing.T) {
	h := newHarness(t)
	var got []string
	h.s.OnUserDelete(func(id string, _ uint64) {
		got = append(got, id)
		assert.True(t, h.s.mu.TryLock(), "called under the lock") // Unlocks below.
		h.s.mu.Unlock()
	})
	h.mkUser("auth0|x")
	h.mkRole("r")
	code, _, _ := h.do("DELETE", "/api/v2/users/auth0%7Cx", "", "")
	require.Equal(t, 204, code)
	code, _, _ = h.do("DELETE", "/api/v2/users/auth0%7Cx", "", "")
	require.Equal(t, 404, code)
	assert.Equal(t, []string{"auth0|x"}, got)
}

// TestSecretCommitsWithTheWrite checks the password is set only by a write
// that succeeds, inside the same locked operation.
func TestSecretCommitsWithTheWrite(t *testing.T) {
	s := newTestStore(t)
	rules := []uniqueRule{{keys: []string{"email"}, msg: "dup", code: "dup"}}
	pw := func(v string) *string { return &v }

	_, err := s.insert("/users", "user_id", Object{"user_id": "a", "email": "a@x"}, both, false, parentRef{}, rules, pw("old"))
	require.NoError(t, err)
	_, err = s.insert("/users", "user_id", Object{"user_id": "b", "email": "b@x"}, both, false, parentRef{}, rules, nil)
	require.NoError(t, err)

	// A clash on replace, merge or insert leaves the old password alone.
	_, err = s.replace("/users", "a", "user_id", Object{"email": "b@x"}, both, rules, pw("new"))
	require.ErrorIs(t, err, errUnique)
	_, err = s.merge("/users", "a", "user_id", Object{"email": "b@x"}, both, writeSchemas{}, rules, nil, pw("new"))
	require.ErrorIs(t, err, errUnique)
	_, err = s.insert("/users", "user_id", Object{"user_id": "c", "email": "a@x"}, both, false, parentRef{}, rules, pw("new"))
	require.ErrorIs(t, err, errUnique)
	// A 404 sets nothing, even for an id that never existed.
	_, err = s.merge("/users", "ghost", "user_id", Object{}, both, writeSchemas{}, rules, nil, pw("new"))
	require.ErrorIs(t, err, errNotFound)
	_, err = s.replace("/users", "ghost", "user_id", Object{}, both, rules, pw("new"))
	require.ErrorIs(t, err, errNotFound)
	got, ok := s.password("a")
	assert.True(t, ok)
	assert.Equal(t, "old", got)
	_, ok = s.password("ghost")
	assert.False(t, ok)
	_, ok = s.password("c")
	assert.False(t, ok)

	// A successful write replaces it.
	_, err = s.replace("/users", "a", "user_id", Object{"email": "a2@x"}, both, rules, pw("new"))
	require.NoError(t, err)
	got, _ = s.password("a")
	assert.Equal(t, "new", got)

	// Delete then re-create leaves no secret behind.
	require.True(t, s.remove("/users", "a"))
	_, err = s.insert("/users", "user_id", Object{"user_id": "a", "email": "a@x"}, both, false, parentRef{}, rules, nil)
	require.NoError(t, err)
	_, ok = s.password("a")
	assert.False(t, ok)
}

// TestUserGeneration checks a stored user has a generation, a recreate gets
// a new one, the callbacks get the removed one, and Clear and Load never hand
// an old one out again.
func TestUserGeneration(t *testing.T) {
	h := newHarness(t)
	var removed []uint64
	h.s.OnUserDelete(func(_ string, gen uint64) { removed = append(removed, gen) })
	_, ok := h.s.UserGeneration("auth0|x")
	assert.False(t, ok, "never stored")
	seen := map[uint64]bool{}
	fresh := func(why string) uint64 {
		t.Helper()
		g, ok := h.s.UserGeneration("auth0|x")
		require.True(t, ok, why)
		assert.NotZero(t, g, why)
		assert.False(t, seen[g], why+": a generation handed out twice")
		seen[g] = true
		return g
	}
	h.mkUser("auth0|x")
	first := fresh("created")
	code, _, _ := h.do("PATCH", "/api/v2/users/auth0%7Cx", "", `{"name":"n"}`)
	require.Equal(t, 200, code)
	g, _ := h.s.UserGeneration("auth0|x")
	assert.Equal(t, first, g, "an update keeps it")
	code, _, _ = h.do("DELETE", "/api/v2/users/auth0%7Cx", "", "")
	require.Equal(t, 204, code)
	assert.Equal(t, []uint64{first}, removed)
	_, ok = h.s.UserGeneration("auth0|x")
	assert.False(t, ok, "deleted")
	h.mkUser("auth0|x")
	fresh("created again")
	h.s.Clear()
	_, ok = h.s.UserGeneration("auth0|x")
	assert.False(t, ok, "cleared")
	h.mkUser("auth0|x")
	fresh("created after Clear")
	data := map[string]json.RawMessage{}
	for k, v := range h.s.Export() {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		data[k] = b
	}
	require.NoError(t, h.s.Load(data))
	fresh("loaded")
}

// TestConnectionStrategies checks the snapshot map matches userProvider's scan:
// the first connection of a name with a strategy wins, an empty one is skipped.
func TestConnectionStrategies(t *testing.T) {
	conns := []Object{
		{"name": "a", "strategy": ""},
		{"name": "a", "strategy": "google-oauth2"},
		{"name": "a", "strategy": "github"},
		{"name": "b"},
	}
	s := newTestStore(t)
	for _, c := range conns {
		_, err := s.create("/connections", "id", Object{"id": fmt.Sprint("con_", len(s.list("/connections"))), "name": c["name"], "strategy": c["strategy"]}, both)
		require.NoError(t, err)
	}
	m := connectionStrategies(conns)
	for _, name := range []string{"a", "b", "missing"} {
		assert.Equal(t, userProvider(name, createCtx{store: s}), userProvider(name, createCtx{strategies: m}), name)
	}
}
