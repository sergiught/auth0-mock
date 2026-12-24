package mgmtstore

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mkUser(t *testing.T, s *Store, body string, password *string) {
	t.Helper()
	var o Object
	require.NoError(t, json.Unmarshal([]byte(body), &o))
	_, err := s.insert("/users", "user_id", o, both, false, parentRef{}, nil, password)
	require.NoError(t, err)
}

func TestFindLoginUser(t *testing.T) {
	const conn = "Username-Password-Authentication"
	s := newTestStore(t)
	pw := "secret"
	mkUser(t, s, `{"user_id":"auth0|a","connection":"`+conn+`","email":"Ann@Example.com","username":"annie","name":"Ann","blocked":true}`, nil)
	mkUser(t, s, `{"user_id":"auth0|b","connection":"`+conn+`","email":"b@example.com","username":"ann@example.com"}`, &pw)
	mkUser(t, s, `{"user_id":"auth0|c","connection":"other","email":"c@example.com"}`, nil)

	u, ok := s.FindLoginUser(conn, "  ann@EXAMPLE.com ")
	require.True(t, ok)
	assert.Equal(t, "auth0|a", u.UserID, "email wins over username")
	assert.True(t, u.Blocked)
	assert.False(t, u.HasPassword)
	assert.Equal(t, "Ann", u.Profile["name"])
	assert.Equal(t, "Ann@Example.com", u.Profile["email"])
	assert.NotContains(t, u.Profile, "picture_x")

	u, ok = s.FindLoginUser(conn, "ANNIE")
	require.True(t, ok)
	assert.Equal(t, "auth0|a", u.UserID)

	u, ok = s.FindLoginUser(conn, "b@example.com")
	require.True(t, ok)
	assert.True(t, u.HasPassword)
	assert.NotContains(t, u.Profile, "password")

	_, ok = s.FindLoginUser(conn, "c@example.com")
	assert.False(t, ok, "another connection")
	u, ok = s.FindLoginUser("other", "c@example.com")
	require.True(t, ok)
	assert.Equal(t, "auth0|c", u.UserID)
	_, ok = s.FindLoginUser(conn, "")
	assert.False(t, ok)

	var nilStore *Store
	_, ok = nilStore.FindLoginUser(conn, "ann@example.com")
	assert.False(t, ok)
}

func TestCheckPassword(t *testing.T) {
	s := newTestStore(t)
	pw := "secret"
	mkUser(t, s, `{"user_id":"auth0|a","connection":"c"}`, &pw)
	mkUser(t, s, `{"user_id":"auth0|b","connection":"c"}`, nil)
	assert.True(t, s.CheckPassword("auth0|a", "secret"))
	assert.False(t, s.CheckPassword("auth0|a", "Secret"))
	assert.False(t, s.CheckPassword("auth0|b", ""), "absent password")
	assert.False(t, s.CheckPassword("auth0|zz", "secret"))
	var nilStore *Store
	assert.False(t, nilStore.CheckPassword("auth0|a", "secret"))
}

func TestRecordLogin(t *testing.T) {
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"c","logins_count":0}`, nil)
	s.RecordLogin("auth0|a", s.gens["auth0|a"], "203.0.113.9")
	later := fixedNow().Add(time.Hour)
	s.now = func() time.Time { return later }
	s.RecordLogin("auth0|a", s.gens["auth0|a"], "")
	o, ok := s.get("/users", "auth0|a")
	require.True(t, ok)
	assert.Equal(t, json.Number("2"), o["logins_count"])
	assert.Equal(t, later.UTC().Format(timeFormat), o["last_login"])
	assert.Equal(t, "203.0.113.9", o["last_ip"], "an empty ip keeps the last one")
	s.RecordLogin("auth0|a", s.gens["auth0|a"]+1, "9.9.9.9")
	o, _ = s.get("/users", "auth0|a")
	assert.Equal(t, json.Number("2"), o["logins_count"], "a login of another generation is not counted")
	assert.Equal(t, "203.0.113.9", o["last_ip"])
	s.RecordLogin("auth0|nobody", 1, "1.1.1.1")
	var nilStore *Store
	nilStore.RecordLogin("auth0|a", 1, "1.1.1.1")
}

func TestSetPassword(t *testing.T) {
	s := newTestStore(t)
	old := "secret"
	mkUser(t, s, `{"user_id":"auth0|a","connection":"c","email":"a@example.com","email_verified":false}`, &old)
	mkUser(t, s, `{"user_id":"auth0|b","connection":"c","email":"b@example.com"}`, nil)
	later := fixedNow().Add(time.Hour)
	s.now = func() time.Time { return later }
	gen := s.gens["auth0|a"]

	before, ok := s.get("/users", "auth0|a")
	require.True(t, ok)
	assert.False(t, s.SetPassword("auth0|a", gen+1, "other", true), "another generation")
	assert.False(t, s.SetPassword("auth0|nobody", gen, "other", true))
	var nilStore *Store
	assert.False(t, nilStore.SetPassword("auth0|a", gen, "other", true))
	o, _ := s.get("/users", "auth0|a")
	assert.Equal(t, before, o)
	assert.True(t, s.CheckPassword("auth0|a", "secret"))

	require.True(t, s.SetPassword("auth0|a", gen, "new", false))
	assert.False(t, s.CheckPassword("auth0|a", "secret"))
	assert.True(t, s.CheckPassword("auth0|a", "new"))
	o, _ = s.get("/users", "auth0|a")
	assert.Equal(t, later.UTC().Format(timeFormat), o["updated_at"])
	assert.Equal(t, false, o["email_verified"])
	assert.Equal(t, gen, s.gens["auth0|a"])

	require.True(t, s.SetPassword("auth0|a", gen, "new", true))
	o, _ = s.get("/users", "auth0|a")
	assert.Equal(t, true, o["email_verified"])

	require.True(t, s.SetPassword("auth0|b", s.gens["auth0|b"], "first", false))
	assert.True(t, s.CheckPassword("auth0|b", "first"))
	u, ok := s.LoginUserByID("auth0|b")
	require.True(t, ok)
	assert.True(t, u.HasPassword)
}

func TestEffectivePermissionsNilStore(t *testing.T) {
	var nilStore *Store
	assert.Empty(t, nilStore.EffectivePermissions("auth0|a", "", ""))
}

func TestStillActive(t *testing.T) {
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"c"}`, nil)
	mkUser(t, s, `{"user_id":"auth0|b","connection":"c","blocked":true}`, nil)
	exists, blocked := s.StillActive("auth0|a")
	assert.True(t, exists)
	assert.False(t, blocked)
	exists, blocked = s.StillActive("auth0|b")
	assert.True(t, exists)
	assert.True(t, blocked)
	exists, blocked = s.StillActive("auth0|none")
	assert.False(t, exists)
	assert.False(t, blocked)
	var nilStore *Store
	exists, _ = nilStore.StillActive("auth0|a")
	assert.False(t, exists)
}

func TestSignupUser(t *testing.T) {
	const conn = "Username-Password-Authentication"
	s := newTestStore(t)
	id, err := s.SignupUser(map[string]any{"connection": conn, "email": "a@x.io", "password": "P4ss!", "username": "ann"})
	require.NoError(t, err)
	assert.Regexp(t, `^auth0\|[0-9a-f]{24}$`, id)
	u, ok := s.FindLoginUser(conn, "A@x.io")
	require.True(t, ok)
	assert.Equal(t, id, u.UserID)
	assert.True(t, s.CheckPassword(id, "P4ss!"))

	_, err = s.SignupUser(map[string]any{"connection": conn, "email": "a@x.io", "password": "x"})
	assert.ErrorIs(t, err, ErrUserExists)
	_, err = s.SignupUser(map[string]any{"connection": conn, "email": "b@x.io", "username": "ann", "password": "x"})
	assert.ErrorIs(t, err, ErrUserExists)

	var nilStore *Store
	_, err = nilStore.SignupUser(map[string]any{"connection": conn})
	assert.Error(t, err)
}

func TestSignupUserLimit(t *testing.T) {
	s := newTestStore(t)
	s.max = 1
	_, err := s.SignupUser(map[string]any{"connection": "c", "email": "a@x.io", "password": "x"})
	require.NoError(t, err)
	_, err = s.SignupUser(map[string]any{"connection": "c", "email": "b@x.io", "password": "x"})
	assert.True(t, IsLimit(err))
	assert.False(t, IsLimit(ErrUserExists))
}

func TestOwnsConnection(t *testing.T) {
	s := newTestStore(t)
	assert.False(t, s.OwnsConnection("db"))
	_, err := s.create("/connections", "id", Object{"name": "db", "strategy": "auth0"}, stamp{})
	require.NoError(t, err)
	assert.True(t, s.OwnsConnection("db"))
	assert.False(t, s.OwnsConnection("other"))
	var nilStore *Store
	assert.False(t, nilStore.OwnsConnection("db"))
}

func TestOrganizationAndIsMember(t *testing.T) {
	h := newHarness(t)
	o := h.mkOrg("acme")
	u := h.mkUser("auth0|m")
	h.mkUser("auth0|n")
	code, _, raw := h.do("POST", "/api/v2/organizations/"+o+"/members", "", `{"members":["`+u+`"]}`)
	require.Equal(t, 204, code, string(raw))

	id, name, ok := h.s.Organization(o)
	assert.True(t, ok)
	assert.Equal(t, [2]string{o, "acme"}, [2]string{id, name})
	id, name, ok = h.s.Organization(" ACME ")
	assert.True(t, ok)
	assert.Equal(t, [2]string{o, "acme"}, [2]string{id, name})
	_, _, ok = h.s.Organization("org_missing")
	assert.False(t, ok)
	_, _, ok = h.s.Organization("other")
	assert.False(t, ok)
	_, _, ok = h.s.Organization("")
	assert.False(t, ok)

	assert.True(t, h.s.IsMember(o, u))
	assert.False(t, h.s.IsMember(o, "auth0|n"))
	var nilStore *Store
	_, _, ok = nilStore.Organization(o)
	assert.False(t, ok)
	assert.False(t, nilStore.IsMember(o, u))
}

func TestLoginTombstone(t *testing.T) {
	const conn = "Username-Password-Authentication"
	s := newTestStore(t)
	pw := "secret"
	mkUser(t, s, `{"user_id":"auth0|a","connection":"`+conn+`","email":"Alice@Example.com","username":"ALICE"}`, &pw)
	require.True(t, s.remove("/users", "auth0|a"))

	for _, name := range []string{" alice@example.com ", "alice"} {
		u, found, ok := s.AuthenticateLogin(conn, name, pw)
		assert.True(t, found, name)
		assert.False(t, ok, name)
		assert.Equal(t, LoginUser{}, u, name)
	}

	mkUser(t, s, `{"user_id":"auth0|b","connection":"`+conn+`","email":"alice@example.com"}`, nil)
	u, found, ok := s.AuthenticateLogin(conn, "alice@example.com", "anything")
	assert.True(t, found)
	assert.True(t, ok)
	assert.Equal(t, "auth0|b", u.UserID)
	_, found, _ = s.AuthenticateLogin(conn, "alice", "x")
	assert.True(t, found, "the username stays refused until it is stored again")
	mkUser(t, s, `{"user_id":"auth0|c","connection":"`+conn+`","username":"alice"}`, nil)
	u, found, ok = s.AuthenticateLogin(conn, "alice", "x")
	assert.True(t, found)
	assert.True(t, ok)
	assert.Equal(t, "auth0|c", u.UserID)
}

func TestLoginTombstonePerConnection(t *testing.T) {
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"A","email":"x@e.com"}`, nil)
	require.True(t, s.remove("/users", "auth0|a"))
	mkUser(t, s, `{"user_id":"auth0|b","connection":"B","email":"x@e.com"}`, nil)

	_, found, ok := s.AuthenticateLogin("A", "x@e.com", "p")
	assert.True(t, found)
	assert.False(t, ok)
	u, found, ok := s.AuthenticateLogin("B", "x@e.com", "p")
	assert.True(t, found)
	assert.True(t, ok)
	assert.Equal(t, "auth0|b", u.UserID)
}

func TestLoginTombstoneLosesToLiveUser(t *testing.T) {
	const conn = "A"
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|1","connection":"A","email":"x@e.com"}`, nil)
	pw := "pw2"
	mkUser(t, s, `{"user_id":"auth0|2","connection":"A","email":"y@e.com"}`, &pw)
	require.True(t, s.remove("/users", "auth0|1"))
	_, err := s.merge("/users", "auth0|2", "user_id", Object{"email": "x@e.com"}, both, writeSchemas{}, nil, nil, nil)
	require.NoError(t, err)

	u, found, ok := s.AuthenticateLogin(conn, "x@e.com", pw)
	assert.True(t, found)
	assert.True(t, ok)
	assert.Equal(t, "auth0|2", u.UserID)
}

func TestLoginNeverStoredNotFound(t *testing.T) {
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"A","email":"a@e.com"}`, nil)
	require.True(t, s.remove("/users", "auth0|a"))
	_, found, _ := s.AuthenticateLogin("A", "never@e.com", "p")
	assert.False(t, found)
	_, found, _ = s.AuthenticateLogin("other", "a@e.com", "p")
	assert.False(t, found)
}

func TestLoginTombstoneFoldsLikeLookup(t *testing.T) {
	const conn = "A"
	s := newTestStore(t)
	mkUser(t, s, `{"user_id":"auth0|a","connection":"A","email":"sally@e.com","username":"sally"}`, nil)
	require.True(t, s.remove("/users", "auth0|a"))
	// U+017F (long s) folds to s under strings.EqualFold, not under ToLower.
	for _, name := range []string{"ſally", " SALLY ", "ſally@e.com"} {
		_, found, ok := s.AuthenticateLogin(conn, name, "anything")
		assert.True(t, found, name)
		assert.False(t, ok, name)
	}
	// A user stored again under a folding name clears the tombstone.
	mkUser(t, s, `{"user_id":"auth0|b","connection":"A","username":"ſally"}`, nil)
	u, found, ok := s.AuthenticateLogin(conn, "sally", "")
	assert.True(t, found)
	assert.True(t, ok)
	assert.Equal(t, "auth0|b", u.UserID)
	s.remove("/users", "auth0|b")
	_, found, _ = s.AuthenticateLogin(conn, "sally@e.com", "")
	assert.True(t, found, "email tombstone stays")
	mkUser(t, s, `{"user_id":"auth0|c","connection":"A","email":"SALLY@e.com"}`, nil)
	_, found, ok = s.AuthenticateLogin(conn, "sally@e.com", "")
	assert.True(t, found)
	assert.True(t, ok)
}

func TestLoginTombstoneClearedByUpdate(t *testing.T) {
	const conn = "A"
	setup := func(t *testing.T) *Store {
		t.Helper()
		s := newTestStore(t)
		mkUser(t, s, `{"user_id":"auth0|a","connection":"A","email":"alice@e.com"}`, nil)
		mkUser(t, s, `{"user_id":"auth0|b","connection":"A","email":"bob@e.com"}`, nil)
		require.True(t, s.remove("/users", "auth0|a"))
		_, found, ok := s.AuthenticateLogin(conn, "alice@e.com", "")
		require.True(t, found)
		require.False(t, ok)
		return s
	}
	patch := func(s *Store, email string) {
		_, err := s.merge("/users", "auth0|b", "user_id", Object{"email": email}, both, writeSchemas{}, nil, nil, nil)
		require.NoError(t, err)
	}
	t.Run("merge", func(t *testing.T) {
		s := setup(t)
		patch(s, "alice@e.com")
		u, found, _ := s.AuthenticateLogin(conn, "alice@e.com", "")
		require.True(t, found)
		assert.Equal(t, "auth0|b", u.UserID)
		patch(s, "bob@e.com")
		_, found, _ = s.AuthenticateLogin(conn, "alice@e.com", "")
		assert.False(t, found, "never stored, not refused")
	})
	t.Run("replace", func(t *testing.T) {
		s := setup(t)
		_, err := s.replace("/users", "auth0|b", "user_id", Object{"connection": "A", "email": "alice@e.com"}, both, nil, nil)
		require.NoError(t, err)
		_, err = s.replace("/users", "auth0|b", "user_id", Object{"connection": "A", "email": "bob@e.com"}, both, nil, nil)
		require.NoError(t, err)
		_, found, _ := s.AuthenticateLogin(conn, "alice@e.com", "")
		assert.False(t, found, "never stored, not refused")
	})
}

func TestConnectionByID(t *testing.T) {
	s := newTestStore(t)
	_, err := s.create("/connections", "id", Object{"id": "con_1", "name": "google", "strategy": "google-oauth2"}, stamp{})
	require.NoError(t, err)
	_, err = s.create("/connections", "id", Object{"id": "con_2", "name": "db"}, stamp{})
	require.NoError(t, err)

	name, strategy, ok := s.ConnectionByID("con_1")
	assert.True(t, ok)
	assert.Equal(t, [2]string{"google", "google-oauth2"}, [2]string{name, strategy})
	name, strategy, ok = s.ConnectionByID("con_2")
	assert.True(t, ok)
	assert.Equal(t, [2]string{"db", "auth0"}, [2]string{name, strategy})
	_, _, ok = s.ConnectionByID("con_3")
	assert.False(t, ok)
	var nilStore *Store
	_, _, ok = nilStore.ConnectionByID("con_1")
	assert.False(t, ok)
}
