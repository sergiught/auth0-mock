package claims

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore_MergeOrder(t *testing.T) {
	t.Parallel()
	s := NewStore()
	s.Set(map[string]any{"a": "global", "b": "global"})
	s.SetIDToken(map[string]any{"a": "id", "b": "id"})
	s.SetUser("auth0|1", UserClaims{IDToken: map[string]any{"b": "user id"}, AccessToken: map[string]any{"b": "user access"}})

	access := map[string]any{"a": "own", "c": "own"}
	s.MergeAccessToken(access, User{Subject: "auth0|1"})
	assert.Equal(t, map[string]any{"a": "global", "b": "user access", "c": "own"}, access)

	id := map[string]any{"a": "own", "c": "own"}
	s.MergeIDToken(id, User{Subject: "auth0|1"})
	assert.Equal(t, map[string]any{"a": "id", "b": "user id", "c": "own"}, id)

	other := map[string]any{}
	s.MergeIDToken(other, User{Subject: "auth0|2", Logins: []string{"x@example.com"}})
	assert.Equal(t, map[string]any{"a": "id", "b": "id"}, other)
}

func TestStore_UserLookup(t *testing.T) {
	t.Parallel()
	s := NewStore()
	for _, user := range []string{"auth0|1", "jane@example.com", "+15551234567", " Bob@example.com ", ""} {
		s.SetUser(user, UserClaims{IDToken: map[string]any{"who": user}})
	}

	tests := []struct {
		name string
		user User
		want any
	}{
		{"subject wins", User{Subject: "auth0|1", Logins: []string{"jane@example.com"}}, "auth0|1"},
		{"subject is exact", User{Subject: "AUTH0|1"}, nil},
		{"login ignores case and space", User{Subject: "x", Logins: []string{" Jane@Example.COM "}}, "jane@example.com"},
		{"stored name ignores case and space", User{Subject: "x", Logins: []string{"bob@example.com"}}, " Bob@example.com "},
		{"second login", User{Subject: "x", Logins: []string{"nobody@example.com", "+15551234567"}}, "+15551234567"},
		{"zero value", User{}, nil},
		{"empty login", User{Subject: "", Logins: []string{""}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dst := map[string]any{}
			s.MergeIDToken(dst, tt.user)
			assert.Equal(t, tt.want, dst["who"])
		})
	}
}

func TestStore_UserLookup_FirstInSortedOrder(t *testing.T) {
	t.Parallel()
	s := NewStore()
	s.SetUser("jane@example.com", UserClaims{IDToken: map[string]any{"who": "lower"}})
	s.SetUser("Jane@example.com", UserClaims{IDToken: map[string]any{"who": "upper"}})

	dst := map[string]any{}
	s.MergeIDToken(dst, User{Logins: []string{"JANE@EXAMPLE.COM"}})
	assert.Equal(t, "upper", dst["who"])
}

func TestStore_Users_CopiesAndReset(t *testing.T) {
	t.Parallel()
	s := NewStore()
	assert.NotNil(t, s.IDToken())
	s.Set(map[string]any{"role": "admin"})

	idToken := map[string]any{"role": "admin"}
	s.SetIDToken(idToken)
	in := UserClaims{IDToken: map[string]any{"role": "admin"}, AccessToken: map[string]any{"role": "admin"}}
	s.SetUser("a", in)
	want := UserClaims{IDToken: map[string]any{"role": "admin"}, AccessToken: map[string]any{"role": "admin"}}

	idToken["role"] = "mutated"
	in.IDToken["role"] = "mutated"
	in.AccessToken["role"] = "mutated"
	got, ok := s.GetUser("a")
	require.True(t, ok)
	got.IDToken["role"] = "mutated"
	got.AccessToken["role"] = "mutated"
	listed := s.Users()["a"]
	listed.IDToken["role"] = "mutated"
	listed.AccessToken["role"] = "mutated"
	s.IDToken()["role"] = "mutated"

	got, _ = s.GetUser("a")
	assert.Equal(t, want, got)
	assert.Equal(t, map[string]any{"role": "admin"}, s.IDToken())

	s.Clear()
	assert.Empty(t, s.Get())
	assert.NotEmpty(t, s.IDToken())
	assert.Len(t, s.Users(), 1)

	s.ClearIDToken()
	assert.Empty(t, s.IDToken())

	assert.True(t, s.DeleteUser("a"))
	assert.False(t, s.DeleteUser("a"))

	s.Set(map[string]any{"role": "admin"})
	s.SetIDToken(map[string]any{"role": "admin"})
	s.SetUser("a", in)
	s.Reset()
	assert.Empty(t, s.Get())
	assert.Empty(t, s.IDToken())
	assert.Empty(t, s.Users())
}
