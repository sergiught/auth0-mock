package mgmtstore

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientSecretOK(t *testing.T) {
	newStore := func(t *testing.T, clients ...Object) *Store {
		t.Helper()
		s := newTestStore(t)
		for _, c := range clients {
			_, err := s.create("/clients", "client_id", c, both)
			require.NoError(t, err)
		}
		return s
	}
	tests := []struct {
		name   string
		store  func(t *testing.T) *Store
		id     string
		secret string
		want   bool
	}{
		{"nil store", func(*testing.T) *Store { return nil }, "any", "", true},
		{"never stored", func(t *testing.T) *Store { return newStore(t) }, "demo", "x", true},
		{"other id stored", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
		}, "demo", "x", true},
		{"right secret", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
		}, "c1", "s3", true},
		{"wrong secret", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
		}, "c1", "nope", false},
		{"missing secret", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
		}, "c1", "", false},
		{"auth method none", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "s3", "token_endpoint_auth_method": "none"})
		}, "c1", "", true},
		{"empty stored secret", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": ""})
		}, "c1", "anything", false},
		{"empty stored secret, no secret sent", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": ""})
		}, "c1", "", false},
		{"missing stored secret", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1"})
		}, "c1", "", false},
		{"empty stored secret, auth method none", func(t *testing.T) *Store {
			return newStore(t, Object{"client_id": "c1", "client_secret": "", "token_endpoint_auth_method": "none"})
		}, "c1", "", true},
		{"deleted client", func(t *testing.T) *Store {
			s := newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
			require.True(t, s.remove("/clients", "c1"))
			return s
		}, "c1", "s3", false},
		{"deleted then recreated", func(t *testing.T) *Store {
			s := newStore(t, Object{"client_id": "c1", "client_secret": "s3"})
			require.True(t, s.remove("/clients", "c1"))
			_, err := s.create("/clients", "client_id", Object{"client_id": "c1", "client_secret": "s4"}, both)
			require.NoError(t, err)
			return s
		}, "c1", "s4", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.store(t).ClientSecretOK(tt.id, tt.secret))
		})
	}
}

func TestTombstonesClearedOnReset(t *testing.T) {
	deleted := func(t *testing.T) *Store {
		t.Helper()
		s := newTestStore(t)
		_, err := s.create("/clients", "client_id", Object{"client_id": "c1", "client_secret": "s3"}, both)
		require.NoError(t, err)
		require.True(t, s.remove("/clients", "c1"))
		require.False(t, s.ClientSecretOK("c1", ""))
		mkUser(t, s, `{"user_id":"auth0|a","connection":"A","email":"a@e.com"}`, nil)
		require.True(t, s.remove("/users", "auth0|a"))
		_, found, _ := s.AuthenticateLogin("A", "a@e.com", "")
		require.True(t, found)
		return s
	}
	resets := map[string]func(*Store){
		"Clear": func(s *Store) { s.Clear() },
		"Load":  func(s *Store) { require.NoError(t, s.Load(map[string]json.RawMessage{})) },
	}
	for name, reset := range resets {
		t.Run(name, func(t *testing.T) {
			s := deleted(t)
			reset(s)
			assert.True(t, s.ClientSecretOK("c1", ""))
			_, found, _ := s.AuthenticateLogin("A", "a@e.com", "")
			assert.False(t, found)
		})
	}
}
