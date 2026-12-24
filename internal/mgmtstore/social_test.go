package mgmtstore

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/api"
)

func mkConnection(t *testing.T, s *Store, name, strategy string) {
	t.Helper()
	o := Object{"name": name}
	if strategy != "" {
		o["strategy"] = strategy
	}
	_, err := s.insert("/connections", "id", o, both, false, parentRef{}, nil, nil)
	require.NoError(t, err)
}

func TestExternalConnection(t *testing.T) {
	stored := newTestStore(t)
	mkConnection(t, stored, "github-main", "github")
	mkConnection(t, stored, "google-oauth2", "auth0")
	mkConnection(t, stored, "apple", "")
	mkConnection(t, stored, "facebook", "sms")
	mkConnection(t, stored, "line", "email")
	mkConnection(t, stored, "corp", "samlp")
	var nilStore *Store

	for _, tc := range []struct {
		desc     string
		store    *Store
		name     string
		strategy string
	}{
		{"nil store", nilStore, "google-oauth2", "google-oauth2"},
		{"not stored", newTestStore(t), "google-oauth2", "google-oauth2"},
		{"stored", stored, "github-main", "github"},
		{"stored enterprise", stored, "corp", "samlp"},
		{"stored as a database", stored, "google-oauth2", ""},
		{"stored without strategy", stored, "apple", ""},
		{"stored sms", stored, "facebook", ""},
		{"stored email", stored, "line", ""},
		{"sms", nilStore, "sms", ""},
		{"email", nilStore, "email", ""},
		{"auth0", nilStore, "auth0", ""},
		{"database", nilStore, "Username-Password-Authentication", ""},
		{"other case", nilStore, "Google-OAuth2", ""},
		{"other case of a stored name", stored, "GitHub-Main", ""},
		{"empty", nilStore, "", ""},
		{"unknown", stored, "unknown", ""},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			strategy, ok := tc.store.ExternalConnection(tc.name)
			assert.Equal(t, tc.strategy, strategy)
			assert.Equal(t, tc.strategy != "", ok)
		})
	}

	assert.Equal(t, []string{"github-main", "corp"}, stored.ExternalConnections())
	assert.Empty(t, newTestStore(t).ExternalConnections())
	assert.Nil(t, nilStore.ExternalConnections())
}

func TestExternalStrategies(t *testing.T) {
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Enum []any `json:"enum"`
			} `json:"schemas"`
		} `json:"components"`
	}
	require.NoError(t, json.Unmarshal(api.ManagementOpenAPIJSON, &doc))
	var want []string
	for _, v := range doc.Components.Schemas["ConnectionIdentityProviderEnum"].Enum {
		if s, _ := v.(string); !slices.Contains([]string{"auth0", "sms", "email"}, s) {
			want = append(want, s)
		}
	}
	require.NotEmpty(t, want)
	var got, enterprise []string
	for k, social := range externalStrategies {
		got = append(got, k)
		if !social {
			enterprise = append(enterprise, k)
		}
	}
	assert.ElementsMatch(t, want, got)
	assert.ElementsMatch(t, []string{
		"ad", "adfs", "custom", "google-apps", "ip", "office365", "oidc", "okta",
		"pingfederate", "samlp", "sharepoint", "waad",
	}, enterprise)
}

func TestExternalSubject(t *testing.T) {
	for i := range 100 {
		email := fmt.Sprintf("user%d@example.com", i)
		assert.Regexp(t, `^google-oauth2\|[1-9][0-9]{20}$`, ExternalSubject("google-oauth2", "google-oauth2", email))
	}
	ann := ExternalSubject("google-oauth2", "google-oauth2", "ann@example.com")
	assert.Equal(t, "google-oauth2|647569232965858126612", ann, "it must not change between releases")
	assert.Equal(t, ann, ExternalSubject("google-oauth2", "google-oauth2", "  Ann@Example.COM "))
	assert.NotEqual(t, ann, ExternalSubject("google-oauth2", "google-oauth2", "bob@example.com"))
	assert.NotEqual(t,
		ExternalSubject("saml-a", "samlp", "ann@example.com"),
		ExternalSubject("saml-b", "samlp", "ann@example.com"))
}

func TestExternalUser(t *testing.T) {
	const conn = "google-oauth2"
	id := ExternalSubject(conn, conn, "ann@example.com")
	login := func(t *testing.T, s *Store, email string) LoginUser {
		t.Helper()
		u, err := s.ExternalUser(conn, conn, email)
		require.NoError(t, err)
		return u
	}

	t.Run("created once", func(t *testing.T) {
		s := newTestStore(t)
		u := login(t, s, " Ann@Example.com ")
		assert.Equal(t, id, u.UserID)
		assert.Equal(t, []string{"Ann@Example.com"}, u.Logins)
		assert.False(t, u.HasPassword)
		assert.NotZero(t, u.Gen)

		o, ok := s.get("/users", id)
		require.True(t, ok)
		picture, _ := o["picture"].(string)
		assert.True(t, strings.HasPrefix(picture, "https://s.gravatar.com/avatar/"), picture)
		delete(o, "picture")
		assert.Equal(t, Object{
			"user_id":        id,
			"connection":     conn,
			"email":          "Ann@Example.com",
			"email_verified": true,
			"name":           "Ann@Example.com",
			"nickname":       "Ann",
			"blocked":        false,
			"logins_count":   json.Number("0"),
			"created_at":     fixedStamp,
			"updated_at":     fixedStamp,
			"identities": []any{map[string]any{
				"connection": conn,
				"provider":   conn,
				"user_id":    strings.TrimPrefix(id, conn+"|"),
				"isSocial":   true,
			}},
		}, o)

		assert.Equal(t, u, login(t, s, "Ann@Example.com"))
		assert.Equal(t, u, login(t, s, "  ANN@EXAMPLE.COM "))
		assert.Len(t, s.list("/users"), 1)
	})

	t.Run("enterprise, stored connection", func(t *testing.T) {
		s := newTestStore(t)
		mkConnection(t, s, "corp", "samlp")
		u, err := s.ExternalUser("corp", "samlp", "ann@example.com")
		require.NoError(t, err)
		o, ok := s.get("/users", u.UserID)
		require.True(t, ok)
		assert.Equal(t, []any{map[string]any{
			"connection": "corp",
			"provider":   "samlp",
			"user_id":    strings.TrimPrefix(u.UserID, "samlp|"),
			"isSocial":   false,
		}}, o["identities"])
	})

	t.Run("seeded user found by email", func(t *testing.T) {
		s := newTestStore(t)
		mkUser(t, s, `{"user_id":"google-oauth2|seeded","connection":"`+conn+`","email":"Ann@example.com","blocked":true}`, nil)
		u := login(t, s, "ann@example.com")
		assert.Equal(t, "google-oauth2|seeded", u.UserID)
		assert.True(t, u.Blocked)
		assert.Len(t, s.list("/users"), 1)
	})

	t.Run("changed email found by id", func(t *testing.T) {
		s := newTestStore(t)
		login(t, s, "ann@example.com")
		_, err := s.merge("/users", id, "user_id", Object{"email": "new@example.com"}, both, writeSchemas{}, nil, nil, nil)
		require.NoError(t, err)
		u := login(t, s, "ann@example.com")
		assert.Equal(t, id, u.UserID)
		assert.Equal(t, "new@example.com", u.Profile["email"])
		assert.Len(t, s.list("/users"), 1)
	})

	t.Run("username is not an email", func(t *testing.T) {
		s := newTestStore(t)
		mkUser(t, s, `{"user_id":"google-oauth2|other","connection":"`+conn+`","username":"ann@example.com"}`, nil)
		assert.Equal(t, id, login(t, s, "ann@example.com").UserID)
	})

	t.Run("database user stays separate", func(t *testing.T) {
		s := newTestStore(t)
		mkUser(t, s, `{"user_id":"auth0|a","connection":"Username-Password-Authentication","email":"ann@example.com"}`, nil)
		assert.Equal(t, id, login(t, s, "ann@example.com").UserID)
		assert.Len(t, s.list("/users"), 2)
	})

	t.Run("id held by another connection", func(t *testing.T) {
		s := newTestStore(t)
		mkUser(t, s, `{"user_id":"`+id+`","connection":"other","email":"bob@example.com"}`, nil)
		_, err := s.ExternalUser(conn, conn, "ann@example.com")
		require.ErrorIs(t, err, ErrUserExists)
		assert.Len(t, s.list("/users"), 1)
	})

	t.Run("deleted user is created again", func(t *testing.T) {
		s := newTestStore(t)
		first := login(t, s, "ann@example.com")
		require.True(t, s.remove("/users", first.UserID))
		again := login(t, s, "ann@example.com")
		assert.Equal(t, first.UserID, again.UserID)
		assert.Greater(t, again.Gen, first.Gen)
	})

	t.Run("full store", func(t *testing.T) {
		s := newTestStore(t)
		s.max = 1
		login(t, s, "ann@example.com")
		_, err := s.ExternalUser(conn, conn, "bob@example.com")
		require.Error(t, err)
		assert.True(t, IsLimit(err), err)
		assert.Equal(t, id, login(t, s, "ann@example.com").UserID)
	})

	t.Run("nil store", func(t *testing.T) {
		var s *Store
		_, err := s.ExternalUser(conn, conn, "ann@example.com")
		require.Error(t, err)
	})
}

// The user schema lists fewer providers than there are strategies.
func TestExternalUser_EveryStrategy(t *testing.T) {
	s := newTestStore(t)
	for strategy := range externalStrategies {
		u, err := s.ExternalUser(strategy, strategy, "ann@example.com")
		require.NoError(t, err, strategy)
		o, ok := s.get("/users", u.UserID)
		require.True(t, ok)
		ids, _ := o["identities"].([]any)
		require.Len(t, ids, 1)
		assert.Equal(t, strategy, ids[0].(map[string]any)["provider"])
	}
}

func TestExternalUser_Concurrent(t *testing.T) {
	for range 20 {
		s := newTestStore(t)
		start := make(chan struct{})
		ids := make([]string, 20)
		errs := make([]error, 20)
		var wg sync.WaitGroup
		for i := range ids {
			wg.Go(func() {
				<-start
				u, err := s.ExternalUser("google-oauth2", "google-oauth2", "ann@example.com")
				ids[i], errs[i] = u.UserID, err
			})
		}
		close(start)
		wg.Wait()
		for i := range ids {
			require.NoError(t, errs[i])
			assert.Equal(t, ids[0], ids[i])
		}
		assert.Len(t, s.list("/users"), 1)
	}
}

func TestExternalUser_ExportLoads(t *testing.T) {
	reload := func(t *testing.T, h *harness, connection, strategy, id string, s2 *Store) {
		t.Helper()
		want, ok := h.s.get("/users", id)
		require.True(t, ok)
		got, ok := s2.get("/users", id)
		require.True(t, ok)
		delete(want, "connection") // An export leaves it to the identity.
		assert.Equal(t, want, got)
		u, err := s2.ExternalUser(connection, strategy, "ann@example.com")
		require.NoError(t, err)
		assert.Equal(t, id, u.UserID)
		ids, _ := got["identities"].([]any)
		require.Len(t, ids, 1)
		assert.Equal(t, strategy, ids[0].(map[string]any)["provider"])
	}

	t.Run("social login, every strategy", func(t *testing.T) {
		h := newHarness(t)
		ids := map[string]string{}
		for strategy := range externalStrategies {
			u, err := h.s.ExternalUser(strategy, strategy, "ann@example.com")
			require.NoError(t, err, strategy)
			ids[strategy] = u.UserID
		}
		s2 := h.reloadExport()
		for strategy, id := range ids {
			reload(t, h, strategy, strategy, id, s2)
		}
	})

	t.Run("POST /users", func(t *testing.T) {
		h := newHarness(t)
		mkConnection(t, h.s, "team", "slack")
		// Not h.do: it holds the response to a schema that lacks slack.
		op, err := h.v.Resolve("POST", "/api/v2/users")
		require.NoError(t, err)
		body := `{"connection":"team","user_id":"ann","email":"ann@example.com"}`
		w := httptest.NewRecorder()
		h.s.Serve(w, httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(body)), op, []byte(body))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		reload(t, h, "team", "slack", "slack|ann", h.reloadExport())
	})
}

func TestCheckObject_Providers(t *testing.T) {
	load := func(t *testing.T, identities string) error {
		t.Helper()
		return newTestStore(t).Load(map[string]json.RawMessage{
			"users": json.RawMessage(`[{"user_id":"slack|1","connection":"slack","identities":` + identities + `}]`),
		})
	}
	const ok = `{"connection":"slack","provider":"slack","user_id":"1","isSocial":true}`
	require.NoError(t, load(t, `[`+ok+`]`))

	for desc, identities := range map[string]string{
		"not a strategy":        `[{"connection":"c","provider":"nope","user_id":"1","isSocial":true}]`,
		"second not a strategy": `[` + ok + `,{"connection":"c","provider":"nope","user_id":"1","isSocial":true}]`,
		"other fields checked":  `[{"connection":"slack","provider":"slack","user_id":"1","isSocial":"yes"}]`,
		"provider not a string": `[{"connection":"c","provider":["slack"],"user_id":"1","isSocial":true}]`,
		"entry not an object":   `["slack"]`,
		"null entry":            `[null]`,
		"not an array":          `{"provider":"slack"}`,
	} {
		t.Run(desc, func(t *testing.T) {
			assert.ErrorContains(t, load(t, identities), "identities")
		})
	}

	t.Run("object untouched", func(t *testing.T) {
		tg, found := newTestStore(t).engine.lookup("/users")
		require.True(t, found)
		identity := map[string]any{"connection": "slack", "provider": "slack", "user_id": "1", "isSocial": true}
		obj := Object{"connection": "slack", "identities": []any{identity}}
		require.NoError(t, tg.checkObject(obj))
		assert.Equal(t, "slack", identity["provider"])
		assert.Equal(t, []any{identity}, obj["identities"])
	})
}

func TestExternalUser_Patch(t *testing.T) {
	// Not h.do: it holds the response to a schema that lacks some providers.
	patch := func(t *testing.T, h *harness, id, body string) *httptest.ResponseRecorder {
		t.Helper()
		path := "/api/v2/users/" + url.PathEscape(id)
		op, err := h.v.Resolve("PATCH", path)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		h.s.Serve(w, httptest.NewRequest("PATCH", path, strings.NewReader(body)), op, []byte(body))
		return w
	}

	t.Run("every strategy", func(t *testing.T) {
		h := newHarness(t)
		for strategy := range externalStrategies {
			u, err := h.s.ExternalUser(strategy, strategy, "ann@example.com")
			require.NoError(t, err, strategy)
			before, ok := h.s.get("/users", u.UserID)
			require.True(t, ok)

			w := patch(t, h, u.UserID, `{"blocked":true}`)
			require.Equal(t, http.StatusOK, w.Code, "%s: %s", strategy, w.Body.String())
			after, ok := h.s.get("/users", u.UserID)
			require.True(t, ok)
			assert.Equal(t, true, after["blocked"])
			assert.Equal(t, before["identities"], after["identities"])
			var answer Object
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &answer))
			assert.Equal(t, before["identities"], answer["identities"])
		}
	})

	t.Run("still refused", func(t *testing.T) {
		h := newHarness(t)
		u, err := h.s.ExternalUser("slack", "slack", "ann@example.com")
		require.NoError(t, err)
		w := patch(t, h, u.UserID, `{"blocked":"yes"}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "blocked")

		mkUser(t, h.s, `{"user_id":"x|1","connection":"c","identities":[{"connection":"c","provider":"nope","user_id":"1","isSocial":true}]}`, nil)
		w = patch(t, h, "x|1", `{"blocked":true}`)
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "identities")
	})
}
