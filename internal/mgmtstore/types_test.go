package mgmtstore

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMainTypeIDFormats(t *testing.T) {
	h := newHarness(t)
	_, org, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	orgID, _ := org["id"].(string)
	cases := []struct{ path, body, field, re string }{
		{"/api/v2/roles", `{"name":"r"}`, "id", `^rol_[A-Za-z0-9]{16}$`},
		{"/api/v2/organizations", `{"name":"o2"}`, "id", `^org_[A-Za-z0-9]{16}$`},
		{"/api/v2/connections", `{"name":"c","strategy":"auth0"}`, "id", `^con_[A-Za-z0-9]{16}$`},
		{"/api/v2/client-grants", `{"client_id":"c","audience":"a","scope":[]}`, "id", `^cgr_[A-Za-z0-9]{16}$`},
		{"/api/v2/organizations/" + orgID + "/invitations", `{"inviter":{"name":"i"},"invitee":{"email":"a@x.io"},"client_id":"c"}`, "id", `^uinv_[A-Za-z0-9]{16}$`},
		{"/api/v2/resource-servers", `{"identifier":"https://api"}`, "id", `^[0-9a-f]{24}$`},
		{"/api/v2/clients", `{"name":"app"}`, "client_id", `^[A-Za-z0-9]{32}$`},
		{"/api/v2/users", `{"connection":"Username-Password-Authentication","email":"a@x.io","password":"Passw0rd!"}`, "user_id", `^auth0\|[0-9a-f]{24}$`},
	}
	for _, c := range cases {
		code, got, raw := h.do("POST", c.path, "", c.body)
		require.Less(t, code, 300, "%s: %s", c.path, raw)
		id, _ := got[c.field].(string)
		assert.Regexp(t, regexp.MustCompile(c.re), id, c.path)
	}
}

func TestClientSecretGenerated(t *testing.T) {
	h := newHarness(t)
	code, got, raw := h.do("POST", "/api/v2/clients", "", `{"name":"app"}`)
	require.Equal(t, 201, code, string(raw))
	assert.Regexp(t, `^[A-Za-z0-9]{64}$`, got["client_secret"])
}

func TestMainTypeNotFoundWording(t *testing.T) {
	h := newHarness(t)
	cases := []struct{ path, msg, code string }{
		{"/api/v2/users/auth0|nope", "The user does not exist.", "inexistent_user"},
		{"/api/v2/roles/nope", "The role does not exist.", ""},
		{"/api/v2/organizations/nope", "No organization found by that id or name", ""},
		{"/api/v2/connections/nope", "The connection does not exist", "inexistent_connection"},
		{"/api/v2/client-grants/nope", "The grant does not exist.", "inexistent_client_grant"},
		{"/api/v2/organizations/org_x/invitations/nope", "No organization found by that id or name", ""},
		{"/api/v2/clients/nope", "The client does not exist", "inexistent_client"},
		{"/api/v2/resource-servers/nope", "The resource server does not exist", "inexistent_resource_server"},
	}
	for _, c := range cases {
		code, body, _ := h.do("GET", c.path, "", "")
		assert.Equal(t, 404, code, c.path)
		assert.Equal(t, c.msg, body["message"], c.path)
		if c.code == "" {
			assert.NotContains(t, body, "errorCode", c.path)
		} else {
			assert.Equal(t, c.code, body["errorCode"], c.path)
		}
	}
	// Writes on an unknown id answer the same text.
	code, body, _ := h.do("PATCH", "/api/v2/roles/nope", "", `{"name":"x"}`)
	assert.Equal(t, 404, code)
	assert.Equal(t, "The role does not exist.", body["message"])
	code, body, _ = h.do("DELETE", "/api/v2/connections/nope", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "The connection does not exist", body["message"])

	// A missing invitation under an existing org gets the invitation text.
	_, org, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	code, body, _ = h.do("GET", "/api/v2/organizations/"+org["id"].(string)+"/invitations/nope", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "The invitation does not exist.", body["message"])
}

func TestGenericTypesKeepGenericIDs(t *testing.T) {
	h := newHarness(t)
	code, got, _ := h.do("POST", "/api/v2/self-service-profiles", "", `{"name":"p"}`)
	require.Equal(t, 201, code)
	assert.Regexp(t, `^[0-9a-f]{24}$`, got["id"])
	code, body, _ := h.do("GET", "/api/v2/self-service-profiles/nope", "", "")
	assert.Equal(t, 404, code)
	assert.Equal(t, "inexistent_resource", body["errorCode"])
}

func TestSeedFillsMainTypeIDs(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(map[string]json.RawMessage{"roles": []byte(`[{"name":"r"}]`)}))
	exp := h.s.Export()
	items, _ := exp["roles"].([]Object)
	require.Len(t, items, 1)
	assert.Regexp(t, `^rol_[A-Za-z0-9]{16}$`, items[0]["id"])
}

func TestUserDefaults(t *testing.T) {
	h := newHarness(t)
	code, got, raw := h.do("POST", "/api/v2/users", "", `{"connection":"Username-Password-Authentication","email":"Alice.Smith@Example.com","password":"Passw0rd!"}`)
	require.Equal(t, 201, code, string(raw))
	assert.Equal(t, false, got["email_verified"])
	assert.Equal(t, false, got["blocked"])
	assert.EqualValues(t, 0, got["logins_count"])
	assert.Equal(t, "Alice.Smith@Example.com", got["name"])
	assert.Equal(t, "Alice.Smith", got["nickname"])
	sum := md5.Sum([]byte("alice.smith@example.com"))
	assert.True(t, strings.HasPrefix(got["picture"].(string), "https://s.gravatar.com/avatar/"+hex.EncodeToString(sum[:])), got["picture"])
	id := got["user_id"].(string)
	assert.Equal(t, []any{map[string]any{
		"connection": "Username-Password-Authentication", "provider": "auth0",
		"user_id": strings.TrimPrefix(id, "auth0|"), "isSocial": false,
	}}, got["identities"])
	assert.Equal(t, fixedNow().UTC().Format(timeFormat), got["created_at"])
	assert.Equal(t, got["created_at"], got["updated_at"])

	_, got, _ = h.do("POST", "/api/v2/users", "", `{"connection":"Username-Password-Authentication","email":"b@x.io","password":"Passw0rd!","name":"Bob","nickname":"bobby","email_verified":true}`)
	assert.Equal(t, "Bob", got["name"])
	assert.Equal(t, "bobby", got["nickname"])
	assert.Equal(t, true, got["email_verified"])
}

func TestUserIdentityProviderFollowsStoredConnection(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/v2/connections", "", `{"name":"gh","strategy":"github"}`)
	_, got, _ := h.do("POST", "/api/v2/users", "", `{"connection":"gh","email":"a@x.io"}`)
	ids := got["identities"].([]any)
	assert.Equal(t, "github", ids[0].(map[string]any)["provider"])
}

func TestRoleDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/roles", "", `{"name":"r"}`)
	assert.Equal(t, "", got["description"])
}

func TestOrganizationDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	assert.Equal(t, "acme", got["display_name"])
	_, got, _ = h.do("POST", "/api/v2/organizations", "", `{"name":"b","display_name":"B Co"}`)
	assert.Equal(t, "B Co", got["display_name"])
}

func TestClientDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/clients", "", `{"name":"app"}`)
	assert.Equal(t, []any{}, got["callbacks"])
	assert.Equal(t, true, got["is_first_party"])
	assert.Equal(t, "client_secret_post", got["token_endpoint_auth_method"])
	assert.Equal(t, []any{"authorization_code", "implicit", "refresh_token", "client_credentials"}, got["grant_types"])
	assert.NotContains(t, got, "app_type")
}

func TestConnectionDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/connections", "", `{"name":"db","strategy":"auth0"}`)
	assert.Equal(t, []any{"db"}, got["realms"])
	assert.Equal(t, []any{}, got["enabled_clients"])
	assert.Equal(t, map[string]any{}, got["options"])
	assert.Equal(t, false, got["is_domain_connection"])
}

func TestResourceServerDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://api"}`)
	assert.Equal(t, "RS256", got["signing_alg"])
	assert.EqualValues(t, 86400, got["token_lifetime"])
	assert.EqualValues(t, 7200, got["token_lifetime_for_web"])
	assert.Equal(t, []any{}, got["scopes"])
	assert.Equal(t, false, got["allow_offline_access"])
	assert.Equal(t, false, got["skip_consent_for_verifiable_first_party_clients"])
}

func TestClientGrantDefaults(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/client-grants", "", `{"client_id":"c","audience":"a"}`)
	assert.Equal(t, []any{}, got["scope"])
}

func TestInvitationDefaults(t *testing.T) {
	h := newHarness(t)
	_, org, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	orgID := org["id"].(string)
	body := `{"inviter":{"name":"i"},"invitee":{"email":"a@x.io"},"client_id":"c"}`
	code, got, raw := h.do("POST", "/api/v2/organizations/"+orgID+"/invitations", "", body)
	require.Less(t, code, 300, string(raw))
	ticket, _ := got["ticket_id"].(string)
	assert.NotEmpty(t, ticket)
	assert.Equal(t, "http://example.com/login?invitation="+ticket+"&organization="+orgID+"&organization_name=acme", got["invitation_url"])
	assert.Equal(t, fixedNow().UTC().Format(timeFormat), got["created_at"])
	assert.Equal(t, fixedNow().Add(604800*time.Second).UTC().Format(timeFormat), got["expires_at"])

	_, got, _ = h.do("POST", "/api/v2/organizations/"+orgID+"/invitations", "",
		`{"inviter":{"name":"i"},"invitee":{"email":"b@x.io"},"client_id":"c","ttl_sec":60}`)
	assert.Equal(t, fixedNow().Add(time.Minute).UTC().Format(timeFormat), got["expires_at"])
}

func TestMainTypeResponsesMatchSpec(t *testing.T) {
	h := newHarness(t)
	h.do("POST", "/api/v2/connections", "", `{"name":"db","strategy":"auth0"}`)
	_, org, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme"}`)
	orgID := org["id"].(string)
	cases := []struct{ path, body, idField, patch string }{
		{"/api/v2/users", `{"connection":"db","email":"a@x.io","password":"Passw0rd!"}`, "user_id", `{"name":"n"}`},
		{"/api/v2/roles", `{"name":"r"}`, "id", `{"description":"d"}`},
		{"/api/v2/organizations", `{"name":"o2"}`, "id", `{"display_name":"d"}`},
		{"/api/v2/clients", `{"name":"app"}`, "client_id", `{"name":"app2"}`},
		{"/api/v2/connections", `{"name":"c2","strategy":"auth0"}`, "id", `{"enabled_clients":[]}`},
		{"/api/v2/resource-servers", `{"identifier":"https://api"}`, "id", `{"name":"x"}`},
		{"/api/v2/client-grants", `{"client_id":"c","audience":"a"}`, "id", `{"scope":["x"]}`},
		{"/api/v2/organizations/" + orgID + "/invitations", `{"inviter":{"name":"i"},"invitee":{"email":"a@x.io"},"client_id":"c"}`, "id", ""},
	}
	for _, c := range cases {
		// The harness validates every successful response against the spec.
		code, got, raw := h.do("POST", c.path, "", c.body)
		require.Less(t, code, 300, "%s: %s", c.path, raw)
		item := c.path + "/" + url.PathEscape(got[c.idField].(string))
		code, _, raw = h.do("GET", item, "", "")
		require.Equal(t, 200, code, "%s: %s", item, raw)
		code, _, raw = h.do("GET", c.path, "", "")
		require.Equal(t, 200, code, "%s: %s", c.path, raw)
		if c.patch != "" {
			code, _, raw = h.do("PATCH", item, "", c.patch)
			require.Less(t, code, 300, "%s: %s", item, raw)
		}
	}
}

func TestSeedDefaultsAreIdempotent(t *testing.T) {
	e, _ := loadEngine(t)
	s1 := e.NewStore(fixedNow)
	require.NoError(t, s1.Load(raw(t, `{
	  "connections": [{"name":"db","strategy":"auth0"}],
	  "users": [{"email":"a@x.io","connection":"db"}],
	  "roles": [{"name":"r"}],
	  "organizations": [{"id":"org_1","name":"acme"}],
	  "organizations/org_1/invitations": [{"inviter":{"name":"i"},"invitee":{"email":"c@x.io"},"client_id":"c"}],
	  "clients": [{"name":"app"}],
	  "resource-servers": [{"identifier":"https://api"}],
	  "client-grants": [{"client_id":"c","audience":"a"}]
	}`)))
	out1 := s1.Export()
	users := out1["users"].([]Object)
	assert.Equal(t, "a@x.io", users[0]["name"])
	assert.Regexp(t, `^[A-Za-z0-9]{64}$`, out1["clients"].([]Object)[0]["client_secret"])

	b, err := json.Marshal(out1)
	require.NoError(t, err)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(b, &m))
	s2 := e.NewStore(fixedNow)
	require.NoError(t, s2.Load(m))
	b2, err := json.Marshal(s2.Export())
	require.NoError(t, err)
	assert.JSONEq(t, string(b), string(b2))
}

func TestUniqueness(t *testing.T) {
	const userMsg = "The user already exists."
	cases := []struct {
		name, path, a, b, c, patch string
		clashStatus, okStatus      int
		msg, code                  string
	}{
		{"user email", "/api/v2/users",
			`{"connection":"Username-Password-Authentication","email":"a@x.io","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","email":"A@X.io","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","email":"c@x.io","password":"Passw0rd!"}`,
			`{"email":"A@x.io"}`, 409, 201, userMsg, "auth0_idp_error"},
		{"user username", "/api/v2/users",
			`{"connection":"Username-Password-Authentication","username":"alice","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","username":"ALICE","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","username":"carol","password":"Passw0rd!"}`,
			`{"username":"Alice"}`, 409, 201, userMsg, "auth0_idp_error"},
		{"user email padded", "/api/v2/users",
			`{"connection":"Username-Password-Authentication","email":"ann@x.io","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","email":" ANN@x.io ","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","email":"c@x.io","password":"Passw0rd!"}`,
			`{"email":" ann@x.io "}`, 409, 201, userMsg, "auth0_idp_error"},
		{"user username padded", "/api/v2/users",
			`{"connection":"Username-Password-Authentication","username":"ann","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","username":" ann ","password":"Passw0rd!"}`,
			`{"connection":"Username-Password-Authentication","username":"carol","password":"Passw0rd!"}`,
			`{"username":" Ann"}`, 409, 201, userMsg, "auth0_idp_error"},
		{"role name", "/api/v2/roles", `{"name":"admin"}`, `{"name":"Admin"}`, `{"name":"viewer"}`,
			`{"name":"admin"}`, 409, 200, "Role name already exists", ""},
		{"organization name", "/api/v2/organizations", `{"name":"acme"}`, `{"name":"ACME"}`, `{"name":"globex"}`,
			`{"name":"acme"}`, 409, 201, "An organization with this name already exists.", ""},
		{"connection name", "/api/v2/connections", `{"name":"gh","strategy":"github"}`, `{"name":"GH","strategy":"github"}`,
			`{"name":"gl","strategy":"github"}`, `{"name":"gh"}`, 409, 201, "A connection with the same name already exists", ""},
		{"resource server identifier", "/api/v2/resource-servers",
			`{"identifier":"https://api.a"}`, `{"identifier":"https://api.a"}`, `{"identifier":"https://api.c"}`,
			`{"identifier":"https://api.a"}`, 409, 201, "A resource server with the same identifier already exists.", ""},
		{"client grant", "/api/v2/client-grants",
			`{"client_id":"c1","audience":"a1","scope":[]}`, `{"client_id":"c1","audience":"a1","scope":[]}`,
			`{"client_id":"c2","audience":"a1","scope":[]}`, `{"client_id":"c1"}`, 409, 201,
			"A client grant for this client and audience already exists", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			code, _, raw := h.do("POST", tc.path, "", tc.a)
			require.Less(t, code, 300, string(raw))

			code, got, _ := h.do("POST", tc.path, "", tc.b)
			assert.Equal(t, tc.clashStatus, code)
			assert.Equal(t, "Conflict", got["error"])
			assert.Equal(t, tc.msg, got["message"])
			if tc.code != "" {
				assert.Equal(t, tc.code, got["errorCode"])
			}

			code, c, raw := h.do("POST", tc.path, "", tc.c)
			require.Equal(t, tc.okStatus, code, string(raw))
			idKey := "id"
			if _, ok := c["user_id"]; ok {
				idKey = "user_id"
			}
			item := tc.path + "/" + url.PathEscape(c[idKey].(string))

			code, got, _ = h.do("PATCH", item, "", tc.patch)
			assert.Equal(t, 409, code)
			assert.Equal(t, tc.msg, got["message"])

			code, after, _ := h.do("GET", item, "", "")
			assert.Equal(t, 200, code)
			assert.Equal(t, c, after)
		})
	}
}

func TestUniquenessAllowsSameEmailOnDifferentConnections(t *testing.T) {
	h := newHarness(t)
	for _, conn := range []string{"one", "two"} {
		code, _, raw := h.do("POST", "/api/v2/users", "", `{"connection":"`+conn+`","email":"a@x.io","password":"Passw0rd!"}`)
		assert.Equal(t, 201, code, string(raw))
	}
}

func TestUniquenessPatchKeepingOwnValue(t *testing.T) {
	h := newHarness(t)
	_, c, _ := h.do("POST", "/api/v2/roles", "", `{"name":"admin"}`)
	code, _, _ := h.do("PATCH", "/api/v2/roles/"+c["id"].(string), "", `{"name":"admin","description":"d"}`)
	assert.Equal(t, 200, code)
}

func TestSeedRejectsDuplicates(t *testing.T) {
	e, _ := loadEngine(t)
	err := e.NewStore(fixedNow).Load(raw(t, `{"roles": [{"name": "a"}, {"name": "A"}]}`))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "management.roles[1]: Role name already exists")
}

func TestUserPasswordNeverReturned(t *testing.T) {
	h := newHarness(t)
	code, got, raw := h.do("POST", "/api/v2/users", "", `{"connection":"c","email":"a@x.io","password":"Passw0rd!"}`)
	require.Equal(t, 201, code, string(raw))
	assert.NotContains(t, string(raw), "password")
	id, _ := got["user_id"].(string)
	pw, ok := h.s.password(id)
	assert.True(t, ok)
	assert.Equal(t, "Passw0rd!", pw)

	_, _, raw = h.do("GET", "/api/v2/users/"+url.PathEscape(id), "", "")
	assert.NotContains(t, string(raw), "password")
	_, _, raw = h.do("GET", "/api/v2/users", "", "")
	assert.NotContains(t, string(raw), "password")
	assert.NotContains(t, string(mustJSON(t, h.s.Export())), "password")

	code, _, raw = h.do("PATCH", "/api/v2/users/"+url.PathEscape(id), "", `{"password":"N3w!pass"}`)
	require.Equal(t, 200, code, string(raw))
	assert.NotContains(t, string(raw), "password")
	pw, _ = h.s.password(id)
	assert.Equal(t, "N3w!pass", pw)

	// A refused write leaves the stored password alone.
	h.do("POST", "/api/v2/users", "", `{"connection":"c","email":"b@x.io","password":"Other!pass1"}`)
	code, _, _ = h.do("PATCH", "/api/v2/users/"+url.PathEscape(id), "", `{"email":"b@x.io","password":"Clash!pass1"}`)
	require.Equal(t, 409, code)
	pw, _ = h.s.password(id)
	assert.Equal(t, "N3w!pass", pw)

	code, _, _ = h.do("DELETE", "/api/v2/users/"+url.PathEscape(id), "", "")
	require.Equal(t, 204, code)
	_, ok = h.s.password(id)
	assert.False(t, ok)
}

func TestUserPasswordSeedAndClear(t *testing.T) {
	h := newHarness(t)
	require.NoError(t, h.s.Load(map[string]json.RawMessage{"users": []byte(`[{"user_id":"auth0|s1","connection":"c","email":"s@x.io","password":"Seed!pass1"}]`)}))
	pw, ok := h.s.password("auth0|s1")
	assert.True(t, ok)
	assert.Equal(t, "Seed!pass1", pw)
	assert.NotContains(t, string(mustJSON(t, h.s.Export())), "password")
	h.s.Clear()
	_, ok = h.s.password("auth0|s1")
	assert.False(t, ok)
}

func TestUserMetadataMerge(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/users", "", `{"connection":"c","email":"a@x.io","user_metadata":{"a":1,"b":2},"app_metadata":{"a":1,"b":2}}`)
	p := "/api/v2/users/" + url.PathEscape(got["user_id"].(string))
	code, got, raw := h.do("PATCH", p, "", `{"user_metadata":{"b":null,"c":3},"app_metadata":{"b":null,"c":3}}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, map[string]any{"a": float64(1), "c": float64(3)}, got["user_metadata"])
	assert.Equal(t, map[string]any{"a": float64(1), "c": float64(3)}, got["app_metadata"])
	code, got, raw = h.do("PATCH", p, "", `{"user_metadata":null}`)
	require.Equal(t, 200, code, string(raw))
	assert.NotContains(t, got, "user_metadata")
	assert.Contains(t, got, "app_metadata")
}

// Organization metadata merges like a user's: the spec's metadata values
// are nullable, which is how a key is removed.
func TestOrganizationMetadataPatch(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/organizations", "", `{"name":"acme","metadata":{"a":"1","b":"2"}}`)
	code, got, raw := h.do("PATCH", "/api/v2/organizations/"+got["id"].(string), "", `{"metadata":{"b":null,"c":"3"}}`)
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, map[string]any{"a": "1", "c": "3"}, got["metadata"])
}

func TestUserCreateRules(t *testing.T) {
	h := newHarness(t)
	_, got, _ := h.do("POST", "/api/v2/users", "", `{"connection":"c","email":"a@x.io","user_id":"alice"}`)
	assert.Equal(t, "auth0|alice", got["user_id"])
	_, got, _ = h.do("POST", "/api/v2/users", "", `{"connection":"c","email":"b@x.io","user_id":"auth0|bob"}`)
	assert.Equal(t, "auth0|bob", got["user_id"])

	code, got, _ := h.do("POST", "/api/v2/users", "", `{"email":"n@x.io"}`)
	assert.Equal(t, 400, code)
	assert.Equal(t, "Payload validation error: 'Missing required property: connection'.", got["message"])

	h.do("POST", "/api/v2/connections", "", `{"name":"g","strategy":"google-oauth2"}`)
	_, got, _ = h.do("POST", "/api/v2/users", "", `{"connection":"g","email":"g@x.io","user_id":"123"}`)
	assert.Equal(t, "google-oauth2|123", got["user_id"])
	ids := got["identities"].([]any)[0].(map[string]any)
	assert.Equal(t, "google-oauth2", ids["provider"])
	assert.Equal(t, "123", ids["user_id"])
	_, got, _ = h.do("POST", "/api/v2/users", "", `{"connection":"g","email":"h@x.io"}`)
	assert.Regexp(t, `^google-oauth2\|[0-9a-f]{24}$`, got["user_id"])
}

func TestResourceServerAddressedByIdentifier(t *testing.T) {
	h := newHarness(t)
	_, rs, _ := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"urn:api:example","name":"a"}`)
	item := "/api/v2/resource-servers/" + url.PathEscape("urn:api:example")

	code, got, raw := h.do("GET", item, "", "")
	require.Equal(t, 200, code, string(raw))
	assert.Equal(t, rs["id"], got["id"])

	code, got, raw = h.do("PATCH", item, "", `{"name":"b"}`)
	// The spec documents 201 for this PATCH.
	require.Equal(t, 201, code, string(raw))
	assert.Equal(t, "b", got["name"])
	assert.Equal(t, rs["id"], got["id"])

	code, _, raw = h.do("DELETE", item, "", "")
	require.Equal(t, 204, code, string(raw))
	code, _, _ = h.do("GET", "/api/v2/resource-servers/"+rs["id"].(string), "", "")
	assert.Equal(t, 404, code)
}

// doEscaped serves method on rawPath resolving the operation through a
// placeholder id, so an escaped %2F survives into the request's EscapedPath.
func (h *harness) doEscaped(method, rawPath, body string) (int, map[string]any) {
	h.t.Helper()
	op, err := h.v.Resolve(method, "/api/v2/resource-servers/x")
	require.NoError(h.t, err)
	r := httptest.NewRequest(method, rawPath, strings.NewReader(body))
	require.Contains(h.t, r.URL.EscapedPath(), "%2F")
	w := httptest.NewRecorder()
	h.s.Serve(w, r, op, []byte(body))
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

func TestResourceServerAddressedByURLIdentifier(t *testing.T) {
	h := newHarness(t)
	_, rs, _ := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"https://api.example.com","name":"a"}`)
	item := "/api/v2/resource-servers/" + url.PathEscape("https://api.example.com")

	code, got := h.doEscaped("GET", item, "")
	require.Equal(t, 200, code)
	assert.Equal(t, rs["id"], got["id"])

	code, got = h.doEscaped("PATCH", item, `{"name":"b"}`)
	require.Less(t, code, 300)
	assert.Equal(t, "b", got["name"])

	code, _ = h.doEscaped("DELETE", item, "")
	require.Equal(t, 204, code)
	code, _, _ = h.do("GET", "/api/v2/resource-servers/"+rs["id"].(string), "", "")
	assert.Equal(t, 404, code)
}

func TestResourceServerIDWinsOverIdentifier(t *testing.T) {
	h := newHarness(t)
	_, a, _ := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"urn:a"}`)
	aID := a["id"].(string)
	_, b, _ := h.do("POST", "/api/v2/resource-servers", "", `{"identifier":"`+aID+`"}`)
	require.NotEqual(t, aID, b["id"])

	code, got, _ := h.do("GET", "/api/v2/resource-servers/"+aID, "", "")
	require.Equal(t, 200, code)
	assert.Equal(t, aID, got["id"])
}

// Client ids, audiences and API identifiers are case-sensitive in Auth0.
func TestGrantAndResourceServerIdentityIsCaseSensitive(t *testing.T) {
	h := newHarness(t)
	post := func(path, body string) int {
		code, _, _ := h.do("POST", path, "", body)
		return code
	}
	g := "/api/v2/client-grants"
	assert.Equal(t, 201, post(g, `{"client_id":"abc","audience":"https://API.example/"}`))
	assert.Equal(t, 201, post(g, `{"client_id":"abc","audience":"https://api.example/"}`))
	assert.Equal(t, 409, post(g, `{"client_id":"abc","audience":"https://api.example/"}`))
	assert.Equal(t, 201, post(g, `{"client_id":"ABC","audience":"https://other"}`))
	assert.Equal(t, 201, post(g, `{"client_id":"abc","audience":"https://other"}`))
	assert.Equal(t, 409, post(g, `{"client_id":"abc","audience":"https://other"}`))

	r := "/api/v2/resource-servers"
	assert.Equal(t, 201, post(r, `{"identifier":"https://X/"}`))
	assert.Equal(t, 201, post(r, `{"identifier":"https://x/"}`))
	assert.Equal(t, 409, post(r, `{"identifier":"https://x/"}`))
}

// A seed holding grants that differ only by case loads, as POST accepts them.
func TestLoadGrantsDifferingByCase(t *testing.T) {
	e, _, _ := loadShared(t)
	s := e.NewStore(fixedNow)
	require.NoError(t, s.Load(raw(t, `{
		"client-grants": [{"client_id":"abc","audience":"https://A"},{"client_id":"abc","audience":"https://a"}],
		"resource-servers": [{"identifier":"https://X"},{"identifier":"https://x"}]}`)))
	assert.Len(t, s.list("/client-grants"), 2)
	assert.Len(t, s.list("/resource-servers"), 2)
}
