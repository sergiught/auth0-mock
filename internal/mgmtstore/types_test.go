package mgmtstore

import (
	"encoding/json"
	"regexp"
	"testing"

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
