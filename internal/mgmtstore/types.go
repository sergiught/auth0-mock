package mgmtstore

import (
	"crypto/md5" //nolint:gosec // Gravatar addresses are MD5 by definition, not a security use.
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/sergiught/auth0-mock/internal/httperr"
)

// createCtx is what a type's defaults func may read besides the object.
type createCtx struct {
	now time.Time
	// The baseURL is scheme://host of the request, or "" on seed load.
	baseURL string
	// The parent is the parent item of a nested type, or nil.
	parent Object
	store  *Store
}

// mainType holds the Auth0-specific behaviour of one main type. The table
// is keyed by the route's Collection template.
type mainType struct {
	// The newID func generates a fresh id in the type's Auth0 format.
	newID func() string
	// The notFoundMsg and notFoundCode fields are the type's 404 wording.
	notFoundMsg, notFoundCode string
	// The defaults func, when set, fills keys a create body or seed object
	// omits and never overwrites one that is present.
	defaults func(obj Object, c createCtx)
}

// prefixed returns an id generator for prefix + 16 alphanumerics.
func prefixed(prefix string) func() string {
	return func() string { return prefix + randAlnum(16) }
}

var mainTypes = map[string]*mainType{
	"/users": {
		newID:        func() string { return "auth0|" + newID() },
		defaults:     userDefaults,
		notFoundMsg:  "The user does not exist.",
		notFoundCode: "inexistent_user",
	},
	"/roles": {
		newID:       prefixed("rol_"),
		defaults:    func(obj Object, _ createCtx) { setDefaults(obj, Object{"description": ""}) },
		notFoundMsg: "The role does not exist.",
	},
	"/organizations": {
		newID: prefixed("org_"),
		defaults: func(obj Object, _ createCtx) {
			if name, ok := obj["name"]; ok {
				setDefaults(obj, Object{"display_name": name})
			}
		},
		notFoundMsg: "No organization found by that id or name",
	},
	"/clients": {
		newID: func() string { return randAlnum(32) },
		defaults: func(obj Object, _ createCtx) {
			setDefaults(obj, Object{
				"client_secret":              randAlnum(64),
				"callbacks":                  []any{},
				"is_first_party":             true,
				"token_endpoint_auth_method": "client_secret_post",
				"grant_types":                []any{"authorization_code", "implicit", "refresh_token", "client_credentials"},
			})
		},
		notFoundMsg:  "The client does not exist",
		notFoundCode: "inexistent_client",
	},
	"/connections": {
		newID: prefixed("con_"),
		defaults: func(obj Object, _ createCtx) {
			def := Object{"enabled_clients": []any{}, "options": map[string]any{}, "is_domain_connection": false}
			if name, ok := obj["name"]; ok {
				def["realms"] = []any{name}
			}
			setDefaults(obj, def)
		},
		notFoundMsg:  "The connection does not exist",
		notFoundCode: "inexistent_connection",
	},
	"/resource-servers": {
		newID: newID,
		defaults: func(obj Object, _ createCtx) {
			setDefaults(obj, Object{
				"signing_alg": "RS256", "token_lifetime": json.Number("86400"), "token_lifetime_for_web": json.Number("7200"),
				"scopes": []any{}, "allow_offline_access": false,
				"skip_consent_for_verifiable_first_party_clients": false,
			})
		},
		notFoundMsg:  "The resource server does not exist",
		notFoundCode: "inexistent_resource_server",
	},
	"/client-grants": {
		newID:        prefixed("cgr_"),
		defaults:     func(obj Object, _ createCtx) { setDefaults(obj, Object{"scope": []any{}}) },
		notFoundMsg:  "The grant does not exist.",
		notFoundCode: "inexistent_client_grant",
	},
	"/organizations/{id}/invitations": {
		newID:        prefixed("uinv_"),
		defaults:     invitationDefaults,
		notFoundMsg:  "The invitation does not exist.",
		notFoundCode: "inexistent_invitation",
	},
}

// mainTypeFor returns the main type stored under the collection template.
func (e *Engine) mainTypeFor(collection string) (*mainType, bool) {
	mt, ok := mainTypes[collection]
	return mt, ok
}

// setDefaults sets each key of def that obj lacks.
func setDefaults(obj, def Object) {
	for k, v := range def {
		if _, ok := obj[k]; !ok {
			obj[k] = v
		}
	}
}

// userProvider returns the identity provider of a user created in the named
// connection: the stored connection's strategy, or auth0 when it isn't stored.
func userProvider(connection string, s *Store) string {
	if s != nil {
		for _, c := range s.list("/connections") {
			if c["name"] == connection {
				if strategy, _ := c["strategy"].(string); strategy != "" {
					return strategy
				}
			}
		}
	}
	return "auth0"
}

func userDefaults(obj Object, c createCtx) {
	def := Object{"email_verified": false, "blocked": false, "logins_count": json.Number("0")}
	email, _ := obj["email"].(string)
	email = strings.TrimSpace(email)
	if email != "" {
		sum := md5.Sum([]byte(strings.ToLower(email))) //nolint:gosec // See the import.
		initials := strings.ToLower(email)
		if len(initials) > 2 {
			initials = initials[:2]
		}
		def["name"] = email
		def["nickname"], _, _ = strings.Cut(email, "@")
		def["picture"] = "https://s.gravatar.com/avatar/" + hex.EncodeToString(sum[:]) +
			"?s=480&r=pg&d=" + url.QueryEscape("https://cdn.auth0.com/avatars/"+initials+".png")
	}
	id, _ := obj["user_id"].(string)
	connection, _ := obj["connection"].(string)
	def["identities"] = []any{map[string]any{
		"connection": connection,
		"provider":   userProvider(connection, c.store),
		"user_id":    id[strings.Index(id, "|")+1:],
		"isSocial":   false,
	}}
	setDefaults(obj, def)
}

func invitationDefaults(obj Object, c createCtx) {
	ticket := randAlnum(32)
	if t, ok := obj["ticket_id"].(string); ok && t != "" {
		ticket = t
	}
	ttl := int64(604800)
	if n, ok := obj["ttl_sec"].(json.Number); ok {
		if v, err := n.Int64(); err == nil && v > 0 {
			ttl = v
		}
	}
	orgID, _ := c.parent["id"].(string)
	orgName, _ := c.parent["name"].(string)
	setDefaults(obj, Object{
		"ticket_id": ticket,
		"invitation_url": c.baseURL + "/login?invitation=" + url.QueryEscape(ticket) +
			"&organization=" + url.QueryEscape(orgID) + "&organization_name=" + url.QueryEscape(orgName),
		"created_at": c.now.UTC().Format(timeFormat),
		"expires_at": c.now.Add(time.Duration(ttl) * time.Second).UTC().Format(timeFormat),
	})
}

// fillID gives obj an id when it has none (the type's format for a main
// type, else one sized for the id property) and applies the type's defaults.
func fillID(obj Object, idField string, mt *mainType, schema *openapi3.SchemaRef, c createCtx) {
	if id, _ := obj[idField].(string); id == "" {
		if mt != nil {
			obj[idField] = mt.newID()
		} else {
			obj[idField] = newIDFor(schemaProps(schema)[idField])
		}
	}
	if mt != nil && mt.defaults != nil {
		mt.defaults(obj, c)
	}
}

// notFoundFor writes mt's 404, or the generic one when mt is nil.
func notFoundFor(w http.ResponseWriter, mt *mainType) {
	if mt == nil {
		notFound(w)
		return
	}
	httperr.WriteMgmt(w, http.StatusNotFound, "Not Found", mt.notFoundMsg, mt.notFoundCode)
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randAlnum returns n random characters from [A-Za-z0-9].
func randAlnum(n int) string {
	out := make([]byte, n)
	limit := big.NewInt(int64(len(alnum)))
	for i := range out {
		v, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic(err)
		}
		out[i] = alnum[v.Int64()]
	}
	return string(out)
}
