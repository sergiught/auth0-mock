package mgmtstore

import (
	"crypto/md5" //nolint:gosec // Gravatar addresses are MD5 by definition, not a security use.
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	// The strategies map connection name to strategy, when the caller took
	// one snapshot of the connections so a loop over many users does not lock
	// and copy the collection per user. Nil falls back to store.
	strategies map[string]string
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
	// Required names keys a create body must carry, else 400.
	required []string
	// SecretKey names a write-only key kept in the store's secrets, not
	// in the object.
	secretKey string
	// MergeKeys names the top-level keys a PATCH merges one level deep.
	mergeKeys map[string]bool
	// Unique lists the rules two objects of this type must not break.
	unique []uniqueRule
	// AltKey names a string key that an item route also accepts in place of
	// the id, as Auth0 does for a resource server's identifier.
	altKey string
}

// uniqueRule says two objects of a type clash when every key is present as a
// string and equal ignoring case in both, and scope gives the same value.
type uniqueRule struct {
	keys []string
	// Scope, when set, limits the rule to objects it maps to the same value.
	scope     func(o Object) string
	msg, code string
	// Exact compares values case-sensitively, as Auth0 does for identifiers.
	exact bool
	// Trim ignores surrounding space, as the login lookup does, so two
	// identities that log in the same way also clash.
	trim bool
}

// uniqueErr wraps errUnique and names the rule broken.
type uniqueErr struct{ rule *uniqueRule }

func (e *uniqueErr) Error() string { return errUnique.Error() + ": " + e.rule.msg }
func (e *uniqueErr) Unwrap() error { return errUnique }

// rules returns mt's uniqueness rules; a nil mt has none.
func (mt *mainType) rules() []uniqueRule {
	if mt == nil {
		return nil
	}
	return mt.unique
}

// mergeKeysOf returns mt's merge keys; nil mt has none.
func (mt *mainType) mergeKeysOf() map[string]bool {
	if mt == nil {
		return nil
	}
	return mt.mergeKeys
}

// clashes reports whether a and b break the rule.
func (r *uniqueRule) clashes(a, b Object) bool {
	if r.scope != nil && r.scope(a) != r.scope(b) {
		return false
	}
	for _, k := range r.keys {
		x, okx := a[k].(string)
		y, oky := b[k].(string)
		if r.trim {
			x, y = strings.TrimSpace(x), strings.TrimSpace(y)
		}
		if !okx || !oky || (x != y && (r.exact || !strings.EqualFold(x, y))) {
			return false
		}
	}
	return true
}

// clash returns the first rule o breaks against another object of c, or nil.
// Self is o's own id, which is skipped. The caller holds the store lock.
func (c *collection) clash(o Object, self string, rules []uniqueRule) *uniqueRule {
	for i := range rules {
		for id, other := range c.objs {
			if id != self && rules[i].clashes(o, other) {
				return &rules[i]
			}
		}
	}
	return nil
}

// writeUnique writes the 409 for a broken uniqueness rule.
func writeUnique(w http.ResponseWriter, err error) {
	var ue *uniqueErr
	errors.As(err, &ue)
	httperr.WriteMgmt(w, http.StatusConflict, "Conflict", ue.rule.msg, ue.rule.code)
}

// connectionScope scopes a user rule to the user's connection.
// A user with no top-level connection (an exported one) is scoped by the
// identity the store wrote for it: the first whose provider matches the
// user_id's provider prefix.
func connectionScope(o Object) string {
	if s, _ := o["connection"].(string); s != "" {
		return s
	}
	userID, _ := o["user_id"].(string)
	prefix, _, hasPrefix := strings.Cut(userID, "|")
	ids, _ := o["identities"].([]any)
	for _, v := range ids {
		id, _ := v.(map[string]any)
		conn, _ := id["connection"].(string)
		provider, _ := id["provider"].(string)
		if conn != "" && (!hasPrefix || provider == prefix) {
			return conn
		}
	}
	return ""
}

const userExists = "The user already exists."

// prefixed returns an id generator for prefix + 16 alphanumerics.
func prefixed(prefix string) func() string {
	return func() string { return prefix + randAlnum(16) }
}

var mainTypes = map[string]*mainType{
	"/users": {
		unique: []uniqueRule{
			{keys: []string{"email"}, scope: connectionScope, trim: true, msg: userExists, code: "auth0_idp_error"},
			{keys: []string{"username"}, scope: connectionScope, trim: true, msg: userExists, code: "auth0_idp_error"},
		},
		// The provider prefix is added by userDefaults.
		newID:        newID,
		required:     []string{"connection"},
		secretKey:    "password",
		mergeKeys:    map[string]bool{"user_metadata": true, "app_metadata": true},
		defaults:     userDefaults,
		notFoundMsg:  "The user does not exist.",
		notFoundCode: "inexistent_user",
	},
	"/roles": {
		unique:      []uniqueRule{{keys: []string{"name"}, msg: "Role name already exists"}},
		newID:       prefixed("rol_"),
		defaults:    func(obj Object, _ createCtx) { setDefaults(obj, Object{"description": ""}) },
		notFoundMsg: "The role does not exist.",
	},
	"/organizations": {
		unique:    []uniqueRule{{keys: []string{"name"}, msg: "An organization with this name already exists."}},
		newID:     prefixed("org_"),
		mergeKeys: map[string]bool{"metadata": true},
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
		unique: []uniqueRule{{keys: []string{"name"}, msg: "A connection with the same name already exists"}},
		newID:  prefixed("con_"),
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
		// The auth0_resource_server_scopes resource reads GET /resource-servers/<identifier>.
		altKey: "identifier",
		unique: []uniqueRule{{keys: []string{"identifier"}, exact: true, msg: "A resource server with the same identifier already exists."}},
		newID:  newID,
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
		unique:       []uniqueRule{{keys: []string{"client_id", "audience"}, exact: true, msg: "A client grant for this client and audience already exists"}},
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
	"/experimentation/feature-flags/{id}/variations": {
		newID: idFormats[`^var_[A-HJ-NP-Za-km-z1-9]+$`].generate,
		// A variation belongs to the flag it is created under, whatever
		// feature_flag_id a seed or request body gives.
		defaults: func(obj Object, c createCtx) {
			if id, ok := c.parent["id"].(string); ok {
				obj["feature_flag_id"] = id
			}
		},
		notFoundMsg:  resourceNotFoundMsg,
		notFoundCode: resourceNotFoundCode,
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
func userProvider(connection string, c createCtx) string {
	if c.strategies != nil {
		if strategy := c.strategies[connection]; strategy != "" {
			return strategy
		}
		return "auth0"
	}
	if s := c.store; s != nil {
		for _, conn := range s.list("/connections") {
			if conn["name"] == connection {
				if strategy, _ := conn["strategy"].(string); strategy != "" {
					return strategy
				}
			}
		}
	}
	return "auth0"
}

// connectionStrategies maps each connection name to its strategy, keeping the
// first non-empty one, as userProvider's scan does.
func connectionStrategies(conns []Object) map[string]string {
	out := make(map[string]string, len(conns))
	for _, c := range conns {
		name, _ := c["name"].(string)
		if strategy, _ := c["strategy"].(string); strategy != "" {
			if _, ok := out[name]; !ok {
				out[name] = strategy
			}
		}
	}
	return out
}

func userDefaults(obj Object, c createCtx) {
	def := Object{"email_verified": false, "blocked": false, "logins_count": json.Number("0")}
	connection, _ := obj["connection"].(string)
	id, _ := obj["user_id"].(string)
	if !strings.Contains(id, "|") {
		id = userProvider(connection, c) + "|" + id
		obj["user_id"] = id
	}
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
	def["identities"] = []any{map[string]any{
		"connection": connection,
		"provider":   userProvider(connection, c),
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

// takeSecret removes mt's secret key from obj and returns its value.
func (mt *mainType) takeSecret(obj Object) (string, bool) {
	if mt == nil || mt.secretKey == "" {
		return "", false
	}
	v, present := obj[mt.secretKey]
	delete(obj, mt.secretKey)
	pw, ok := v.(string)
	return pw, present && ok
}

// missingRequired returns the first key of mt.required obj lacks.
func (mt *mainType) missingRequired(obj Object) (string, bool) {
	if mt != nil {
		for _, k := range mt.required {
			if _, ok := obj[k]; !ok {
				return k, true
			}
		}
	}
	return "", false
}

// notFoundFor writes mt's 404, or the generic one when mt is nil.
func notFoundFor(w http.ResponseWriter, mt *mainType) {
	if mt == nil {
		notFound(w)
		return
	}
	httperr.WriteMgmt(w, http.StatusNotFound, "Not Found", mt.notFoundMsg, mt.notFoundCode)
}

const (
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// The base58 set is [A-HJ-NP-Za-km-z1-9]: alphanumerics without 0, I, O
	// and l.
	base58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)

// randAlnum returns n random characters from [A-Za-z0-9].
func randAlnum(n int) string { return randFrom(alnum, n) }

// randFrom returns n random characters from set.
func randFrom(set string, n int) string {
	out := make([]byte, n)
	limit := big.NewInt(int64(len(set)))
	for i := range out {
		v, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic(err)
		}
		out[i] = set[v.Int64()]
	}
	return string(out)
}

// idFormat is an id format the spec pins with a pattern: a prefix, then n
// characters from set.
type idFormat struct {
	prefix, set string
	n           int
}

// generate returns a random id in the format.
func (f idFormat) generate() string { return f.prefix + randFrom(f.set, f.n) }

// minimal returns a fixed id in the format, for schema minimal values.
func (f idFormat) minimal() string { return f.prefix + strings.Repeat(f.set[:1], f.n) }

// idFormats holds the id formats keyed by their pattern's text, because a
// plain hex id does not match these patterns.
var idFormats = map[string]idFormat{
	`^flg_[A-Za-z0-9_]+$`:         {"flg_", alnum, 16},
	`^seg_[A-HJ-NP-Za-km-z1-9]+$`: {"seg_", base58, 16},
	`^exp_[A-HJ-NP-Za-km-z1-9]+$`: {"exp_", base58, 16},
	`^var_[A-HJ-NP-Za-km-z1-9]+$`: {"var_", base58, 16},
	`^[a-zA-Z0-9]{32}$`:           {"", alnum, 32},
}
