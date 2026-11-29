package mgmtstore

import (
	"crypto/rand"
	"math/big"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/sergiught/auth0-mock/internal/httperr"
)

// mainType holds the Auth0-specific behaviour of one main type. The table
// is keyed by the route's Collection template.
type mainType struct {
	// The newID func generates a fresh id in the type's Auth0 format.
	newID func() string
	// The notFoundMsg and notFoundCode fields are the type's 404 wording.
	notFoundMsg, notFoundCode string
	// The defaults func, when set, fills fields a create body or seed object omits.
	defaults func(obj Object)
}

// prefixed returns an id generator for prefix + 16 alphanumerics.
func prefixed(prefix string) func() string {
	return func() string { return prefix + randAlnum(16) }
}

var mainTypes = map[string]*mainType{
	"/users": {
		newID:        func() string { return "auth0|" + newID() },
		notFoundMsg:  "The user does not exist.",
		notFoundCode: "inexistent_user",
	},
	"/roles": {
		newID:       prefixed("rol_"),
		notFoundMsg: "The role does not exist.",
	},
	"/organizations": {
		newID:       prefixed("org_"),
		notFoundMsg: "No organization found by that id or name",
	},
	"/clients": {
		newID: func() string { return randAlnum(32) },
		defaults: func(obj Object) {
			if _, ok := obj["client_secret"]; !ok {
				obj["client_secret"] = randAlnum(64)
			}
		},
		notFoundMsg:  "The client does not exist",
		notFoundCode: "inexistent_client",
	},
	"/connections": {
		newID:        prefixed("con_"),
		notFoundMsg:  "The connection does not exist",
		notFoundCode: "inexistent_connection",
	},
	"/resource-servers": {
		newID:        newID,
		notFoundMsg:  "The resource server does not exist",
		notFoundCode: "inexistent_resource_server",
	},
	"/client-grants": {
		newID:        prefixed("cgr_"),
		notFoundMsg:  "The grant does not exist.",
		notFoundCode: "inexistent_client_grant",
	},
	"/organizations/{id}/invitations": {
		newID:        prefixed("uinv_"),
		notFoundMsg:  "The invitation does not exist.",
		notFoundCode: "inexistent_invitation",
	},
}

// mainTypeFor returns the main type stored under the collection template.
func (e *Engine) mainTypeFor(collection string) (*mainType, bool) {
	mt, ok := mainTypes[collection]
	return mt, ok
}

// fillID gives obj an id when it has none (the type's format for a main
// type, else one sized for the id property) and applies the type's defaults.
func fillID(obj Object, idField string, mt *mainType, schema *openapi3.SchemaRef) {
	if id, _ := obj[idField].(string); id == "" {
		if mt != nil {
			obj[idField] = mt.newID()
		} else {
			obj[idField] = newIDFor(schemaProps(schema)[idField])
		}
	}
	if mt != nil && mt.defaults != nil {
		mt.defaults(obj)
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
