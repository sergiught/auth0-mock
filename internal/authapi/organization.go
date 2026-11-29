package authapi

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// organization is the /authorize organization parameter, resolved. No
// organizations are stored: a value starting with org_ is an id used as is,
// anything else is a name that maps to a stable derived id.
type organization struct{ ID, Name string }

func resolveOrganization(v string) organization {
	v = strings.TrimSpace(v)
	if v == "" {
		return organization{}
	}
	if strings.HasPrefix(v, "org_") {
		return organization{ID: v}
	}
	name := strings.ToLower(v)
	sum := sha256.Sum256([]byte(name))
	return organization{ID: "org_" + hex.EncodeToString(sum[:])[:16], Name: name}
}

// addClaims sets org_id and org_name on m; the zero value is a no-op.
func (o organization) addClaims(m map[string]any) {
	if o.ID != "" {
		m["org_id"] = o.ID
	}
	if o.Name != "" {
		m["org_name"] = o.Name
	}
}

// notMemberText is the access_denied description for a stored user who is
// not a member of the stored organization they log into.
const notMemberText = "the user is not a member of the organization"

// orgFor resolves v like resolveOrganization, except a stored organization
// (matched by id or name) resolves to its stored id and name.
func (h *TokenHandler) orgFor(v string) organization {
	if h != nil {
		if id, name, ok := h.Mgmt.Organization(v); ok {
			return organization{ID: id, Name: name}
		}
	}
	return resolveOrganization(v)
}

// memberRefused reports whether a login as subject, into the organization
// named by v, must be refused: the organization is stored, the login is a
// stored user's, and that user is not a member. Any other login is not
// checked.
func (h *TokenHandler) memberRefused(v, subject string, stored bool) bool {
	if h == nil || !stored {
		return false
	}
	id, _, ok := h.Mgmt.Organization(v)
	return ok && !h.Mgmt.IsMember(id, subject)
}
