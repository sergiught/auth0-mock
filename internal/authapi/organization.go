package authapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/sergiught/auth0-mock/internal/httperr"
)

// refuseRetained writes the /oauth/token refusal for a login minted from
// state kept since an earlier step (a code, refresh grant, device code or MFA
// challenge) and reports whether it did. The state records gen, the generation
// of subject's Management API user when it was saved, or 0 for a subject not
// stored then. A credential whose user was since deleted, or deleted and
// created again, is refused with 403 invalid_grant carrying desc, the text
// the grant uses for a credential it does not know. A stored user who is now
// blocked, or who left organization orgID the state carries, is refused too.
// Every such mint calls it before it redeems anything, so a refusal does not
// consume state.
//
// Who counts as a stored user for the blocked and membership checks is
// decided from the store as it is now: the generation only adds the case of a
// user since deleted. A grant issued before the user was created is held to
// the same checks as any other.
func (h *TokenHandler) refuseRetained(w http.ResponseWriter, subject string, gen uint64, orgID, desc string) bool {
	status, code, text := h.retainedRefusal(subject, gen, orgID, desc)
	if status == 0 {
		return false
	}
	httperr.WriteAuth(w, status, code, text)
	return true
}

// retainedRefusal is the refusal refuseRetained writes, as a status, error
// code and description, with status 0 when the state stands.
func (h *TokenHandler) retainedRefusal(subject string, gen uint64, orgID, desc string) (status int, code, text string) {
	if h == nil {
		return 0, "", ""
	}
	if !h.current(subject, gen) {
		return http.StatusForbidden, "invalid_grant", desc
	}
	return h.userRefusal(subject, orgID)
}

// userRefusal is the refusal, as an HTTP status, error code and description,
// of a login as subject that a stored user would meet now: blocked, or not a
// member of the stored organization orgID (when not empty). The status is 0
// when the login stands. Who counts as a stored user is decided from the
// store as it is now.
func (h *TokenHandler) userRefusal(subject, orgID string) (status int, code, text string) {
	if h == nil {
		return 0, "", ""
	}
	exists, blocked := h.Mgmt.StillActive(subject)
	switch {
	case blocked:
		return http.StatusUnauthorized, "unauthorized", blockedText
	case orgID != "" && h.memberRefused(orgID, subject, exists):
		return http.StatusForbidden, "access_denied", notMemberText
	}
	return 0, "", ""
}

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

// claims adds the organization's claims to m and returns m.
func (o organization) claims(m map[string]any) map[string]any {
	o.addClaims(m)
	return m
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
