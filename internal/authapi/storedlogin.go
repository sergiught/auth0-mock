package authapi

import (
	"maps"
	"net"
	"net/http"

	"github.com/google/uuid"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
)

// storedLogin looks login up among the stored users of connection. With the
// store off or no matching user it returns found false and no failure: the
// login goes on as it would without a store. A stored user with a password
// needs that exact password; one without accepts any. A blocked user fails.
func (h *TokenHandler) storedLogin(connection, login, password string) (u mgmtstore.LoginUser, found bool, failure *authFailure) {
	u, found = h.Mgmt.FindLoginUser(connection, login)
	if !found {
		return u, false, nil
	}
	if u.HasPassword && !h.Mgmt.CheckPassword(u.UserID, password) {
		return u, true, &authFailure{http.StatusForbidden, "invalid_grant", "Wrong email or password."}
	}
	if u.Blocked {
		return u, true, &authFailure{http.StatusUnauthorized, "unauthorized", blockedText}
	}
	return u, true, nil
}

// blockedText is the description of the refusal of a blocked user.
const blockedText = "user is blocked"

// storedRefused reports whether a login as subject must be refused because
// it is a stored user's who has since been blocked or deleted. Any other
// login is never refused here.
func (h *TokenHandler) storedRefused(subject string, stored bool) bool {
	if h == nil || !stored {
		return false
	}
	exists, blocked := h.Mgmt.StillActive(subject)
	return !exists || blocked
}

// passwordConnection is the connection the password grant authenticates
// against; password-realm names its own.
const passwordConnection = "Username-Password-Authentication"

// passwordSubject returns the subject of a password or password-realm login:
// the stored user's id when the login names one, else the typed name, else a
// fresh one. It writes the failure and returns ok false when the login must be
// refused.
func (h *TokenHandler) passwordSubject(w http.ResponseWriter, req *tokenRequest, connection string) (subject string, stored *mgmtstore.LoginUser, ok bool) {
	u, found, failure := h.storedLogin(connection, req.Username, req.Password)
	if failure != nil {
		httperr.WriteAuth(w, failure.status, failure.code, failure.desc)
		return "", nil, false
	}
	switch {
	case found:
		return u.UserID, &u, true
	case req.Username != "":
		return req.Username, nil, true
	}
	return "auth0|" + uuid.NewString(), nil, true
}

// storedID is the user_id of u, or "" when u is nil.
func storedID(u *mgmtstore.LoginUser) string {
	if u == nil {
		return ""
	}
	return u.UserID
}

// withStoredProfile lays the stored user's profile claims over extra.
func withStoredProfile(extra map[string]any, u *mgmtstore.LoginUser) map[string]any {
	if u != nil {
		maps.Copy(extra, u.Profile)
	}
	return extra
}

// recordStoredLogin counts a successful login of the stored user u, if any.
func (h *TokenHandler) recordStoredLogin(r *http.Request, u *mgmtstore.LoginUser) {
	if u == nil {
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	h.Mgmt.RecordLogin(u.UserID, ip)
}

// storedBySubject returns the stored user whose user_id is subject, or nil.
// Only a login that passed the stored-user check (stored true, carried through
// the code, session, device, grant and MFA records) resolves to the user. A
// subject that merely equals a user_id, such as a typed name or a login_hint,
// does not.
func (h *TokenHandler) storedBySubject(subject string, stored bool) *mgmtstore.LoginUser {
	if h == nil || !stored {
		return nil
	}
	u, ok := h.Mgmt.LoginUserByID(subject)
	if !ok {
		return nil
	}
	return &u
}
