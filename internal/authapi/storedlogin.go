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
	u, found, passwordOK := h.Mgmt.AuthenticateLogin(connection, login, password)
	if !found {
		return u, false, nil
	}
	afterStoredLogin()
	if !passwordOK || u.Gen == 0 {
		return u, true, &authFailure{http.StatusForbidden, "invalid_grant", "Wrong email or password."}
	}
	if u.Blocked {
		return u, true, &authFailure{http.StatusUnauthorized, "unauthorized", blockedText}
	}
	return u, true, nil
}

// afterStoredLogin runs once a stored user has been found and the password
// checked, before the login goes on. It does nothing; tests replace it to
// change the store at that point.
var afterStoredLogin = func() {}

// loginGen is the generation a login of subject is minted at: the one read
// with the stored user's password check when the login passed it, so the two
// cannot name different users; otherwise the subject's, which is 0 unless it
// names a stored user.
func (h *TokenHandler) loginGen(subject string, stored *mgmtstore.LoginUser) uint64 {
	if stored != nil {
		return stored.Gen
	}
	return h.generation(subject)
}

// blockedText is the description of the refusal of a blocked user.
const blockedText = "user is blocked"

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

// storedLogins is the names u logs in with, or nil when u is nil.
func storedLogins(u *mgmtstore.LoginUser) []string {
	if u == nil {
		return nil
	}
	return u.Logins
}

// storedLoginsOf is the names the stored user userID logs in with, or nil
// when there is no such user.
func (h *TokenHandler) storedLoginsOf(userID string) []string {
	if h == nil {
		return nil
	}
	u, ok := h.Mgmt.LoginUserByID(userID)
	if !ok {
		return nil
	}
	return u.Logins
}

// withStoredProfile lays the stored user's profile claims over extra.
func withStoredProfile(extra map[string]any, u *mgmtstore.LoginUser) map[string]any {
	if u != nil {
		maps.Copy(extra, u.Profile)
	}
	return extra
}

// recordStoredLogin counts a successful login of a stored user at generation
// gen, if the login was of one. Callers use it only once every refusal has
// passed; the store ignores it when the user has changed since the check.
func (h *TokenHandler) recordStoredLogin(r *http.Request, subject string, stored bool, gen uint64) {
	if !stored {
		return
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	h.Mgmt.RecordLogin(subject, gen, ip)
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
