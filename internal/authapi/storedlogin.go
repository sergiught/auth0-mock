package authapi

import (
	"net/http"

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
		return u, true, &authFailure{http.StatusUnauthorized, "unauthorized", "user is blocked"}
	}
	return u, true, nil
}
