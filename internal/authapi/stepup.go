package authapi

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/sergiught/auth0-mock/internal/session"
)

// acrMultiFactor is the acr of a login that passed MFA.
const acrMultiFactor = "http://schemas.openid.net/pape/policies/2007/06/multi-factor"

// addMFAClaims adds to the id_token claims that the login passed MFA.
func addMFAClaims(claims map[string]any) {
	claims["amr"] = []string{"mfa"}
	claims["acr"] = acrMultiFactor
}

// asksForMFA reports whether the /authorize query q asks for MFA in acr_values.
func asksForMFA(q url.Values) bool {
	return slices.Contains(strings.Split(q.Get("acr_values"), " "), acrMultiFactor)
}

// hasMFAStore reports whether the MFA pages have settings to work from.
func (h *AuthorizeHandler) hasMFAStore() bool {
	return h.Token != nil && h.Token.MFA != nil
}

// codeNeeded reports whether u, logging in for the /authorize query q, is
// asked for a code.
func (h *AuthorizeHandler) codeNeeded(q url.Values, u session.PendingUser) bool {
	return h.mfaNeeded(u) || (asksForMFA(q) && h.hasMFAStore())
}

// stepUp keeps the request of q pending and sends the user of the live session
// sid, holding login, to their first MFA page, without asking for the password.
func (h *AuthorizeHandler) stepUp(w http.ResponseWriter, q url.Values, sid string, login session.Login) {
	id := h.Sessions.StartPending(q, h.now().Add(pendingLoginTTL))
	// Login stays empty, as nothing was typed.
	u := session.PendingUser{
		Subject: login.Subject, Logins: storedLogins(h.Token.storedBySubject(login.Subject, login.Stored)),
		Stored: login.Stored, Gen: login.Gen, Session: sid,
	}
	if !h.Sessions.SetPendingUser(id, u, h.now()) {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	redirectTo(w, "u/"+h.firstPage(u), id)
}
