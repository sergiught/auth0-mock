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

// codeNeeded reports whether u, logging in for the /authorize query q, is
// asked for a code.
func (h *AuthorizeHandler) codeNeeded(q url.Values, u session.PendingUser) bool {
	return h.mfaNeeded(u) || asksForMFA(q)
}

// stepUp keeps the request of q pending and sends the user of the live session
// sid, holding login, to their first MFA page, without asking for the password.
func (h *AuthorizeHandler) stepUp(w http.ResponseWriter, q url.Values, sid string, login session.Login) {
	id := h.Sessions.StartPending(q, h.now().Add(pendingLoginTTL))
	logins := storedLogins(h.Token.storedBySubject(login.Subject, login.Stored))
	name := login.Name
	// A name the user no longer has may be another user's by now.
	if login.Stored && !slices.ContainsFunc(logins, func(l string) bool { return strings.EqualFold(strings.TrimSpace(name), l) }) {
		name = ""
	}
	u := session.PendingUser{
		Subject: login.Subject, Login: name, Logins: logins,
		Stored: login.Stored, Gen: login.Gen, Session: sid,
	}
	if !h.Sessions.SetPendingUser(id, u, h.now()) {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	redirectTo(w, "u/"+h.firstPage(u), id)
}
