package authapi

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
)

// LoginMFAHandler serves the MFA pages of the login page, /u/mfa-*.
type LoginMFAHandler struct {
	Authorize *AuthorizeHandler
}

// loginMFAPages is the MFA pages that are mounted.
var loginMFAPages = []string{pageOTP, pageSMS, pageVoice, pageEmail}

// loginPageName is the login page as another page under /u/ links to it.
const loginPageName = "login"

// page serves GET and POST of /u/<name>.
func (h *LoginMFAHandler) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
				return
			}
		}
		a := h.Authorize
		id := r.URL.Query().Get("state")
		st, ok := a.Sessions.PendingState(id, a.now())
		if !ok {
			renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
			return
		}
		var methods []mfaMethod
		if st.User != nil {
			methods = a.userMethods(*st.User)
		}
		switch target := pageFor(st, methods, name); target {
		case name:
		case "":
			renderLoginError(w, http.StatusBadRequest, errNoMFAMethod)
			return
		default:
			redirectTo(w, target, id)
			return
		}
		m := methods[slices.IndexFunc(methods, func(m mfaMethod) bool { return m.page == name })]
		if r.Method == http.MethodPost {
			h.submit(w, r, id, st, m, methods)
			return
		}
		writeMFAPage(w, http.StatusOK, challengePage(m, methods))
	}
}

// submit acts on the button pressed on the page of m.
func (h *LoginMFAHandler) submit(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, m mfaMethod, methods []mfaMethod) {
	switch r.PostFormValue("action") {
	case actionPick:
		redirectTo(w, pagePicker, id)
		return
	case actionResendCode:
		writeMFAPage(w, http.StatusOK, challengePage(m, methods))
		return
	}
	typed := r.PostFormValue("code")
	if msg := codeError(m.mfaKind, typed); msg != "" {
		data := challengePage(m, methods)
		data.Value, data.Error = typed, msg
		writeMFAPage(w, http.StatusBadRequest, data)
		return
	}
	a := h.Authorize
	st, ok := a.Sessions.FinishPending(id, st.Attempt, a.now())
	if !ok {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	a.finishLogin(w, r, st.Query, *st.User)
}

// pageFor is the page a pending login belongs on when page was asked for, or
// "" when its user has no method to be asked for. Whether MFA is still needed
// is not looked at: once a code was asked for, it stays asked for.
func pageFor(st session.PendingState, methods []mfaMethod, page string) string {
	switch {
	case st.User == nil:
		return loginPageName
	case st.Progress.LastPage != "":
		return st.Progress.LastPage
	case len(methods) == 0:
		return ""
	case page == pagePicker && len(methods) > 1:
		return page
	case slices.ContainsFunc(methods, func(m mfaMethod) bool { return m.page == page }):
		return page
	}
	return methods[0].page
}

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

// codeError is what to tell a user who typed this code for a factor of kind k,
// or "" when the code is right.
func codeError(k mfaKind, typed string) string {
	code := strings.TrimSpace(typed)
	want := mfa.AcceptedOTP
	switch {
	case code == "":
		return errCodeEmpty
	case k.typ == mfa.TypeRecoveryCode:
		want = mfa.AcceptedRecoveryCode
	case !sixDigits.MatchString(code):
		return errCodeFormat
	}
	if code != want {
		return errCodeWrong
	}
	return ""
}

// redirectTo sends the browser to the page at location with the login id.
func redirectTo(w http.ResponseWriter, location, id string) {
	// Set by hand: http.Redirect would make the relative Location absolute.
	w.Header().Set("Location", location+"?state="+url.QueryEscape(id))
	w.WriteHeader(http.StatusFound)
}

// mfaContext is what the MFA store knows a pending user by.
func mfaContext(u session.PendingUser) mfa.Context {
	return mfa.Context{Subject: u.Subject, Login: u.Login, Logins: u.Logins, Stored: u.Stored, Gen: u.Gen}
}

// mfaNeeded reports whether u must pass MFA. It is false without an MFA store.
func (h *AuthorizeHandler) mfaNeeded(u session.PendingUser) bool {
	return h.Token != nil && h.Token.MFA != nil && h.Token.MFA.Needed(mfaContext(u))
}

// userMethods is the methods u can be asked for, as the MFA settings are now.
// It needs an MFA store, which a user asked for a code always has.
func (h *AuthorizeHandler) userMethods(u session.PendingUser) []mfaMethod {
	_, cfg, configured := h.Token.MFA.Lookup(mfaContext(u))
	return mfaMethods(cfg, configured)
}

// finishLogin logs u in to the app of the /authorize query q.
func (h *AuthorizeHandler) finishLogin(w http.ResponseWriter, r *http.Request, q url.Values, u session.PendingUser) {
	// The redirect was vetted at /authorize, so a failure here is not expected.
	target, mode, rt, _, ok := h.target(w, q)
	if !ok {
		return
	}
	h.finish(w, r, fromLoginPage(target), mode, q, rt, q.Get("state"), u.Subject, u.Stored, h.now(), u.Gen, false)
}
