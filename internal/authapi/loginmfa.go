package authapi

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
)

// LoginMFAHandler serves the MFA pages of the login page, /u/mfa-*.
type LoginMFAHandler struct {
	Authorize *AuthorizeHandler
	// Activate finishes the logins that /activate started.
	Activate *ActivateHandler
	// Held for writing while a setup is saved, and for reading while a page
	// looks at the login and the methods, so it never sees half a save.
	enrolling sync.RWMutex
}

// loginMFAPages is the MFA pages that are mounted.
var loginMFAPages = []string{pageOTP, pageSMS, pageVoice, pageEmail, pagePush, pageRecovery, pageNewCode, pagePicker, pageSetup, pageSetupOTP, pageSetupSMS, pageSetupSMSVerify, pageSetupVoice, pageSetupVoiceVerify, pageSetupPush, pageSetupRecovery}

// loginPageName and socialPageName are those pages as another page under /u/
// links to them.
const (
	loginPageName  = "login"
	socialPageName = "social"
)

// page serves GET and POST of /u/<name>.
func (h *LoginMFAHandler) page(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
				return
			}
		}
		h.Authorize.resetting.RLock()
		defer h.Authorize.resetting.RUnlock()
		id := r.URL.Query().Get("state")
		st, methods, ok := h.pending(id)
		if !ok {
			renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
			return
		}
		// A step-up is only for the browser that holds its session.
		if st.User != nil && st.User.Session != "" {
			if sid, _, _ := currentLogin(r, h.Authorize.Sessions); sid != st.User.Session {
				st.User = nil
			}
		}
		if st.User == nil {
			h.startAgain(id, st.Query)(w, r)
			return
		}
		if target := pageFor(st, methods, name); target != name {
			redirectTo(w, target, id)
			return
		}
		switch name {
		case pageNewCode:
			h.savedCode(w, r, id, st, newCodePage())
		case pageSetupRecovery:
			h.savedCode(w, r, id, st, setupRecoveryPage())
		case pageSetup:
			h.setupStart(w, r, id, st)
		case pageSetupOTP, pageSetupSMS, pageSetupSMSVerify, pageSetupVoice, pageSetupVoiceVerify, pageSetupPush:
			h.setupKind(w, r, id, st, name)
		case pagePicker:
			picker(w, r, id, methods)
		default:
			m := methods[slices.IndexFunc(methods, func(m mfaMethod) bool { return m.page == name })]
			h.challenge(w, r, id, st, m, methods)
		}
	}
}

// pending is the pending login id with the methods of its user, both as they
// are between two saves of a setup.
func (h *LoginMFAHandler) pending(id string) (st session.PendingState, methods []mfaMethod, ok bool) {
	h.enrolling.RLock()
	defer h.enrolling.RUnlock()
	a := h.Authorize
	st, ok = a.Sessions.PendingState(id, a.now())
	if ok && st.User != nil {
		methods = a.userMethods(*st.User)
	}
	return st, methods, ok
}

// challenge serves the page that asks for the factor m.
func (h *LoginMFAHandler) challenge(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, m mfaMethod, methods []mfaMethod) {
	switch {
	case r.Method != http.MethodPost:
		writeMFAPage(w, http.StatusOK, challengePage(m, methods))
	case r.PostFormValue("action") == actionPick:
		redirectTo(w, pagePicker, id)
	case m.page == pagePush:
		h.submitPush(w, r, id, st, m, methods)
	default:
		h.submitCode(w, r, id, st, m, methods)
	}
}

// submitPush acts on the button pressed on the push page. No device is asked,
// so any button but the two others approves the login.
func (h *LoginMFAHandler) submitPush(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, m mfaMethod, methods []mfaMethod) {
	switch r.PostFormValue("action") {
	case actionResendPush:
		writeMFAPage(w, http.StatusOK, challengePage(m, methods))
	case actionEnterOTP:
		// A user without that method is sent on from there.
		redirectTo(w, pageOTP, id)
	default:
		h.finish(w, r, id, st)
	}
}

// submitCode acts on the button pressed on a page with a code field. A right
// recovery code does not finish the login: its new code is shown first.
func (h *LoginMFAHandler) submitCode(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, m mfaMethod, methods []mfaMethod) {
	if r.PostFormValue("action") == actionResendCode {
		writeMFAPage(w, http.StatusOK, challengePage(m, methods))
		return
	}
	if msg := codeError(m.mfaKind, r.PostFormValue("code")); msg != "" {
		data := challengePage(m, methods)
		data.Error = msg
		writeMFAPage(w, http.StatusBadRequest, data)
		return
	}
	if m.typ != mfa.TypeRecoveryCode {
		h.finish(w, r, id, st)
		return
	}
	a := h.Authorize
	if !a.Sessions.SetPendingProgress(id, st.Attempt, session.PendingProgress{LastPage: pageNewCode}, a.now()) {
		h.changedLogin(id)(w, r)
		return
	}
	redirectTo(w, pageNewCode, id)
}

// savedCode serves a page that shows the recovery code to save.
func (h *LoginMFAHandler) savedCode(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, data mfaPageData) {
	if r.Method != http.MethodPost {
		writeMFAPage(w, http.StatusOK, data)
		return
	}
	if r.PostFormValue("saved") != "on" {
		data.Error = errCodeUnsaved
		writeMFAPage(w, http.StatusBadRequest, data)
		return
	}
	h.finish(w, r, id, st)
}

// picker serves the page that lists the user's methods.
func picker(w http.ResponseWriter, r *http.Request, id string, methods []mfaMethod) {
	if r.Method == http.MethodPost {
		action := r.PostFormValue("action")
		if action == actionBack {
			redirectTo(w, methods[0].page, id)
			return
		}
		if i := slices.IndexFunc(methods, func(m mfaMethod) bool { return m.action == action }); i >= 0 {
			redirectTo(w, methods[i].page, id)
			return
		}
	}
	writeMFAPage(w, http.StatusOK, pickerPage(methods))
}

// finish ends the pending login of st and logs its user in, to the app or, for
// a device login, to the confirm page of /activate.
func (h *LoginMFAHandler) finish(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	a := h.Authorize
	var code, text string // Why the user was refused.
	st, ok := a.Sessions.FinishPending(id, st.Attempt, a.now(), func() bool {
		// A device login is checked by passLogin.
		if st.DeviceStep == "" {
			_, code, text = a.Token.userRefusal(st.User.Subject, st.Query.Get("organization"))
		}
		return code != ""
	})
	switch {
	case !ok:
		h.changedLogin(id)(w, r)
	case code != "":
		a.refuseLogin(w, st.Query, code, text)
	default:
		h.logIn(st)(w, r)
	}
}

// logIn returns what logs in the user of st, a pending login that was used up.
func (h *LoginMFAHandler) logIn(st session.PendingState) http.HandlerFunc {
	a := h.Authorize
	return func(w http.ResponseWriter, r *http.Request) {
		if st.DeviceStep == "" {
			a.finishLogin(w, r, st.Query, *st.User, st.PassedAt, true)
			return
		}
		_, next, refusal := h.Activate.passLogin(w, r, st.DeviceStep, *st.User, true, st.PassedAt)
		if refusal != "" {
			writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: refusal})
			return
		}
		redirectTo(w, "../activate", next)
	}
}

// pageFor is the MFA page a pending login with a user belongs on when page was
// asked for. A user with no method to be asked for sets one up. Whether MFA is
// still needed is not looked at: once a code was asked for, it stays asked for.
func pageFor(st session.PendingState, methods []mfaMethod, page string) string {
	switch {
	case st.Progress.LastPage != "":
		return st.Progress.LastPage
	case len(methods) == 0:
		return setupPageFor(st.Progress, page)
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
	writeRedirect(w, location+"?state="+url.QueryEscape(id))
}

// writeRedirect sends the browser to location as it is.
func writeRedirect(w http.ResponseWriter, location string) {
	// Set by hand: http.Redirect would make the relative Location absolute.
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}

// firstPage is the MFA page u is sent to after the password.
func (h *AuthorizeHandler) firstPage(u session.PendingUser) string {
	// Asking for the setup page leads to the first method of a user who has one.
	return pageFor(session.PendingState{User: &u}, h.userMethods(u), pageSetup)
}

// mfaContext is what the MFA store knows a pending user by. A stored user's
// names are read now: after a rename, an old one may be another user's.
func (h *AuthorizeHandler) mfaContext(u session.PendingUser) mfa.Context {
	ctx := mfa.Context{Subject: u.Subject, Login: u.Login, Stored: u.Stored, Gen: u.Gen}
	if u.Stored {
		ctx.Logins = h.Token.storedLoginsOf(u.Subject)
		if !slices.ContainsFunc(ctx.Logins, func(l string) bool { return strings.EqualFold(u.Login, l) }) {
			ctx.Login = ""
		}
	}
	return ctx
}

// mfaNeeded reports whether u must pass MFA. It is false without an MFA store.
func (h *AuthorizeHandler) mfaNeeded(u session.PendingUser) bool {
	return h.Token != nil && h.Token.MFA != nil && h.Token.MFA.Needed(h.mfaContext(u))
}

// userMethods is the methods u can be asked for, as the MFA settings are now.
// It needs an MFA store, which a user asked for a code always has.
func (h *AuthorizeHandler) userMethods(u session.PendingUser) []mfaMethod {
	_, cfg, configured := h.Token.MFA.Lookup(h.mfaContext(u))
	return mfaMethods(cfg, configured)
}

// finishLogin logs u, who authenticated at authTime, in to the app of the
// /authorize query q. Set mfa when u passed an MFA page.
func (h *AuthorizeHandler) finishLogin(w http.ResponseWriter, r *http.Request, q url.Values, u session.PendingUser, authTime time.Time, mfa bool) {
	// The redirect was vetted at /authorize, so a failure here is not expected.
	target, mode, rt, _, ok := h.target(w, q)
	if !ok {
		return
	}
	who := session.Login{Subject: u.Subject, Name: u.Login, Connection: u.Connection, Stored: u.Stored, AuthTime: authTime, Gen: u.Gen}
	h.finish(w, r, fromLoginPage(target), mode, q, rt, q.Get("state"), who, false, mfa)
}
