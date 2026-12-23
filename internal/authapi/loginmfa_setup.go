package authapi

import (
	"errors"
	"net/http"
	"path"
	"slices"

	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
)

// enrollKey is the key new authenticators of ctx are saved under: that of its
// MFA settings, or its subject when it has none.
func enrollKey(store *mfa.Store, ctx mfa.Context) string {
	if key, _, found := store.Lookup(ctx); found {
		return key
	}
	return ctx.Subject
}

// Texts of the phone number pages, which are not mounted yet.
var _ = []string{labelPhone, errPhoneEmpty, errPhoneDigits, errPhoneWrong}

// setupIndex is the place in mfaSetups of the kind with the button value
// action, or -1.
func setupIndex(action string) int {
	return slices.IndexFunc(mfaSetups, func(s mfaSetup) bool { return s.action == action })
}

// setupPageFor is the page a login whose user has no method belongs on when
// page was asked for.
func setupPageFor(p session.PendingProgress, page string) string {
	i := setupIndex(p.Method)
	if i < 0 {
		return pageSetup
	}
	switch s := mfaSetups[i]; page {
	case s.page:
		return page
	case s.verify:
		if p.Phone != "" {
			return page
		}
		return s.page
	}
	return pageSetup
}

// kindOf is the kind of second factor with the button value action.
func kindOf(action string) mfaKind {
	return mfaKinds[slices.IndexFunc(mfaKinds, func(k mfaKind) bool { return k.action == action })]
}

// setupStartPage offers each kind that can be set up.
func setupStartPage() mfaPageData {
	data := mfaPageData{Title: titleSetup, Text: textSetup}
	for _, s := range mfaSetups {
		data.Buttons = append(data.Buttons, mfaButton{Action: s.action, Label: kindOf(s.action).button, Alt: true})
	}
	return data
}

// setupMethodPage is the first page of the setup s.
func setupMethodPage(s mfaSetup) mfaPageData {
	data := mfaPageData{
		Title: titleSetupMethod, Text: s.text, Hint: s.hint,
		Buttons: []mfaButton{
			{Action: actionDefault, Label: buttonContinue},
			{Action: actionPick, Label: buttonPick, Alt: true},
		},
	}
	if s.page == pageSetupOTP {
		data.Shown, data.Field, data.Label = associateSecret, "code", kindOf(s.action).label
	}
	return data
}

// setupStart serves the page that asks which kind to set up.
func (h *LoginMFAHandler) setupStart(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	if r.Method == http.MethodPost {
		action := r.PostFormValue("action")
		if i := setupIndex(action); i >= 0 {
			a := h.Authorize
			if !a.Sessions.SetPendingProgress(id, st.Attempt, session.PendingProgress{Method: action}, a.now()) {
				renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
				return
			}
			redirectTo(w, mfaSetups[i].page, id)
			return
		}
	}
	writeMFAPage(w, http.StatusOK, setupStartPage())
}

// setupOTP serves the page that sets up an authenticator app.
func (h *LoginMFAHandler) setupOTP(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	s := mfaSetups[setupIndex(st.Progress.Method)]
	data := setupMethodPage(s)
	switch {
	case r.Method != http.MethodPost:
		writeMFAPage(w, http.StatusOK, data)
	case r.PostFormValue("action") == actionPick:
		redirectTo(w, pageSetup, id)
	default:
		if msg := codeError(kindOf(s.action), r.PostFormValue("code")); msg != "" {
			data.Error = msg
			writeMFAPage(w, http.StatusBadRequest, data)
			return
		}
		h.enroll(w, r, id, st)
	}
}

// enroll saves what the setup of st adds to its user, as active, and goes on to
// the new recovery code or finishes the login.
func (h *LoginMFAHandler) enroll(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	// The answer is written without the lock, so a slow client holds up no one.
	h.save(id, st.Attempt, path.Base(r.URL.Path))(w, r)
}

// save is the part of enroll that runs under the lock, for the given attempt on
// the page name. It returns what writes the answer.
func (h *LoginMFAHandler) save(id string, attempt uint64, name string) http.HandlerFunc {
	// Two submissions must not both save, and no request may see the new
	// methods before the last page is recorded.
	h.enrolling.Lock()
	defer h.enrolling.Unlock()

	a := h.Authorize
	st, ok := a.Sessions.PendingState(id, a.now())
	if !ok || st.Attempt != attempt {
		return invalidLogin
	}
	if target := pageFor(st, a.userMethods(*st.User), name); target != name {
		return sendTo(target, id)
	}
	// Nothing is saved for a user who can no longer log in; finishing the
	// login tells them why.
	if h.refused(st) {
		return h.take(id, st)
	}
	store := a.Token.MFA
	key := enrollKey(store, mfaContext(*st.User))
	enrolled, err := store.Enroll(key, setupAuthenticators(st.Progress.Method, st.Progress.Phone))
	switch {
	case errors.Is(err, mfa.ErrAlreadyEnrolled) || (err == nil && !store.Activate(key, enrolled[0].ID)):
		// The settings were changed meanwhile.
		return sendTo(pageFor(st, a.userMethods(*st.User), name), id)
	case err != nil:
		data := setupMethodPage(mfaSetups[setupIndex(st.Progress.Method)])
		data.Error = err.Error()
		return func(w http.ResponseWriter, _ *http.Request) { writeMFAPage(w, http.StatusBadRequest, data) }
	case slices.ContainsFunc(enrolled, func(c mfa.AuthenticatorConfig) bool { return c.Type == mfa.TypeRecoveryCode }):
		if !a.Sessions.SetPendingProgress(id, st.Attempt, session.PendingProgress{LastPage: pageSetupRecovery}, a.now()) {
			return invalidLogin
		}
		return sendTo(pageSetupRecovery, id)
	default:
		return h.take(id, st)
	}
}

// invalidLogin answers for a login that is unknown, used or expired.
func invalidLogin(w http.ResponseWriter, _ *http.Request) {
	renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
}

// sendTo is redirectTo as an answer to write later.
func sendTo(location, id string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { redirectTo(w, location, id) }
}

// refused reports whether finishing the login of st would now refuse its user.
func (h *LoginMFAHandler) refused(st session.PendingState) bool {
	a := h.Authorize
	org := st.Query.Get("organization")
	if st.DeviceStep != "" {
		// The step is only looked at here; finishing the login uses it up.
		dev, ok := h.Activate.Devices.DeviceByStep(st.DeviceStep, a.now())
		if !ok {
			return true
		}
		org = dev.OrgID
	}
	status, _, _ := a.Token.userRefusal(st.User.Subject, org)
	return status != 0 || !a.Token.current(st.User.Subject, st.User.Gen)
}
