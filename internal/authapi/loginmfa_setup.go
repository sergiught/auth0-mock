package authapi

import (
	"errors"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"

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
		Buttons: []mfaButton{{Action: actionDefault, Label: buttonContinue}},
	}
	switch {
	case s.page == pageSetupOTP:
		data.Shown, data.Field, data.Label = associateSecret, "code", kindOf(s.action).label
	case s.verify != "":
		data.Field, data.Label = "phone", labelPhone
	default:
		data.Buttons[0].Action = actionContinue
	}
	data.Buttons = append(data.Buttons, mfaButton{Action: actionPick, Label: buttonPick, Alt: true})
	return data
}

// verifyPage is the page that takes the code sent to phone during the setup s.
// It asks for it as the challenge of that kind does.
func verifyPage(s mfaSetup, phone string) mfaPageData {
	data := challengePage(newMFAMethod(kindOf(s.action), phone), nil)
	data.Title = titleSetupMethod
	data.Buttons = append(data.Buttons, mfaButton{Action: actionPick, Label: buttonPick, Alt: true})
	return data
}

// setupKindPage is the page name of the setup s, for a login that typed phone.
func setupKindPage(s mfaSetup, name, phone string) mfaPageData {
	if name == s.verify {
		return verifyPage(s, phone)
	}
	return setupMethodPage(s)
}

var phoneSeparators = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "")

// cleanPhone is the typed phone number without its separators, or what to tell
// a user who typed no usable one.
func cleanPhone(typed string) (phone, errText string) {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return "", errPhoneEmpty
	}
	phone = phoneSeparators.Replace(typed)
	digits := strings.TrimPrefix(phone, "+")
	if strings.Trim(digits, "0123456789") != "" {
		return "", errPhoneDigits
	}
	if len(digits) < 6 || len(digits) > 15 {
		return "", errPhoneWrong
	}
	return phone, ""
}

// setupStart serves the page that asks which kind to set up.
func (h *LoginMFAHandler) setupStart(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	if r.Method == http.MethodPost {
		action := r.PostFormValue("action")
		if i := setupIndex(action); i >= 0 {
			h.choose(w, id, st.Attempt, session.PendingProgress{Method: action}, mfaSetups[i].page)
			return
		}
	}
	writeMFAPage(w, http.StatusOK, setupStartPage())
}

// choose records what the user of a setup chose or typed and goes on to page.
func (h *LoginMFAHandler) choose(w http.ResponseWriter, id string, attempt uint64, pr session.PendingProgress, page string) {
	a := h.Authorize
	if !a.Sessions.SetPendingProgress(id, attempt, pr, a.now()) {
		// Another request got further with this login, which the first setup
		// page sorts out.
		page = pageSetup
	}
	redirectTo(w, page, id)
}

// setupKind serves the page name of the setup of the chosen kind.
func (h *LoginMFAHandler) setupKind(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, name string) {
	s := mfaSetups[setupIndex(st.Progress.Method)]
	data := setupKindPage(s, name, st.Progress.Phone)
	switch {
	case r.Method != http.MethodPost:
		writeMFAPage(w, http.StatusOK, data)
	case r.PostFormValue("action") == actionPick:
		redirectTo(w, pageSetup, id)
	case name == s.verify || s.page == pageSetupOTP:
		h.submitSetupCode(w, r, id, st, kindOf(s.action), data)
	case s.verify != "":
		h.submitPhone(w, r, id, st, s, data)
	default:
		// No device scans anything, so any other button goes on.
		h.enroll(w, r, id, st)
	}
}

// submitSetupCode acts on a setup page with a code field, whose kind is k.
func (h *LoginMFAHandler) submitSetupCode(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, k mfaKind, data mfaPageData) {
	if r.PostFormValue("action") == actionResendCode {
		writeMFAPage(w, http.StatusOK, data)
		return
	}
	if msg := codeError(k, r.PostFormValue("code")); msg != "" {
		data.Error = msg
		writeMFAPage(w, http.StatusBadRequest, data)
		return
	}
	h.enroll(w, r, id, st)
}

// submitPhone acts on the number typed on the first page of the setup s.
func (h *LoginMFAHandler) submitPhone(w http.ResponseWriter, r *http.Request, id string, st session.PendingState, s mfaSetup, data mfaPageData) {
	typed := r.PostFormValue("phone")
	phone, msg := cleanPhone(typed)
	if msg != "" {
		data.Error, data.Value = msg, typed
		writeMFAPage(w, http.StatusBadRequest, data)
		return
	}
	h.choose(w, id, st.Attempt, session.PendingProgress{Method: s.action, Phone: phone}, s.verify)
}

// enroll saves what the setup of st adds to its user, as active, and goes on to
// the new recovery code or finishes the login.
func (h *LoginMFAHandler) enroll(w http.ResponseWriter, r *http.Request, id string, st session.PendingState) {
	// The answer is written without the lock, so a slow client holds up no one.
	h.save(id, st, path.Base(r.URL.Path))(w, r)
}

// errUserRefused means the user of a setup may no longer log in.
var errUserRefused = errors.New("user may no longer log in")

// save is the part of enroll that runs under the lock, for a submission on the
// page name that was checked against st. It returns what writes the answer.
func (h *LoginMFAHandler) save(id string, st session.PendingState, name string) http.HandlerFunc {
	// Two submissions must not both save, and no request may see the new
	// methods before the last page is recorded.
	h.enrolling.Lock()
	defer h.enrolling.Unlock()

	a := h.Authorize
	cur, ok := a.Sessions.PendingState(id, a.now())
	if !ok || cur.Attempt != st.Attempt {
		return h.changedLogin(id)
	}
	if target := pageFor(cur, a.userMethods(*cur.User), name); target != name {
		return sendTo(target, id)
	}
	org, deletedText := st.Query.Get("organization"), errWrongCredentials
	if st.DeviceStep != "" {
		// CommitPending refuses a step that is gone.
		dev, _ := h.Activate.Devices.DeviceByStep(st.DeviceStep, a.now())
		org, deletedText = dev.OrgID, errInvalidCode
	}
	store := a.Token.MFA
	// Despite h.enrolling, a new password or a reset can end this attempt and
	// another request can choose another method or phone number, so the methods
	// are saved only while the login cannot change, and only if it is still as in
	// st. Deleting a user waits for that too, in OnUserDelete. The MFA settings
	// can change, so they are looked at again for a method.
	var code, text string // Why the user was refused.
	done, err := a.Sessions.CommitPending(id, st, a.now(), func() (lastPage string, err error) {
		if _, code, text = a.Token.userRefusal(st.User.Subject, org); code != "" {
			return "", errUserRefused
		}
		if !a.Token.current(st.User.Subject, st.User.Gen) {
			code, text = "access_denied", deletedText
			return "", errUserRefused
		}
		// Without a method there are settings, so the lookup has their key.
		key, cfg, configured := store.Lookup(a.mfaContext(*st.User))
		if len(mfaMethods(cfg, configured)) != 0 {
			return "", mfa.ErrAlreadyEnrolled
		}
		return enrollActive(store, key, st.Progress)
	})
	switch {
	case errors.Is(err, session.ErrProgressChanged):
		// The first setup page sorts out what was chosen, as in choose.
		return sendTo(pageSetup, id)
	case errors.Is(err, session.ErrNoDeviceStep):
		return h.refuse(id, st, "", errInvalidCode)
	case errors.Is(err, errUserRefused):
		return h.refuse(id, st, code, text)
	case errors.Is(err, mfa.ErrAlreadyEnrolled):
		return sendTo(pageFor(st, a.userMethods(*st.User), name), id)
	case err != nil:
		// ErrNoPending: Enroll has no other error for a user with a name.
		return h.changedLogin(id)
	case done.Progress.LastPage != "":
		return sendTo(done.Progress.LastPage, id)
	default:
		return h.logIn(done)
	}
}

// enrollActive saves the method set up in pr for key, as active. It returns the
// page that shows the new recovery code, or "" when there is none.
func enrollActive(store *mfa.Store, key string, pr session.PendingProgress) (lastPage string, err error) {
	enrolled, err := store.Enroll(key, setupAuthenticators(pr.Method, pr.Phone))
	if err != nil {
		return "", err
	}
	if !store.Activate(key, enrolled[0].ID) {
		// The settings were changed meanwhile.
		return "", mfa.ErrAlreadyEnrolled
	}
	if slices.ContainsFunc(enrolled, func(c mfa.AuthenticatorConfig) bool { return c.Type == mfa.TypeRecoveryCode }) {
		lastPage = pageSetupRecovery
	}
	return lastPage, nil
}

// refuse uses up the pending login of st, whose setup was not saved, and returns
// what answers with the given error. The user is not checked again: one who may
// log in by now would get in without the method.
func (h *LoginMFAHandler) refuse(id string, st session.PendingState, code, text string) http.HandlerFunc {
	a := h.Authorize
	st, ok := a.Sessions.FinishPending(id, st.Attempt, a.now(), func() bool { return true })
	if !ok {
		return h.changedLogin(id)
	}
	if st.DeviceStep != "" {
		h.Activate.Devices.TakeDeviceStep(st.DeviceStep, a.now())
		return func(w http.ResponseWriter, _ *http.Request) {
			writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: text})
		}
	}
	return func(w http.ResponseWriter, _ *http.Request) { a.refuseLogin(w, st.Query, code, text) }
}

// changedLogin answers for the login id that changed during the request: one
// whose session ended is back where it started.
func (h *LoginMFAHandler) changedLogin(id string) http.HandlerFunc {
	a := h.Authorize
	if st, ok := a.Sessions.PendingState(id, a.now()); ok && st.User == nil {
		return h.startAgain(id, st.Query)
	}
	return invalidLogin
}

// startAgain answers for the pending login id of the query q that has no user:
// it goes back to the password, or to the stand-in page.
func (h *LoginMFAHandler) startAgain(id string, q url.Values) http.HandlerFunc {
	location := h.Authorize.startLocation(loginPageName, socialPageName, id, q)
	return func(w http.ResponseWriter, _ *http.Request) { writeRedirect(w, location) }
}

// invalidLogin answers for a login that is unknown, used or expired.
func invalidLogin(w http.ResponseWriter, _ *http.Request) {
	renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
}

// sendTo is redirectTo as an answer to write later.
func sendTo(location, id string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { redirectTo(w, location, id) }
}
