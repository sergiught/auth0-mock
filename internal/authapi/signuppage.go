package authapi

import (
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"strings"

	"github.com/sergiught/auth0-mock/internal/mgmtstore"
)

// signupPagePath is relative, like loginPagePath.
const signupPagePath = "u/signup"

const (
	errSignupEmailEmpty = "Please enter an email address"
	errSignupEmailBad   = "Email is not valid."
	errSignupUserExists = "The user already exists."
	errSignupFailed     = "Something went wrong, please try again later"
	errTooManyUsers     = "Too many users in the mock store"
)

// SignupPageHandler serves the sign-up page at /u/signup. It works on the same
// pending login as the login page.
type SignupPageHandler struct {
	Login *LoginPageHandler
}

// ServeHTTP renders the form on GET and checks it on POST.
func (h *SignupPageHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.get(w, r)
	case http.MethodPost:
		h.post(w, r)
	default:
		w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *SignupPageHandler) get(w http.ResponseWriter, r *http.Request) {
	id, q, ok := h.Login.pending(w, r)
	if !ok {
		return
	}
	renderSignupPage(w, http.StatusOK, id, q.Get("client_id"), q.Get("login_hint"), "")
}

// post signs up the typed email and logs it in. With the store on it creates
// the user first; without it nothing is remembered.
func (h *SignupPageHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	h.Login.Authorize.resetting.RLock()
	defer h.Login.Authorize.resetting.RUnlock()
	id, q, ok := h.Login.pending(w, r)
	if !ok {
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	// A refused attempt re-renders and leaves the transaction usable.
	refuse := func(msg string) {
		renderSignupPage(w, http.StatusBadRequest, id, q.Get("client_id"), email, msg)
	}
	if msg := h.refusal(q, email, password); msg != "" {
		refuse(msg)
		return
	}
	if token := h.Login.Authorize.Token; token != nil && token.Mgmt != nil {
		fields := map[string]any{"connection": passwordConnection, "email": email, "password": password}
		if _, err := token.Mgmt.SignupUser(fields); err != nil {
			refuse(signupErrText(err))
			return
		}
	}
	u, msg := h.Login.checkPassword(email, password)
	if msg != "" {
		refuse(msg)
		return
	}
	h.Login.passed(w, r, id, q, u)
}

// refusal is the text that refuses the form before any user is created, or "".
func (h *SignupPageHandler) refusal(q url.Values, email, password string) string {
	if msg := emailRefusal(email); msg != "" {
		return msg
	}
	if password == "" {
		return errPasswordRequired
	}
	return h.Login.ruleError(q, email, errSignupFailed)
}

// emailRefusal is the text that refuses email as an address, or "".
func emailRefusal(email string) string {
	if email == "" {
		return errSignupEmailEmpty
	}
	// ParseAddress also takes forms like "Jane <jane@example.com>".
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
		return errSignupEmailBad
	}
	return ""
}

// signupErrText is the text that shows why the store refused to create a user.
func signupErrText(err error) string {
	switch {
	case errors.Is(err, mgmtstore.ErrUserExists):
		return errSignupUserExists
	case mgmtstore.IsLimit(err):
		return errTooManyUsers
	}
	return errSignupFailed
}

// renderSignupPage writes the sign-up form, with errMsg above the fields when set.
func renderSignupPage(w http.ResponseWriter, status int, state, clientID, email, errMsg string) {
	writeLoginPage(w, status, loginPageData{
		Form: true, Signup: true, State: state, Client: clientID, Username: email, Error: errMsg,
	})
}
