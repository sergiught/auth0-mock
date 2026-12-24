package authapi

import (
	"net/http"
	"strings"
)

// SignupPagePath is relative, like loginPagePath.
const signupPagePath = "u/signup"

const (
	errSignupEmailEmpty = "Please enter an email address"
	errSignupFailed     = "Something went wrong, please try again later"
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

func (h *SignupPageHandler) post(w http.ResponseWriter, r *http.Request) {
	id, q, ok := h.Login.pending(w, r)
	if !ok {
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	msg := errSignupFailed
	if email == "" {
		msg = errSignupEmailEmpty
	}
	renderSignupPage(w, http.StatusBadRequest, id, q.Get("client_id"), email, msg)
}

// renderSignupPage writes the sign-up form, with errMsg above the fields when set.
func renderSignupPage(w http.ResponseWriter, status int, state, clientID, email, errMsg string) {
	writeLoginPage(w, status, loginPageData{
		Form: true, Signup: true, State: state, Client: clientID, Username: email, Error: errMsg,
	})
}
