package authapi

import (
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/sergiught/auth0-mock/internal/session"
)

const (
	// ResetVerifyPath is relative, like loginPagePath.
	resetVerifyPath = "u/reset-verify"
	// PasswordResetTTL is how long a reset link works on the mock clock.
	passwordResetTTL = 5 * 24 * time.Hour
)

const (
	errResetEmpty    = "Enter a new password."
	errResetNoRepeat = "New password confirmation is missing"
	errResetMismatch = "Passwords don't match"
)

// ResetRequestHandler serves /u/reset-password/request, which asks whose
// password to reset and shows the link instead of sending it. It works on the
// same pending login as the login page.
type ResetRequestHandler struct {
	Login *LoginPageHandler
}

// ServeHTTP renders the form on GET and makes the link on POST.
func (h *ResetRequestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func (h *ResetRequestHandler) get(w http.ResponseWriter, r *http.Request) {
	id, q, ok := h.Login.pending(w, r)
	if !ok {
		return
	}
	writeResetPage(w, http.StatusOK, resetPageData{
		Ask: true, State: id, Client: q.Get("client_id"), Email: r.URL.Query().Get("username"),
	})
}

// post accepts any email, so the page does not tell who is stored.
func (h *ResetRequestHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	id, q, ok := h.Login.pending(w, r)
	if !ok {
		return
	}
	email := strings.TrimSpace(r.PostFormValue("username"))
	if email == "" {
		writeResetPage(w, http.StatusBadRequest, resetPageData{
			Ask: true, State: id, Client: q.Get("client_id"), Error: errSignupEmailEmpty,
		})
		return
	}
	a := h.Login.Authorize
	reset := session.PasswordReset{Email: email, Login: id, ExpiresAt: a.now().Add(passwordResetTTL)}
	if a.Token != nil {
		if u, found := a.Token.Mgmt.FindLoginUser(passwordConnection, email); found {
			reset.UserID, reset.Gen = u.UserID, u.Gen
		}
	}
	writeResetPage(w, http.StatusOK, resetPageData{Email: email, Ticket: a.Sessions.StartPasswordReset(reset)})
}

// ResetVerifyHandler serves /u/reset-verify, where a reset link leads.
type ResetVerifyHandler struct {
	Login *LoginPageHandler
}

// ServeHTTP renders the form on GET and sets the password on POST.
func (h *ResetVerifyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func (h *ResetVerifyHandler) get(w http.ResponseWriter, r *http.Request) {
	a := h.Login.Authorize
	if _, status := a.Sessions.PasswordReset(r.URL.Query().Get("ticket"), a.now()); status != session.ResetFound {
		renderResetError(w, status)
		return
	}
	writeResetPage(w, http.StatusOK, resetPageData{Change: true})
}

func (h *ResetVerifyHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderResetError(w, session.ResetUnknown)
		return
	}
	a := h.Login.Authorize
	ticket := r.URL.Query().Get("ticket")
	if _, status := a.Sessions.PasswordReset(ticket, a.now()); status != session.ResetFound {
		renderResetError(w, status)
		return
	}
	password := r.PostFormValue("password-reset")
	if msg := passwordError(password, r.PostFormValue("re-enter-password")); msg != "" {
		writeResetPage(w, http.StatusBadRequest, resetPageData{Change: true, Error: msg})
		return
	}
	reset, status := h.change(ticket, password)
	if status != session.ResetFound {
		renderResetError(w, status)
		return
	}
	var done resetPageData
	if q, ok := a.Sessions.Pending(reset.Login, a.now()); ok {
		done.State, done.Client = reset.Login, q.Get("client_id")
	}
	writeResetPage(w, http.StatusOK, done)
}

// change uses up the link ticket, sets the password of its user and ends their
// logins, with no login or other reset under way. The status is ResetUnknown
// when that user is gone.
func (h *ResetVerifyHandler) change(ticket, password string) (session.PasswordReset, session.ResetStatus) {
	a := h.Login.Authorize
	a.resetting.Lock()
	defer a.resetting.Unlock()
	reset, status := a.Sessions.TakePasswordReset(ticket, a.now())
	if status != session.ResetFound {
		return reset, status
	}
	if reset.UserID != "" && !a.Token.Mgmt.SetPassword(reset.UserID, reset.Gen, password, reset.VerifyEmail) {
		return reset, session.ResetUnknown
	}
	a.Sessions.EndLogins(reset.UserID, reset.Gen)
	return reset, status
}

// passwordError is the text that refuses the two typed passwords, or "".
func passwordError(password, again string) string {
	switch {
	case password == "":
		return errResetEmpty
	case again == "":
		return errResetNoRepeat
	case password != again:
		return errResetMismatch
	}
	return ""
}

// resetPageData picks the page: Ask the email form, Change the password form,
// Ticket the link, and none of them the success page.
type resetPageData struct {
	Ask, Change                         bool
	State, Client, Email, Ticket, Error string
	Invalid, Expired                    bool
}

// renderResetError writes the page for a link that cannot be used.
func renderResetError(w http.ResponseWriter, status session.ResetStatus) {
	expired := status == session.ResetExpired
	writeResetPage(w, http.StatusBadRequest, resetPageData{Expired: expired, Invalid: !expired})
}

func writeResetPage(w http.ResponseWriter, status int, data resetPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = resetPageTmpl.Execute(w, data)
}

var resetPageTmpl = template.Must(template.New("reset").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{if or .Ask .Change}}Reset your password{{else if .Ticket}}Check your email{{else if or .Invalid .Expired}}Password reset error{{else}}Password reset successful{{end}}</title>
<style>
` + pageCSS + `</style>
</head>
<body>
<main>
{{if .Ask}}<h1>Forgot Your Password?</h1>
<p>Enter your email address and we will send you instructions to reset your password.</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<label for="username">Email address</label>
<input id="username" name="username" type="text" value="{{.Email}}" autocomplete="username" autofocus>
<button type="submit" name="action" value="default">Continue</button>
</form>
<p class="hint"><a href="../login?state={{.State}}">Back to {{.Client}}</a></p>
{{- else if .Change}}<h1>Change Your Password</h1>
<p>Enter a new password below to change your password.</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<label for="password-reset">New password</label>
<input id="password-reset" name="password-reset" type="password" autocomplete="new-password" autofocus>
<label for="re-enter-password">Re-enter new password</label>
<input id="re-enter-password" name="re-enter-password" type="password" autocomplete="new-password">
<button type="submit" name="action" value="default">Reset password</button>
</form>
{{- else if .Ticket}}<h1>Check Your Email</h1>
<p>Please check the email address {{.Email}} for instructions to reset your password.</p>
<p>This is a mock: no email is sent.</p>
<p><a href="../reset-verify?ticket={{.Ticket}}">Open the reset link.</a></p>
{{- else if .Expired}}<h1>Link Expired</h1>
<p>To reset your password, return to the login page and select "Forgot Your Password" to send a new email.</p>
{{- else if .Invalid}}<h1>Invalid Link</h1>
<p>This link has already been used. To reset your password, return to the login page and select "Forgot Your Password" to send a new email.</p>
{{- else}}<h1>Password Changed!</h1>
<p>Your password has been changed successfully.</p>
{{- if .State}}
<p class="hint"><a href="login?state={{.State}}">Back to {{.Client}}</a></p>{{end}}{{end}}
</main>
</body>
</html>
`))
