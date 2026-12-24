package authapi

import (
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/session"
)

// socialPagePath is relative, like loginPagePath.
const socialPagePath = "u/" + socialPageName

// SocialPageHandler serves /u/social, which stands in for the page of a social
// or enterprise provider. It works on the same pending login as the login page.
type SocialPageHandler struct {
	Login *LoginPageHandler
}

// socialLogin is a pending login and the connection it goes through.
type socialLogin struct {
	id                   string
	q                    url.Values
	connection, strategy string
}

// ServeHTTP renders the form on GET and finishes or cancels the login on POST.
func (h *SocialPageHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

// pending returns the login named by the request, or writes the error page.
func (h *SocialPageHandler) pending(w http.ResponseWriter, r *http.Request) (l socialLogin, ok bool) {
	if l.id, l.q, ok = h.Login.pending(w, r); !ok {
		return l, false
	}
	l.connection = r.URL.Query().Get("connection")
	if l.strategy, ok = h.Login.Authorize.externalConnection(l.connection); !ok {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
	}
	return l, ok
}

func (h *SocialPageHandler) get(w http.ResponseWriter, r *http.Request) {
	if l, ok := h.pending(w, r); ok {
		renderSocialPage(w, http.StatusOK, l, l.q.Get("login_hint"), "")
	}
}

// post logs in whoever the typed email names: any valid one is accepted unless
// a failure rule matches it.
func (h *SocialPageHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	h.Login.Authorize.resetting.RLock()
	defer h.Login.Authorize.resetting.RUnlock()
	l, ok := h.pending(w, r)
	if !ok {
		return
	}
	if r.PostFormValue("action") == "cancel" {
		h.cancel(w, l.id)
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	// A refused attempt re-renders and leaves the transaction usable.
	msg := emailRefusal(email)
	if msg == "" {
		// A button's login has no connection in q, and rules may match on it.
		q := maps.Clone(l.q)
		q.Set("connection", l.connection)
		msg = h.Login.ruleError(q, email, errSignupFailed)
	}
	if msg != "" {
		renderSocialPage(w, http.StatusBadRequest, l, email, msg)
		return
	}
	u, err := h.user(l, email)
	if err != nil {
		renderSocialPage(w, http.StatusBadRequest, l, email, signupErrText(err))
		return
	}
	h.Login.passed(w, r, l.id, l.q, u)
}

// cancel ends the pending login and tells the app the user refused.
func (h *SocialPageHandler) cancel(w http.ResponseWriter, id string) {
	a := h.Login.Authorize
	q, ok := a.Sessions.TakePending(id, a.now())
	if !ok {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	a.refuseLogin(w, q, "access_denied", "User did not authorize the request")
}

// user is who logs in with email through the connection of l. With the store on
// the user is found or created there; without it nothing is remembered.
func (h *SocialPageHandler) user(l socialLogin, email string) (session.PendingUser, error) {
	token := h.Login.Authorize.Token
	var subject string
	var stored *mgmtstore.LoginUser
	if token != nil && token.Mgmt != nil {
		su, err := token.Mgmt.ExternalUser(l.connection, l.strategy, email)
		if err != nil {
			return session.PendingUser{}, err
		}
		subject, stored = su.UserID, &su
	} else {
		subject = mgmtstore.ExternalSubject(l.connection, l.strategy, email)
	}
	return session.PendingUser{
		Subject: subject, Login: email, Connection: l.connection,
		Stored: stored != nil, Gen: token.loginGen(subject, stored),
	}, nil
}

var socialPageTmpl = template.Must(template.New("social").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Continue with {{.Connection}}</title>
<style>
` + pageCSS + `</style>
</head>
<body>
<main>
<h1>Continue with {{.Connection}}</h1>
<p>to continue to {{.Client}}</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<label for="email">Email address</label>
<input id="email" name="email" type="text" value="{{.Email}}" autocomplete="email" autofocus>
<button type="submit" name="action" value="default">Continue</button>
<button type="submit" name="action" value="cancel" class="alt">Cancel</button>
</form>
<p class="hint">This is a mock: any email works.</p>
</main>
</body>
</html>
`))

// renderSocialPage writes the stand-in form, with errMsg above the field when set.
func renderSocialPage(w http.ResponseWriter, status int, l socialLogin, email, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = socialPageTmpl.Execute(w, struct{ Connection, Client, Email, Error string }{
		l.connection, l.q.Get("client_id"), email, errMsg,
	})
}
