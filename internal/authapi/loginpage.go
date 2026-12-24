package authapi

import (
	"html/template"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/session"
)

const (
	// LoginPagePath is the login page path, relative so that a /ns/<id>/
	// prefix on /authorize carries over to it.
	loginPagePath = "u/login"
	// ErrInvalidLogin is shown when the transaction id is unknown, used or expired.
	errInvalidLogin = "Invalid or expired login"
	// PendingLoginTTL is how long a login page link stays valid on the mock clock.
	pendingLoginTTL = 10 * time.Minute
)

// LoginPageHandler serves the opt-in login page at /u/login.
type LoginPageHandler struct {
	Authorize *AuthorizeHandler
}

// ServeHTTP renders the form on GET and finishes the login on POST.
func (h *LoginPageHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

func (h *LoginPageHandler) get(w http.ResponseWriter, r *http.Request) {
	id, q, ok := h.pending(w, r)
	if !ok {
		return
	}
	h.renderLoginPage(w, http.StatusOK, id, q.Get("client_id"), q.Get("login_hint"), "")
}

// pending returns the login named by state, or writes the error page.
func (h *LoginPageHandler) pending(w http.ResponseWriter, r *http.Request) (id string, q url.Values, ok bool) {
	a := h.Authorize
	id = r.URL.Query().Get("state")
	if a.Sessions != nil {
		q, ok = a.Sessions.Pending(id, a.now())
	}
	if !ok {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
	}
	return id, q, ok
}

// errWrongLogin is shown when a failure rule matches and has no description.
const errWrongLogin = "Wrong email or password."

// The messages shown for empty login fields, shared with the /activate page.
const (
	errEmailRequired    = "Email is required"
	errPasswordRequired = "Password is required"
)

// post checks the password: any non-empty credentials are accepted unless a
// failure rule matches the typed username. It then finishes the login, or asks
// for an MFA code first.
func (h *LoginPageHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	h.Authorize.resetting.RLock()
	defer h.Authorize.resetting.RUnlock()
	id, q, ok := h.pending(w, r)
	if !ok {
		return
	}
	client := q.Get("client_id")
	username := strings.TrimSpace(r.PostFormValue("username"))
	// A failed attempt re-renders and leaves the transaction usable.
	if username == "" {
		h.renderLoginPage(w, http.StatusBadRequest, id, client, username, errEmailRequired)
		return
	}
	if r.PostFormValue("password") == "" {
		h.renderLoginPage(w, http.StatusBadRequest, id, client, username, errPasswordRequired)
		return
	}
	if msg := h.ruleError(q, username, errWrongLogin); msg != "" {
		h.renderLoginPage(w, http.StatusBadRequest, id, client, username, msg)
		return
	}
	u, refusal := h.checkPassword(username, r.PostFormValue("password"))
	if refusal != "" {
		h.renderLoginPage(w, http.StatusOK, id, client, username, refusal)
		return
	}
	h.passed(w, r, id, q, u)
}

// ruleError is the text of the failure rule that matches q with username,
// fallback when the rule has none, or "" when no rule matches.
func (h *LoginPageHandler) ruleError(q url.Values, username, fallback string) string {
	a := h.Authorize
	if a.Errors == nil {
		return ""
	}
	withUser := maps.Clone(q)
	withUser.Set("username", username)
	rule := a.Errors.Find(withUser)
	if rule == nil {
		return ""
	}
	if rule.ErrorDescription == "" {
		return fallback
	}
	return rule.ErrorDescription
}

// checkPassword checks username and password against the stored users. It
// returns who passed, or the text that refuses them.
func (h *LoginPageHandler) checkPassword(username, password string) (u session.PendingUser, refusal string) {
	a := h.Authorize
	subject := username
	var stored *mgmtstore.LoginUser
	if a.Token != nil {
		su, found, failure := a.Token.storedLogin(passwordConnection, username, password)
		if failure != nil {
			return u, failure.desc
		}
		if found {
			subject, stored = su.UserID, &su
		}
	}
	return session.PendingUser{
		Subject: subject, Login: username,
		Stored: stored != nil, Gen: a.Token.loginGen(subject, stored),
	}, ""
}

// passed goes on for u, who passed the password of the login id with the
// /authorize query q: to a code page, back to the app with a refusal, or in.
func (h *LoginPageHandler) passed(w http.ResponseWriter, r *http.Request, id string, q url.Values, u session.PendingUser) {
	a := h.Authorize
	// A refused user hears so at once, not after a code.
	_, code, text := a.Token.userRefusal(u.Subject, q.Get("organization"))
	if code == "" && a.codeNeeded(q, u) {
		h.askForCode(w, id, u)
		return
	}
	q, ok := a.Sessions.TakePending(id, a.now())
	if !ok {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	// Not checked again: a user who may log in by now would get in without MFA.
	if code != "" {
		a.refuseLogin(w, q, code, text)
		return
	}
	a.finishLogin(w, r, q, u, a.now(), false)
}

// refuseLogin answers the app of the /authorize query q, from a page under /u/,
// with the given error.
func (h *AuthorizeHandler) refuseLogin(w http.ResponseWriter, q url.Values, code, text string) {
	if u, mode, _, _, ok := h.target(w, q); ok {
		deliver(w, fromLoginPage(u), mode, errorParams(code, text, q.Get("state")))
	}
}

// askForCode keeps the login id pending and sends u, who passed the password,
// to their first MFA page.
func (h *LoginPageHandler) askForCode(w http.ResponseWriter, id string, u session.PendingUser) {
	a := h.Authorize
	if !a.Sessions.SetPendingUser(id, u, a.now()) {
		renderLoginError(w, http.StatusBadRequest, errInvalidLogin)
		return
	}
	redirectTo(w, a.firstPage(u), id)
}

// fromLoginPage rewrites a path-relative redirect so it resolves from
// u/login the way it did from /authorize, one level up. Keeping it relative
// preserves any /ns/<id>/ prefix the browser is under.
func fromLoginPage(u *url.URL) *url.URL {
	if u.Scheme != "" || u.Host != "" || strings.HasPrefix(u.EscapedPath(), "/") {
		return u
	}
	c := *u
	if c.Path == "" {
		c.Path, c.RawPath = "../authorize", ""
		return &c
	}
	c.Path = "../" + c.Path
	if c.RawPath != "" {
		c.RawPath = "../" + c.RawPath
	}
	return &c
}

var loginPageTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{if .Signup}}Sign up{{else}}Log in{{end}}</title>
<style>
` + pageCSS + `</style>
</head>
<body>
<main>
{{if .Form}}<h1>{{if .Signup}}Sign up{{else}}Log in{{end}}</h1>
<p>to continue to {{.Client}}</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
{{if .Signup}}<label for="email">Email address</label>
<input id="email" name="email" type="text" value="{{.Username}}" autocomplete="email" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="new-password">
{{else}}<label for="username">Email address</label>
<input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<p class="hint"><a href="reset-password/request?state={{.State}}{{if .Username}}&amp;username={{.Username}}{{end}}">Forgot password?</a></p>
{{end}}<button type="submit" name="action" value="default">Continue</button>
</form>
{{range .Connections}}<form method="GET" action="social">
<input type="hidden" name="state" value="{{$.State}}">
<input type="hidden" name="connection" value="{{.}}">
<button type="submit" class="alt">Continue with {{.}}</button>
</form>
{{end}}{{if .Signup}}<p class="hint">Already have an account? <a href="login?state={{.State}}">Log in</a></p>
{{- else}}<p class="hint">Don't have an account? <a href="signup?state={{.State}}">Sign up</a></p>{{end}}{{else}}<h1>Error</h1>
<div class="error" role="alert">{{.Error}}</div>{{end}}
</main>
</body>
</html>
`))

// renderLoginPage writes the login form, with errMsg above the fields when set
// and a button for each stored social or enterprise connection. Escaping is left
// to html/template.
func (h *LoginPageHandler) renderLoginPage(w http.ResponseWriter, status int, state, clientID, username, errMsg string) {
	var connections []string
	if token := h.Authorize.Token; token != nil {
		connections = token.Mgmt.ExternalConnections()
	}
	writeLoginPage(w, status, loginPageData{
		Form: true, State: state, Client: clientID, Username: username, Error: errMsg, Connections: connections,
	})
}

// renderLoginError writes a bare error page with no form, for an unusable transaction.
func renderLoginError(w http.ResponseWriter, status int, errMsg string) {
	writeLoginPage(w, status, loginPageData{Error: errMsg})
}

type loginPageData struct {
	Form, Signup                   bool
	State, Client, Username, Error string
	Connections                    []string
}

func writeLoginPage(w http.ResponseWriter, status int, data loginPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = loginPageTmpl.Execute(w, data)
}

// pageCSS is the stylesheet shared by the login, MFA and activate pages.
const pageCSS = `body{font-family:system-ui,sans-serif;background:#f4f5f7;margin:0;display:flex;justify-content:center;padding:48px 16px}
main{background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.12);padding:32px;width:100%;max-width:360px}
h1{margin:0 0 8px;font-size:24px}
p{margin:0 0 20px;color:#555}
label{display:block;margin:12px 0 4px;font-size:14px}
input{box-sizing:border-box;width:100%;padding:10px;border:1px solid #bbb;border-radius:4px;font-size:16px}
button{margin-top:20px;width:100%;padding:12px;border:0;border-radius:4px;background:#1f2933;color:#fff;font-size:16px;cursor:pointer}
.error{color:#b00020;margin:0 0 12px}
.alt{background:#fff;color:#1f2933;border:1px solid #bbb}
.check input{width:auto;margin-right:8px}
.hint{margin:20px 0 0;font-size:13px}
`
