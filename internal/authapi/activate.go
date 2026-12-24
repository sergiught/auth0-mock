package authapi

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/session"
)

// errInvalidCode is shown when a user code or activation step is unusable.
const errInvalidCode = "Invalid or expired code"

// ActivateHandler serves the device activation page at /activate.
type ActivateHandler struct {
	Authorize *AuthorizeHandler
	Devices   *session.Store
}

// ServeHTTP renders the code form or a confirm step on GET and runs the activation steps on POST.
func (h *ActivateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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

// get renders the code form, or, given the state an MFA page came back with,
// the confirm page of that step.
func (h *ActivateHandler) get(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		writeActivate(w, http.StatusOK, activateData{View: "code", Code: q.Get("user_code")})
		return
	}
	dev, ok := h.Devices.DeviceByStep(state, h.Authorize.now())
	if !ok || dev.Subject == "" {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
		return
	}
	writeActivate(w, http.StatusOK, activateData{View: "confirm", State: state, Code: dev.UserCode})
}

func (h *ActivateHandler) post(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
		return
	}
	h.Authorize.resetting.RLock()
	defer h.Authorize.resetting.RUnlock()
	state, action := r.PostFormValue("state"), r.PostFormValue("action")
	switch {
	case state == "":
		h.code(w, r)
	case action == "default":
		h.login(w, r, state)
	case action == "confirm" || action == "cancel":
		h.decide(w, state, action == "confirm")
	default:
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
	}
}

func (h *ActivateHandler) code(w http.ResponseWriter, r *http.Request) {
	typed := r.PostFormValue("code")
	now := h.Authorize.now()
	dev, ok := h.Devices.DeviceByUserCode(typed, now)
	if !ok {
		writeActivate(w, http.StatusBadRequest, activateData{View: "code", Code: typed, Error: errInvalidCode})
		return
	}
	if _, login, live := h.Authorize.liveLogin(r); live {
		if status, _, text := h.Authorize.Token.userRefusal(login.Subject, dev.OrgID); status != 0 {
			writeActivate(w, http.StatusBadRequest, activateData{View: "code", Code: typed, Error: text})
			return
		}
		step, ok := h.Devices.SetDeviceStepFor(dev.DeviceCode, session.DeviceLogin{
			Subject: login.Subject, Email: login.Email(), Stored: login.Stored, AuthTime: login.AuthTime, Gen: login.Gen,
		}, now)
		if !ok {
			writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
			return
		}
		writeActivate(w, http.StatusOK, activateData{View: "confirm", State: step, Code: dev.UserCode})
		return
	}
	step, ok := h.Devices.SetDeviceStep(dev.DeviceCode, "", time.Time{}, 0, now)
	if !ok {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
		return
	}
	writeActivate(w, http.StatusOK, activateData{View: "login", State: step, Client: dev.ClientID})
}

func (h *ActivateHandler) login(w http.ResponseWriter, r *http.Request, state string) {
	a := h.Authorize
	now := a.now()
	dev, ok := h.Devices.DeviceByStep(state, now)
	if !ok || dev.Subject != "" {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	fail := func(msg string) {
		writeActivate(w, http.StatusBadRequest, activateData{View: "login", State: state, Client: dev.ClientID, Username: username, Error: msg})
	}
	if username == "" {
		fail(errEmailRequired)
		return
	}
	if r.PostFormValue("password") == "" {
		fail(errPasswordRequired)
		return
	}
	if a.Errors != nil {
		q := url.Values{
			"client_id": {dev.ClientID}, "audience": {dev.Audience}, "scope": {dev.Scope}, "username": {username},
		}
		if rule := a.Errors.Find(q); rule != nil {
			msg := rule.ErrorDescription
			if msg == "" {
				msg = errWrongLogin
			}
			fail(msg)
			return
		}
	}
	subject := username
	var stored *mgmtstore.LoginUser
	if a.Token != nil {
		u, found, failure := a.Token.storedLogin(passwordConnection, username, r.PostFormValue("password"))
		if failure != nil {
			writeActivate(w, http.StatusOK, activateData{View: "login", State: state, Client: dev.ClientID, Username: username, Error: failure.desc})
			return
		}
		if found {
			subject, stored = u.UserID, &u
		}
		// A stored user who is not a member of the device's organization
		// cannot log in; the step stays usable.
		if status, _, text := a.Token.userRefusal(subject, dev.OrgID); status != 0 {
			writeActivate(w, http.StatusOK, activateData{View: "login", State: state, Client: dev.ClientID, Username: username, Error: text})
			return
		}
	}
	u := session.PendingUser{
		Subject: subject, Login: username,
		Stored: stored != nil, Gen: a.Token.loginGen(subject, stored),
	}
	if a.mfaNeeded(u) {
		h.askForCode(w, state, u)
		return
	}
	dev, next, refusal := h.passLogin(w, r, state, u, false, a.now())
	if refusal != "" {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: refusal})
		return
	}
	writeActivate(w, http.StatusOK, activateData{View: "confirm", State: next, Code: dev.UserCode})
}

// askForCode sends u, who passed the password on the step, to their first MFA
// page. The step is not used up until MFA is passed.
func (h *ActivateHandler) askForCode(w http.ResponseWriter, step string, u session.PendingUser) {
	a := h.Authorize
	id := a.Sessions.StartDeviceLogin(step, u, a.now().Add(pendingLoginTTL))
	redirectTo(w, "u/"+a.firstPage(u), id)
}

// passLogin ends the login step of an activation for u, who authenticated at
// authTime, with or without MFA: it takes step, refuses a user who may no
// longer log in, starts the browser session and returns the device with its
// confirm step. On refusal it returns the text to show.
func (h *ActivateHandler) passLogin(w http.ResponseWriter, r *http.Request, step string, u session.PendingUser, mfa bool, authTime time.Time) (dev session.Device, next, refusal string) {
	a := h.Authorize
	now := a.now()
	dev, ok := h.Devices.TakeDeviceStep(step, now)
	if !ok {
		return dev, "", errInvalidCode
	}
	if status, _, text := a.Token.userRefusal(u.Subject, dev.OrgID); status != 0 {
		return dev, "", text
	}
	if !a.Token.current(u.Subject, u.Gen) {
		return dev, "", errInvalidCode
	}
	a.Token.recordStoredLogin(r, u.Subject, u.Stored, u.Gen)
	login := session.Login{Subject: u.Subject, Name: u.Login, Connection: u.Connection, Stored: u.Stored, AuthTime: authTime, Gen: u.Gen}
	a.startSession(w, r, login)
	next, ok = h.Devices.SetDeviceStepFor(dev.DeviceCode, session.DeviceLogin{
		Subject: u.Subject, Email: login.Email(), Stored: u.Stored, MFA: mfa, AuthTime: authTime, Gen: u.Gen,
	}, now)
	if !ok {
		return dev, "", errInvalidCode
	}
	return dev, next, ""
}

func (h *ActivateHandler) decide(w http.ResponseWriter, state string, confirm bool) {
	dev, ok := h.Devices.TakeDeviceStep(state, h.Authorize.now())
	if !ok || dev.Subject == "" {
		writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
		return
	}
	if confirm {
		// A user deleted or created again since the login cannot approve.
		if !h.Authorize.Token.current(dev.Subject, dev.Gen) {
			writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: errInvalidCode})
			return
		}
		// Blocked, or removed from the organization, since the login.
		if status, _, text := h.Authorize.Token.userRefusal(dev.Subject, dev.OrgID); status != 0 {
			writeActivate(w, http.StatusBadRequest, activateData{View: "error", Error: text})
			return
		}
		h.Devices.ApproveDevice(dev.DeviceCode, dev.Subject, dev.AuthTime, dev.Gen)
		writeActivate(w, http.StatusOK, activateData{View: "done"})
		return
	}
	h.Devices.DenyDevice(dev.DeviceCode)
	writeActivate(w, http.StatusOK, activateData{View: "cancelled"})
}

type activateData struct {
	View                          string
	State, Code, Client, Username string
	Error                         string
}

var activateTmpl = template.Must(template.New("activate").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Activate your device</title>
<style>
` + pageCSS + `</style>
</head>
<body>
<main>
{{if eq .View "code"}}<h1>Activate your device</h1>
<p>Enter the code displayed on your device</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<label for="code">Code</label>
<input id="code" name="code" type="text" value="{{.Code}}" autofocus>
<button type="submit" name="action" value="default">Continue</button>
</form>{{else if eq .View "login"}}<h1>Log in</h1>
<p>to continue to {{.Client}}</p>
<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}
<input type="hidden" name="state" value="{{.State}}">
<label for="username">Email address</label>
<input id="username" name="username" type="text" value="{{.Username}}" autocomplete="username" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit" name="action" value="default">Continue</button>
</form>{{else if eq .View "confirm"}}<h1>Device Confirmation</h1>
<p>Please confirm this is the code displayed on your device</p>
<p><strong>{{.Code}}</strong></p>
<form method="POST" action="">
<input type="hidden" name="state" value="{{.State}}">
<button type="submit" name="action" value="confirm">Confirm</button>
<button type="submit" name="action" value="cancel">Cancel</button>
</form>{{else if eq .View "done"}}<h1>Congratulations, you're all set!</h1>
<p>Your device is now connected.</p>{{else if eq .View "cancelled"}}<h1>Device activation cancelled</h1>
<p>Your device was not connected.</p>{{else}}<h1>Error</h1>
<div class="error" role="alert">{{.Error}}</div>{{end}}
</main>
</body>
</html>
`))

func writeActivate(w http.ResponseWriter, status int, data activateData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = activateTmpl.Execute(w, data)
}
