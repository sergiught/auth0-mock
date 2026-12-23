package authapi

import (
	"html/template"
	"net/http"
	"slices"
	"strings"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

// mfaMethod is a kind of second factor a user has, with the text its page shows.
type mfaMethod struct {
	mfaKind
	shown string // The mfaKind.text with the authenticator's name, or its noName, filled in.
}

func newMFAMethod(k mfaKind, name string) mfaMethod {
	if name == "" {
		name = k.noName
	}
	return mfaMethod{mfaKind: k, shown: strings.Replace(k.text, "%s", name, 1)}
}

// mfaMethods lists the methods of a user: every kind for one without MFA
// settings, else one per kind with an active authenticator, in the order of the
// user's list and with the recovery code last.
func mfaMethods(cfg mfa.UserConfig, configured bool) []mfaMethod {
	var methods []mfaMethod
	if !configured {
		for _, k := range mfaKinds {
			methods = append(methods, newMFAMethod(k, ""))
		}
		return methods
	}
	var recovery []mfaMethod
	seen := make(map[string]bool)
	for _, a := range cfg.Authenticators {
		if a.Active != nil && !*a.Active {
			continue
		}
		i := slices.IndexFunc(mfaKinds, func(k mfaKind) bool { return k.typ == a.Type && k.channel == a.OOBChannel })
		if i < 0 || seen[mfaKinds[i].page] {
			continue
		}
		seen[mfaKinds[i].page] = true
		m := newMFAMethod(mfaKinds[i], a.Name)
		if a.Type == mfa.TypeRecoveryCode {
			recovery = append(recovery, m)
			continue
		}
		methods = append(methods, m)
	}
	return append(methods, recovery...)
}

// mfaButton is one submit button of an MFA page, all named "action".
type mfaButton struct {
	Action, Label string
	Alt           bool // Drawn as a secondary button.
}

// mfaPageData is what one MFA page shows; empty fields are left out.
type mfaPageData struct {
	Title, Text         string
	Shown               string // A code to copy, in bold.
	Field, Label, Value string // The one text field: its name and id, label and value.
	Check               string // The label of the "saved" checkbox.
	Buttons             []mfaButton
	Error, Hint         string
}

// challengePage asks for the factor m; methods are all the user has.
func challengePage(m mfaMethod, methods []mfaMethod) mfaPageData {
	data := mfaPageData{Title: titleChallenge, Text: m.shown, Hint: m.hint}
	if m.page == pagePush {
		data.Buttons = []mfaButton{
			{Action: actionContinue, Label: buttonResponded},
			{Action: actionResendPush, Label: m.resend, Alt: true},
		}
		if slices.ContainsFunc(methods, func(o mfaMethod) bool { return o.typ == mfa.TypeOTP }) {
			data.Buttons = append(data.Buttons, mfaButton{Action: actionEnterOTP, Label: buttonEnterOTP, Alt: true})
		}
	} else {
		data.Field, data.Label = "code", m.label
		data.Buttons = []mfaButton{{Action: actionDefault, Label: buttonContinue}}
		if m.resend != "" {
			data.Buttons = append(data.Buttons, mfaButton{Action: actionResendCode, Label: m.resend, Alt: true})
		}
	}
	if len(methods) > 1 {
		data.Buttons = append(data.Buttons, mfaButton{Action: actionPick, Label: buttonPick, Alt: true})
	}
	return data
}

// newCodePage shows the new recovery code after one was used.
func newCodePage() mfaPageData { return saveCodePage(actionDefault) }

// setupRecoveryPage shows the recovery code that came with a setup. Its button
// has the value it has at Auth0.
func setupRecoveryPage() mfaPageData { return saveCodePage(actionContinue) }

// saveCodePage shows the recovery code to save; action is its button's value.
func saveCodePage(action string) mfaPageData {
	return mfaPageData{
		Title: titleSaveCode, Text: textSaveCode, Shown: mfa.AcceptedRecoveryCode, Check: labelSaveCode,
		Buttons: []mfaButton{{Action: action, Label: buttonContinue}}, Hint: hintNewCode,
	}
}

// pickerPage offers each of the user's methods.
func pickerPage(methods []mfaMethod) mfaPageData {
	data := mfaPageData{Title: titlePicker}
	for _, m := range methods {
		data.Buttons = append(data.Buttons, mfaButton{Action: m.action, Label: m.button, Alt: true})
	}
	data.Buttons = append(data.Buttons, mfaButton{Action: actionBack, Label: buttonBack, Alt: true})
	return data
}

var mfaPageTmpl = template.Must(template.New("mfa").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
` + pageCSS + `</style>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
{{if .Text}}<p>{{.Text}}</p>
{{end}}{{if .Shown}}<p><strong>{{.Shown}}</strong></p>
{{end}}<form method="POST" action="">
{{if .Error}}<div class="error" role="alert">{{.Error}}</div>
{{end}}{{if .Field}}<label for="{{.Field}}">{{.Label}}</label>
<input id="{{.Field}}" name="{{.Field}}" type="text" autocomplete="off" autofocus value="{{.Value}}">
{{end}}{{if .Check}}<label class="check"><input id="saved" name="saved" type="checkbox" value="on"> {{.Check}}</label>
{{end}}{{range .Buttons}}<button type="submit" name="action" value="{{.Action}}"{{if .Alt}} class="alt"{{end}}>{{.Label}}</button>
{{end}}</form>
{{if .Hint}}<p class="hint">{{.Hint}}</p>
{{end}}</main>
</body>
</html>
`))

// writeMFAPage writes one MFA page. Escaping is left to html/template.
func writeMFAPage(w http.ResponseWriter, status int, data mfaPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = mfaPageTmpl.Execute(w, data)
}
