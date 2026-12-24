package authapi

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getSignupPage(r chi.Router, id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/u/signup?state="+url.QueryEscape(id), nil))
	return w
}

func postSignup(r chi.Router, id, email, password string) *httptest.ResponseRecorder {
	form := url.Values{"email": {email}, "password": {password}, "action": {"default"}}
	req := httptest.NewRequest("POST", "/u/signup?state="+url.QueryEscape(id), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func signupID(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code)
	loc := w.Header().Get("Location")
	require.True(t, strings.HasPrefix(loc, "u/signup?state="), loc)
	id, err := url.QueryUnescape(strings.TrimPrefix(loc, "u/signup?state="))
	require.NoError(t, err)
	return id
}

func TestSignupPage_WhenShown(t *testing.T) {
	tests := []struct {
		name    string
		off     bool
		session bool
		query   url.Values
		want    string
	}{
		{name: "no session", want: "u/signup?state="},
		{name: "no session, prompt=login", query: url.Values{"prompt": {"login"}}, want: "u/signup?state="},
		{name: "live session", session: true, want: "https://app/cb?code="},
		{name: "live session, prompt=login", session: true, query: url.Values{"prompt": {"login"}}, want: "u/signup?state="},
		{name: "live session, other login_hint", session: true, query: url.Values{"login_hint": {"bob@example.com"}}, want: "u/signup?state="},
		{name: "prompt=none", query: url.Values{"prompt": {"none"}}, want: "error=login_required"},
		{name: "other value", query: url.Values{"screen_hint": {"login"}}, want: "u/login?state="},
		{name: "no value", query: url.Values{"screen_hint": nil}, want: "u/login?state="},
		{name: "page off", off: true, want: "https://app/cb?code="},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, sessions, clk, _ := newLoginPageRouter(t, !tc.off)
			var cookie *http.Cookie
			if tc.session {
				cookie = &http.Cookie{Name: loginCookieName, Value: sessions.StartLogin("alice", clk.Now(), 0)}
			}
			q := url.Values{"screen_hint": {"signup"}}
			for k, v := range tc.query {
				q[k] = v
			}
			w := loginPageAuthorize(r, cookie, q)
			require.Equal(t, http.StatusFound, w.Code)
			loc := w.Header().Get("Location")
			if strings.HasPrefix(tc.want, "error=") {
				assert.Contains(t, loc, tc.want)
				return
			}
			assert.True(t, strings.HasPrefix(loc, tc.want), loc)
		})
	}
}

func TestSignupPage_Form(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	id := signupID(t, loginPageAuthorize(r, nil, url.Values{
		"screen_hint": {"signup"}, "login_hint": {"jane@example.com"},
	}))

	w := getSignupPage(r, id)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	body := w.Body.String()
	for _, want := range []string{
		`<title>Sign up</title>`,
		`<h1>Sign up</h1>`,
		`to continue to app`,
		`<label for="email">Email address</label>`,
		`id="email" name="email"`,
		`value="jane@example.com"`,
		`<label for="password">Password</label>`,
		`id="password" name="password"`,
		`autocomplete="new-password"`,
		`name="action" value="default">Continue</button>`,
		`Already have an account?`,
		`href="login?state=` + id + `"`,
	} {
		assert.Contains(t, body, want)
	}

	body = getLoginPage(r, id).Body.String()
	assert.Contains(t, html.UnescapeString(body), "Don't have an account?")
	assert.Contains(t, body, `href="signup?state=`+id+`"`)
	assert.Contains(t, body, `value="jane@example.com"`)
}

func TestSignupPage_SameLogin(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	id := signupID(t, loginPageAuthorize(r, nil, url.Values{"screen_hint": {"signup"}}))
	w := postLogin(r, id, "jane@example.com", "pw")
	require.Equal(t, http.StatusFound, w.Code)
	assert.Contains(t, w.Header().Get("Location"), "https://app/cb?code=")
}

func TestSignupPage_EmptyEmail(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	id := signupID(t, loginPageAuthorize(r, nil, url.Values{"screen_hint": {"signup"}}))
	w := postSignup(r, id, "  ", "s3cret-pw")
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "Please enter an email address")
	assert.Contains(t, w.Body.String(), "<h1>Sign up</h1>")
	assert.NotContains(t, w.Body.String(), "s3cret-pw")
	assert.Equal(t, http.StatusOK, getSignupPage(r, id).Code)
}

func TestSignupPage_UnknownState(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	for _, id := range []string{"", "nope"} {
		for _, w := range []*httptest.ResponseRecorder{
			getSignupPage(r, id), postSignup(r, id, "jane@example.com", "pw"),
		} {
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, w.Body.String(), "Invalid or expired login")
			assert.NotContains(t, w.Body.String(), "<form")
			assert.NotContains(t, w.Body.String(), "<a ")
		}
	}
}

func TestSignupPage_Escapes(t *testing.T) {
	const hostile = `"><script>alert(1)</script>`
	r, _, _, _ := newLoginPageRouter(t, true)
	id := signupID(t, loginPageAuthorize(r, nil, url.Values{
		"screen_hint": {"signup"}, "client_id": {hostile}, "login_hint": {hostile},
	}))
	assert.NotContains(t, getSignupPage(r, id).Body.String(), "<script>alert")
	assert.NotContains(t, getLoginPage(r, id).Body.String(), "<script>alert")

	for name, render := range map[string]func(http.ResponseWriter, int, string, string, string, string){
		"signup": renderSignupPage, "login": renderLoginPage,
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			render(w, http.StatusOK, `a"b&c<`, "app", "", "")
			assert.NotContains(t, w.Body.String(), `a"b`)
			assert.NotContains(t, w.Body.String(), `c<`)
		})
	}
}

func TestSignupPage_OffNotMounted(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, false)
	assert.Equal(t, http.StatusNotFound, getSignupPage(r, "x").Code)
}
