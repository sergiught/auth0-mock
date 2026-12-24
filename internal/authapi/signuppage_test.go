package authapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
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
		{name: "live session, max_age=0", session: true, query: url.Values{"max_age": {"0"}}, want: "u/signup?state="},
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
		"signup": renderSignupPage, "login": (&LoginPageHandler{Authorize: &AuthorizeHandler{}}).renderLoginPage,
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

// startSignup starts a sign-up with PKCE and returns the login transaction id.
func startSignup(t *testing.T, r chi.Router, extra url.Values) string {
	t.Helper()
	q := codeQuery(url.Values{"screen_hint": {"signup"}})
	for k, v := range extra {
		q[k] = v
	}
	return signupID(t, loginPageAuthorize(r, nil, q))
}

// storeSignup starts a sign-up without PKCE, as storeFixture.exchange expects.
func (f *storeFixture) storeSignup(t *testing.T, extra url.Values) string {
	t.Helper()
	q := url.Values{"screen_hint": {"signup"}}
	for k, v := range extra {
		q[k] = v
	}
	return signupID(t, loginPageAuthorize(f.r, nil, q))
}

func (f *storeFixture) users(t *testing.T) []map[string]any {
	t.Helper()
	w := f.serve(http.MethodGet, "/api/v2/users", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var users []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &users))
	return users
}

func assertSignupRefused(t *testing.T, w *httptest.ResponseRecorder, text string) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, w.Code)
	body := html.UnescapeString(w.Body.String())
	assert.Contains(t, body, "<h1>Sign up</h1>")
	assert.Contains(t, body, text)
	assert.NotContains(t, body, "s3cret-pw")
	assert.Empty(t, w.Result().Cookies())
}

func TestSignupPage_NoStore(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	for range 2 {
		w := postSignup(r, startSignup(t, r, nil), " jane@example.com ", "x")
		access, idToken := loginExchange(t, r, redirectCode(t, w))
		assert.Equal(t, "jane@example.com", access["sub"])
		assert.Equal(t, "jane@example.com", idToken["sub"])
		require.Len(t, w.Result().Cookies(), 1)
		assert.Equal(t, loginCookieName, w.Result().Cookies()[0].Name)
	}
}

func TestSignupPage_Errors(t *testing.T) {
	tests := []struct{ name, email, password, want string }{
		{"empty email", "", "s3cret-pw", "Please enter an email address"},
		{"only spaces", "   ", "s3cret-pw", "Please enter an email address"},
		{"no at sign", "jane", "s3cret-pw", "Email is not valid."},
		{"with a name", "Jane <jane@example.com>", "s3cret-pw", "Email is not valid."},
		{"two addresses", "a@x.io, b@x.io", "s3cret-pw", "Email is not valid."},
		{"both missing", "", "", "Please enter an email address"},
		{"bad email and no password", "jane", "", "Email is not valid."},
		{"empty password", "jane@example.com", "", "Password is required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, _ := newLoginPageRouter(t, true)
			id := startSignup(t, r, nil)
			w := postSignup(r, id, tc.email, tc.password)
			assertSignupRefused(t, w, tc.want)
			typed := `name="email" type="text" value="` + strings.TrimSpace(tc.email) + `"`
			assert.Contains(t, html.UnescapeString(w.Body.String()), typed)

			access, _ := loginExchange(t, r, redirectCode(t, postSignup(r, id, "jane@example.com", "s3cret-pw")))
			assert.Equal(t, "jane@example.com", access["sub"])
		})
	}
}

func TestSignupPage_FailureRule(t *testing.T) {
	const blocked = "blocked@example.com"
	for name, tc := range map[string]struct{ description, want string }{
		"with description":    {"No new accounts", "No new accounts"},
		"without description": {"", "Something went wrong, please try again later"},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, _, errs := newLoginPageRouter(t, true)
			errs.Add(authorizeerr.Rule{
				Match: map[string]string{"username": blocked}, Error: "access_denied", ErrorDescription: tc.description,
			})
			assertSignupRefused(t, postSignup(r, startSignup(t, r, nil), blocked, "s3cret-pw"), tc.want)
		})
	}
	t.Run("empty password", func(t *testing.T) {
		r, _, _, errs := newLoginPageRouter(t, true)
		errs.Add(authorizeerr.Rule{
			Match: map[string]string{"username": blocked}, Error: "access_denied", ErrorDescription: "No new accounts",
		})
		assertSignupRefused(t, postSignup(r, startSignup(t, r, nil), blocked, ""), "Password is required")
	})
	t.Run("on screen_hint", func(t *testing.T) {
		r, _, _, errs := newLoginPageRouter(t, true)
		id := startSignup(t, r, nil)
		login := pageID(t, loginPageAuthorize(r, nil, codeQuery(nil)))
		errs.Add(authorizeerr.Rule{
			Match: map[string]string{"screen_hint": "signup", "username": blocked}, Error: "access_denied",
		})
		assertSignupRefused(t, postSignup(r, id, blocked, "s3cret-pw"), "Something went wrong")
		redirectCode(t, postLogin(r, login, blocked, "s3cret-pw"))
	})
}

func TestSignupPage_Store(t *testing.T) {
	f := newStoreFixture(t)
	const email = "jane@example.com"

	tokens := f.exchange(t, postSignup(f.r, f.storeSignup(t, nil), email, "s3cret-pw"))
	sub := jwtSub(t, tokens.AccessToken)
	assert.True(t, strings.HasPrefix(sub, "auth0|"), sub)
	idToken := jwtClaims(t, tokens.IDToken)
	assert.Equal(t, email, idToken["email"])
	assert.Equal(t, false, idToken["email_verified"])

	w := f.serve(http.MethodGet, "/api/v2/users/"+url.PathEscape(sub), "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var user map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &user))
	assert.Equal(t, email, user["email"])
	assert.Equal(t, false, user["email_verified"])
	assert.EqualValues(t, 1, user["logins_count"])
	assert.NotContains(t, user, "password")
	identities, ok := user["identities"].([]any)
	require.True(t, ok, w.Body.String())
	require.Len(t, identities, 1)
	assert.Equal(t, storeConn, identities[0].(map[string]any)["connection"])

	id := f.authorizePage(t, nil)
	assert.Contains(t, f.pagePost(id, email, "other").Body.String(), "Wrong email or password.")
	assert.Equal(t, sub, jwtSub(t, f.exchange(t, f.pagePost(id, email, "s3cret-pw")).AccessToken))

	id = f.storeSignup(t, nil)
	assertSignupRefused(t, postSignup(f.r, id, " JANE@example.com ", "s3cret-pw"), "The user already exists.")
	assert.Len(t, f.users(t), 1)
	assert.Equal(t, sub, jwtSub(t, f.exchange(t, f.pagePost(id, email, "s3cret-pw")).AccessToken))
}

func TestSignupPage_RuleCreatesNobody(t *testing.T) {
	f := newStoreFixture(t)
	f.errs.Add(authorizeerr.Rule{Match: map[string]string{"username": "jane@example.com"}, Error: "access_denied"})
	w := postSignup(f.r, f.storeSignup(t, nil), "jane@example.com", "s3cret-pw")
	assertSignupRefused(t, w, "Something went wrong, please try again later")
	assert.Empty(t, f.users(t))
}

// Go keeps the fields it could read from a malformed form, so the email and
// password here are both there.
func TestSignupPage_MalformedForm(t *testing.T) {
	f := newStoreFixture(t)
	id := f.storeSignup(t, nil)
	req := httptest.NewRequest("POST", "/u/signup?state="+url.QueryEscape(id),
		strings.NewReader("email=jane%40example.com&password=pw&action=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), errInvalidLogin)
	assert.Empty(t, w.Result().Cookies())
	assert.Empty(t, f.users(t))
}

func TestSignupPage_DeletedUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	refused := f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!")
	assert.Contains(t, refused.Body.String(), "Wrong email or password.")
	assert.Empty(t, refused.Header().Get("Location"))

	tokens := f.exchange(t, postSignup(f.r, f.storeSignup(t, nil), "alice@example.com", "s3cret-pw"))
	assert.NotEqual(t, "auth0|alice", jwtSub(t, tokens.AccessToken))
}

func TestSignupPage_MFA(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id := startSignup(t, r, nil)

	w := postSignup(r, id, "jane@example.com", "s3cret-pw")
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Equal(t, "mfa-otp-challenge?state="+url.QueryEscape(id), w.Header().Get("Location"))
	assert.Empty(t, w.Result().Cookies())

	redirectCode(t, mfaPost(r, pageOTP, id, otpForm("123456")))
}

func TestSignupPage_StepUp(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	id := startSignup(t, r, url.Values{"acr_values": {acrMultiFactor}})
	assert.Equal(t, pageOTP, nextPage(t, postSignup(r, id, "jane@example.com", "s3cret-pw"), id))
}

func TestSignupPage_Organization(t *testing.T) {
	f := newStoreFixture(t)
	f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
	id := f.storeSignup(t, url.Values{"organization": {"acme"}})

	w := postSignup(f.r, id, "jane@example.com", "s3cret-pw")
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "app", loc.Host)
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, "the user is not a member of the organization", loc.Query().Get("error_description"))
	assert.Len(t, f.users(t), 1)
}

// fullStoreErr stands in for the store's own error, which is not exported.
// Filling a store takes over a minute with the race detector on.
type fullStoreErr struct{}

func (fullStoreErr) Error() string        { return "full" }
func (fullStoreErr) Is(target error) bool { return target != mgmtstore.ErrUserExists }

func TestSignupErrText(t *testing.T) {
	for _, err := range []error{mgmtstore.ErrUserExists, fmt.Errorf("signup: %w", mgmtstore.ErrUserExists)} {
		assert.Equal(t, "The user already exists.", signupErrText(err))
	}
	require.True(t, mgmtstore.IsLimit(fullStoreErr{}))
	assert.Equal(t, "Too many users in the mock store", signupErrText(fullStoreErr{}))
	assert.Equal(t, "Something went wrong, please try again later", signupErrText(errors.New("boom")))
}
