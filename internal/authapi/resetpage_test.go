package authapi

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

const (
	linkExpiredText = `To reset your password, return to the login page and select "Forgot Your Password" to send a new email.`
	invalidLinkText = `This link has already been used. To reset your password, return to the login page and select "Forgot Your Password" to send a new email.`
)

var hrefRE = regexp.MustCompile(`href="([^"]*)"`)

func getPage(r chi.Router, path string) *httptest.ResponseRecorder {
	return serve(r, httptest.NewRequest(http.MethodGet, path, nil))
}

// linkOn returns where the link with text leads from the page at base.
func linkOn(t *testing.T, base string, w *httptest.ResponseRecorder, text string) string {
	t.Helper()
	for _, a := range strings.Split(w.Body.String(), "<a ")[1:] {
		a, _, _ = strings.Cut(a, "</a>")
		if !strings.HasSuffix(html.UnescapeString(a), ">"+text) {
			continue
		}
		m := hrefRE.FindStringSubmatch(a)
		require.NotNil(t, m, a)
		from, err := url.Parse(base)
		require.NoError(t, err)
		to, err := url.Parse(html.UnescapeString(m[1]))
		require.NoError(t, err)
		return from.ResolveReference(to).RequestURI()
	}
	require.Failf(t, "no link", "%q in %s", text, w.Body.String())
	return ""
}

func assertPage(t *testing.T, w *httptest.ResponseRecorder, status int, wants ...string) {
	t.Helper()
	assert.Equal(t, status, w.Code)
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	body := html.UnescapeString(w.Body.String())
	for _, want := range wants {
		assert.Contains(t, body, want)
	}
}

func requestPath(state string) string {
	return "/u/reset-password/request?state=" + url.QueryEscape(state)
}

// resetLink asks for a reset of email and returns the path of the link shown.
func resetLink(t *testing.T, r chi.Router, state, email string) string {
	t.Helper()
	w := postForm(r, requestPath(state), url.Values{"username": {email}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return linkOn(t, requestPath(state), w, "Open the reset link.")
}

func postReset(r chi.Router, link, password, again string) *httptest.ResponseRecorder {
	return postForm(r, link, url.Values{
		"password-reset": {password}, "re-enter-password": {again}, "action": {"default"},
	})
}

func assertChanged(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assertPage(t, w, http.StatusOK,
		"<title>Password reset successful</title>",
		"<h1>Password Changed!</h1>",
		"Your password has been changed successfully.",
	)
}

func assertInvalidLink(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assertPage(t, w, http.StatusBadRequest,
		"<title>Password reset error</title>", "<h1>Invalid Link</h1>", invalidLinkText)
	assert.NotContains(t, w.Body.String(), "<form")
}

func assertLinkExpired(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assertPage(t, w, http.StatusBadRequest,
		"<title>Password reset error</title>", "<h1>Link Expired</h1>", linkExpiredText)
	assert.NotContains(t, w.Body.String(), "<form")
}

func TestLoginPage_ForgotPasswordLink(t *testing.T) {
	const text = "Forgot password?"
	r, _, _, _ := newLoginPageRouter(t, true)

	id := pageID(t, loginPageAuthorize(r, nil, nil))
	w := getLoginPage(r, id)
	assert.Equal(t, requestPath(id), linkOn(t, "/u/login", w, text))
	body := w.Body.String()
	link := strings.Index(body, text)
	assert.Less(t, strings.Index(body, `id="password"`), link)
	assert.Less(t, link, strings.Index(body, "<button"))

	hinted := pageID(t, loginPageAuthorize(r, nil, url.Values{"login_hint": {"jane+a@example.com"}}))
	u, err := url.Parse(linkOn(t, "/u/login", getLoginPage(r, hinted), text))
	require.NoError(t, err)
	assert.Equal(t, url.Values{"state": {hinted}, "username": {"jane+a@example.com"}}, u.Query())

	w = postLogin(r, id, " bob@example.com ", "")
	require.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, requestPath(id)+"&username=bob%40example.com", linkOn(t, "/u/login", w, text))

	assert.NotContains(t, getSignupPage(r, id).Body.String(), text)
	assert.NotContains(t, getPage(r, "/activate").Body.String(), text)
}

func TestResetPage_NoStore(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	id := pageID(t, loginPageAuthorize(r, nil, codeQuery(url.Values{"login_hint": {"jane@example.com"}})))
	login := "/u/login?state=" + url.QueryEscape(id)

	path := linkOn(t, login, getLoginPage(r, id), "Forgot password?")
	w := getPage(r, path)
	assertPage(t, w, http.StatusOK,
		"<title>Reset your password</title>",
		"<h1>Forgot Your Password?</h1>",
		"Enter your email address and we will send you instructions to reset your password.",
		`<label for="username">Email address</label>`,
		`id="username" name="username"`,
		`value="jane@example.com"`,
		`name="action" value="default">Continue</button>`,
	)
	assert.Equal(t, login, linkOn(t, path, w, "Back to app"))

	w = postForm(r, path, url.Values{"username": {" jane@example.com "}, "action": {"default"}})
	assertPage(t, w, http.StatusOK,
		"<title>Check your email</title>",
		"<h1>Check Your Email</h1>",
		"Please check the email address jane@example.com for instructions to reset your password.",
		"This is a mock: no email is sent.",
	)
	link := linkOn(t, path, w, "Open the reset link.")
	assert.True(t, strings.HasPrefix(link, "/u/reset-verify?ticket="), link)

	w = getPage(r, link)
	assertPage(t, w, http.StatusOK,
		"<title>Reset your password</title>",
		"<h1>Change Your Password</h1>",
		"Enter a new password below to change your password.",
		`<label for="password-reset">New password</label>`,
		`id="password-reset" name="password-reset" type="password" autocomplete="new-password"`,
		`<label for="re-enter-password">Re-enter new password</label>`,
		`id="re-enter-password" name="re-enter-password" type="password" autocomplete="new-password"`,
		`name="action" value="default">Reset password</button>`,
	)

	w = postReset(r, link, "n3w-pw", "n3w-pw")
	assertChanged(t, w)
	back := linkOn(t, link, w, "Back to app")
	assert.Equal(t, login, back)

	require.Equal(t, http.StatusOK, getPage(r, back).Code)
	access, _ := loginExchange(t, r, redirectCode(t, postLogin(r, id, "jane@example.com", "n3w-pw")))
	assert.Equal(t, "jane@example.com", access["sub"])
}

func TestResetPage_Store(t *testing.T) {
	const newPassword = "  two words  "
	f := newStoreFixture(t)
	f.create(storedAlice)
	before := f.storedUpdatedAt(t)
	f.storeTime = f.storeTime.Add(time.Hour)

	id := f.authorizePage(t, nil)
	assertChanged(t, postReset(f.r, resetLink(t, f.r, id, " ALICE@example.com "), newPassword, newPassword))

	assert.NotEqual(t, before, f.storedUpdatedAt(t))
	user := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusOK, user.Code)
	assert.NotContains(t, user.Body.String(), `"email_verified":true`)

	refused := f.pagePost(id, "alice@example.com", "Sup3r-secret!")
	assert.Contains(t, refused.Body.String(), "Wrong email or password.")
	assert.Contains(t, f.pagePost(id, "alice@example.com", "two words").Body.String(), "Wrong email or password.")
	resp := f.exchange(t, f.pagePost(id, "alice@example.com", newPassword))
	assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))

	f.block(t, "auth0|alice", true)
	id = f.authorizePage(t, nil)
	assertChanged(t, postReset(f.r, resetLink(t, f.r, id, "alice@example.com"), "other-pw", "other-pw"))
	blocked := f.pagePost(id, "alice@example.com", "other-pw")
	assert.Contains(t, blocked.Body.String(), "user is blocked")
	assert.Empty(t, blocked.Header().Get("Location"))

	w := postForm(f.r, requestPath(id), url.Values{"username": {"nobody@example.com"}})
	assertPage(t, w, http.StatusOK, "<h1>Check Your Email</h1>", "nobody@example.com")
	assertChanged(t, postReset(f.r, linkOn(t, requestPath(id), w, "Open the reset link."), "pw", "pw"))
	assert.Len(t, f.users(t), 1)
}

func TestResetPage_EndsLogins(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	_, cookie := f.pageLogin(t)
	refresh := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", "")).RefreshToken
	silent := url.Values{"prompt": {"none"}}
	require.Contains(t, loginPageAuthorize(f.r, cookie, silent).Header().Get("Location"), "code=")

	f.mfa.SetRequired(true)
	waiting := f.authorizePage(t, nil)
	require.Equal(t, pageOTP, nextPage(t, f.pagePost(waiting, "alice@example.com", "Sup3r-secret!"), waiting))

	link := resetLink(t, f.r, f.authorizePage(t, nil), "alice@example.com")
	assertChanged(t, postReset(f.r, link, "n3w-pw", "n3w-pw"))

	assert.Contains(t, loginPageAuthorize(f.r, cookie, silent).Header().Get("Location"), "error=login_required")
	w := mfaPost(f.r, pageOTP, waiting, otpForm(mfa.AcceptedOTP))
	assert.Equal(t, "login", nextPage(t, w, waiting))
	assert.Equal(t, http.StatusOK, refreshWith(f.r, refresh, nil).Code)
}

func TestResetPage_Links(t *testing.T) {
	r, _, clk, _ := newLoginPageRouter(t, true)
	link := func(email string) string {
		return resetLink(t, r, pageID(t, loginPageAuthorize(r, nil, nil)), email)
	}
	invalid := func(t *testing.T, path string) {
		t.Helper()
		assertInvalidLink(t, getPage(r, path))
		assertInvalidLink(t, postReset(r, path, "pw", "pw"))
		assertInvalidLink(t, postReset(r, path, "", ""))
	}

	used := link("used@example.com")
	assertChanged(t, postReset(r, used, "pw", "pw"))
	invalid(t, used)
	invalid(t, "/u/reset-verify?ticket=nope")
	invalid(t, "/u/reset-verify")

	older := link("jane@example.com")
	newer := link("JANE@example.com")
	invalid(t, older)
	assert.Equal(t, http.StatusOK, getPage(r, newer).Code)

	last, late := link("last@example.com"), link("late@example.com")
	clk.Advance(5*24*time.Hour - time.Second)
	assert.Equal(t, http.StatusOK, getPage(r, late).Code)
	assertChanged(t, postReset(r, last, "pw", "pw"))
	clk.Advance(time.Second)
	assertLinkExpired(t, getPage(r, late))
	assertLinkExpired(t, postReset(r, late, "pw", "pw"))
}

func TestResetPage_Errors(t *testing.T) {
	tests := []struct{ name, password, again, want string }{
		{"both empty", "", "", "Enter a new password."},
		{"empty password", "", "s3cret-pw", "Enter a new password."},
		{"no confirmation", "s3cret-pw", "", "New password confirmation is missing"},
		{"mismatch", "s3cret-pw", "s3cret-other", "Passwords don't match"},
		{"trailing space", "s3cret-pw", "s3cret-pw ", "Passwords don't match"},
	}
	r, _, _, _ := newLoginPageRouter(t, true)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			link := resetLink(t, r, pageID(t, loginPageAuthorize(r, nil, nil)), "jane@example.com")
			w := postReset(r, link, tc.password, tc.again)
			assertPage(t, w, http.StatusBadRequest, "<h1>Change Your Password</h1>", tc.want)
			assert.NotContains(t, w.Body.String(), "s3cret")
			assertChanged(t, postReset(r, link, "s3cret-pw", "s3cret-pw"))
		})
	}

	t.Run("empty email", func(t *testing.T) {
		id := pageID(t, loginPageAuthorize(r, nil, nil))
		w := postForm(r, requestPath(id), url.Values{"username": {"  "}})
		assertPage(t, w, http.StatusBadRequest, "<h1>Forgot Your Password?</h1>", "Please enter an email address")
	})

	t.Run("bad state", func(t *testing.T) {
		for _, w := range []*httptest.ResponseRecorder{
			getPage(r, "/u/reset-password/request"),
			getPage(r, requestPath("nope")),
			postForm(r, requestPath("nope"), url.Values{"username": {"jane@example.com"}}),
		} {
			assertPage(t, w, http.StatusBadRequest, "Invalid or expired login")
			assert.NotContains(t, w.Body.String(), "<form")
			assert.NotContains(t, w.Body.String(), "<a ")
		}
	})

	t.Run("malformed body", func(t *testing.T) {
		id := pageID(t, loginPageAuthorize(r, nil, nil))
		link := resetLink(t, r, id, "jane@example.com")
		for path, body := range map[string]string{
			requestPath(id): "username=jane%40example.com&action=%zz",
			link:            "password-reset=pw&re-enter-password=pw&action=%zz",
		} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := serve(r, req)
			assert.Equal(t, http.StatusBadRequest, w.Code, path)
			assert.NotContains(t, w.Body.String(), "<form")
		}
		assertChanged(t, postReset(r, link, "pw", "pw"))
	})
}

func TestResetPage_DeletedUser(t *testing.T) {
	for name, recreate := range map[string]bool{"deleted": false, "created again": true} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			link := resetLink(t, f.r, f.authorizePage(t, nil), "alice@example.com")
			w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			if recreate {
				f.create(storedAlice)
			}

			assertInvalidLink(t, postReset(f.r, link, "n3w-pw", "n3w-pw"))
			if recreate {
				f.exchange(t, f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!"))
			}
		})
	}
}

func TestResetPage_ExpiredLogin(t *testing.T) {
	r, _, clk, _ := newLoginPageRouter(t, true)
	link := resetLink(t, r, pageID(t, loginPageAuthorize(r, nil, nil)), "jane@example.com")
	clk.Advance(pendingLoginTTL)
	w := postReset(r, link, "pw", "pw")
	assertChanged(t, w)
	assert.NotContains(t, w.Body.String(), "<a ")
}

func TestResetPage_Escapes(t *testing.T) {
	const hostile = `"><script>alert(1)</script>`
	r, _, _, _ := newLoginPageRouter(t, true)
	id := pageID(t, loginPageAuthorize(r, nil, url.Values{"client_id": {hostile}, "login_hint": {hostile}}))
	link := resetLink(t, r, id, hostile)
	for _, w := range []*httptest.ResponseRecorder{
		getLoginPage(r, id),
		getPage(r, requestPath(id)+"&username="+url.QueryEscape(hostile)),
		getPage(r, requestPath(hostile)),
		postForm(r, requestPath(id), url.Values{"username": {hostile}}),
		getPage(r, link),
		getPage(r, "/u/reset-verify?ticket="+url.QueryEscape(hostile)),
		postReset(r, resetLink(t, r, id, hostile), "pw", "pw"),
	} {
		assert.NotContains(t, w.Body.String(), "<script>")
	}

	// A state that names a pending login is random, so render it directly.
	for _, data := range []resetPageData{{Ask: true, State: hostile}, {State: hostile}, {Ticket: hostile}} {
		w := httptest.NewRecorder()
		writeResetPage(w, http.StatusOK, data)
		assert.NotContains(t, w.Body.String(), "<script>")
	}
}

func TestResetPage_OffNotMounted(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, false)
	assert.Equal(t, http.StatusNotFound, getPage(r, requestPath("x")).Code)
	assert.Equal(t, http.StatusNotFound, getPage(r, "/u/reset-verify?ticket=x").Code)
}
