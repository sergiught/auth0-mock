package authapi

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/session"
)

const google = "google-oauth2"

func socialURL(id, connection string) string {
	return "/u/social?state=" + url.QueryEscape(id) + "&connection=" + url.QueryEscape(connection)
}

func getSocialPage(r chi.Router, id, connection string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", socialURL(id, connection), nil))
	return w
}

func postSocialForm(r chi.Router, id, connection, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", socialURL(id, connection), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func postSocial(r chi.Router, id, connection, email string) *httptest.ResponseRecorder {
	return postSocialForm(r, id, connection, url.Values{"email": {email}, "action": {"default"}}.Encode())
}

func cancelSocial(r chi.Router, id, connection string) *httptest.ResponseRecorder {
	return postSocialForm(r, id, connection, url.Values{"email": {""}, "action": {"cancel"}}.Encode())
}

// socialID returns the transaction id of a redirect to the stand-in page.
func socialID(t *testing.T, w *httptest.ResponseRecorder, connection string) string {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	page, query, _ := strings.Cut(w.Header().Get("Location"), "?")
	require.Equal(t, "u/social", page)
	q, err := url.ParseQuery(query)
	require.NoError(t, err)
	require.Equal(t, connection, q.Get("connection"))
	require.NotEmpty(t, q.Get("state"))
	return q.Get("state")
}

// startSocial starts a login with PKCE through connection.
func startSocial(t *testing.T, r chi.Router, connection string, extra url.Values) string {
	t.Helper()
	q := codeQuery(url.Values{"connection": {connection}})
	for k, v := range extra {
		q[k] = v
	}
	return socialID(t, loginPageAuthorize(r, nil, q), connection)
}

// storeSocial starts a login without PKCE, as storeFixture.exchange expects.
func (f *storeFixture) storeSocial(t *testing.T, connection string, extra url.Values) string {
	t.Helper()
	q := url.Values{"connection": {connection}}
	for k, v := range extra {
		q[k] = v
	}
	return socialID(t, loginPageAuthorize(f.r, nil, q), connection)
}

func (f *storeFixture) connection(t *testing.T, name, strategy string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"name": name, "strategy": strategy})
	require.NoError(t, err)
	f.post(t, "/api/v2/connections", string(body))
}

func TestSocialPage_Form(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	id := startSocial(t, r, google, url.Values{"login_hint": {"jane@example.com"}})

	w := getSocialPage(r, id, google)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	body := w.Body.String()
	for _, want := range []string{
		`<title>Continue with google-oauth2</title>`,
		`<h1>Continue with google-oauth2</h1>`,
		`<p>to continue to app</p>`,
		`<form method="POST" action="">`,
		`<label for="email">Email address</label>`,
		`id="email" name="email"`,
		`value="jane@example.com"`,
		`This is a mock: any email works.`,
		`<button type="submit" name="action" value="default">Continue</button>`,
		`<button type="submit" name="action" value="cancel" class="alt">Cancel</button>`,
	} {
		assert.Contains(t, body, want)
	}
	assert.Less(t, strings.Index(body, `value="default"`), strings.Index(body, `value="cancel"`))

	t.Run("screen_hint=signup", func(t *testing.T) {
		startSocial(t, r, google, url.Values{"screen_hint": {"signup"}})
	})
	for _, name := range []string{passwordConnection, "sms", "email", "unknown", "Google-OAuth2"} {
		t.Run(name, func(t *testing.T) {
			pageID(t, loginPageAuthorize(r, nil, url.Values{"connection": {name}}))
		})
	}
	t.Run("login page off", func(t *testing.T) {
		off, _, _, _ := newLoginPageRouter(t, false)
		redirectCode(t, loginPageAuthorize(off, nil, codeQuery(url.Values{"connection": {google}})))
		assert.Equal(t, http.StatusNotFound, getSocialPage(off, "x", google).Code)
	})
}

func TestSocialPage_NoStore(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	sub := mgmtstore.ExternalSubject(google, google, "alice@example.com")

	w := postSocial(r, startSocial(t, r, google, nil), google, "alice@example.com")
	access, idToken := loginExchange(t, r, redirectCode(t, w))
	assert.Equal(t, sub, access["sub"])
	for claim, want := range map[string]any{
		"sub": sub, "email": "alice@example.com", "email_verified": true,
		"name": "alice@example.com", "nickname": "alice", "picture": "https://cdn.auth0.com/avatars/al.png",
	} {
		assert.Equal(t, want, idToken[claim], claim)
	}
	cookie := loginCookieOf(t, w)

	w = postSocial(r, startSocial(t, r, google, nil), google, " Alice@Example.com ")
	_, idToken = loginExchange(t, r, redirectCode(t, w))
	assert.Equal(t, sub, idToken["sub"])
	assert.Equal(t, "Alice@Example.com", idToken["email"])

	for _, connection := range []string{google, ""} {
		w = loginPageAuthorize(r, cookie, codeQuery(url.Values{"connection": {connection}}))
		_, idToken = loginExchange(t, r, redirectCode(t, w))
		assert.Equal(t, sub, idToken["sub"])
		assert.Equal(t, "alice@example.com", idToken["email"])
	}
}

func TestSocialPage_Store(t *testing.T) {
	const email = "alice@example.com"
	sub := mgmtstore.ExternalSubject("github-main", "github", email)
	userPath := "/api/v2/users/" + url.PathEscape(sub)
	setup := func(t *testing.T) (*storeFixture, func() *httptest.ResponseRecorder) {
		t.Helper()
		f := newStoreFixture(t)
		f.connection(t, "github-main", "github")
		return f, func() *httptest.ResponseRecorder {
			return postSocial(f.r, f.storeSocial(t, "github-main", nil), "github-main", email)
		}
	}
	logins := func(t *testing.T, f *storeFixture) float64 {
		t.Helper()
		w := f.serve(http.MethodGet, userPath, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var user map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &user))
		count, _ := user["logins_count"].(float64)
		return count
	}

	t.Run("created, then found", func(t *testing.T) {
		f, login := setup(t)
		tokens := f.exchange(t, login())
		assert.Equal(t, sub, jwtSub(t, tokens.AccessToken))
		idToken := jwtClaims(t, tokens.IDToken)
		assert.Equal(t, email, idToken["email"])
		assert.Equal(t, true, idToken["email_verified"])
		assert.Equal(t, email, f.userinfo(t, tokens.AccessToken)["email"])
		assert.InDelta(t, 1, logins(t, f), 0)
		login()
		assert.InDelta(t, 2, logins(t, f), 0)
		assert.Len(t, f.users(t), 1)
	})

	t.Run("blocked", func(t *testing.T) {
		f, login := setup(t)
		login()
		f.block(t, sub, true)
		w := login()
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "unauthorized", loc.Query().Get("error"))
		assert.Equal(t, "user is blocked", loc.Query().Get("error_description"))
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("deleted", func(t *testing.T) {
		f, login := setup(t)
		login()
		w := f.serve(http.MethodDelete, userPath, "")
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		assert.Equal(t, sub, jwtSub(t, f.exchange(t, login()).AccessToken))
		assert.InDelta(t, 1, logins(t, f), 0)
	})

	t.Run("database user with the same email", func(t *testing.T) {
		f, login := setup(t)
		f.create(storedAlice)
		assert.Equal(t, sub, jwtSub(t, f.exchange(t, login()).AccessToken))
		assert.Len(t, f.users(t), 2)
		resp := f.exchange(t, f.pagePost(f.authorizePage(t, nil), email, "Sup3r-secret!"))
		assert.Equal(t, "auth0|alice", jwtSub(t, resp.AccessToken))
	})

	t.Run("full store", func(t *testing.T) {
		f, login := setup(t)
		users := make([]string, mgmtstore.MaxObjects)
		for i := range users {
			users[i] = fmt.Sprintf(`{"user_id":"auth0|%d","connection":"c"}`, i)
		}
		require.NoError(t, f.store.Load(map[string]json.RawMessage{
			"users":       json.RawMessage("[" + strings.Join(users, ",") + "]"),
			"connections": json.RawMessage(`[{"name":"github-main","strategy":"github"}]`),
		}))
		w := login()
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Too many users in the mock store")
		assert.Empty(t, w.Result().Cookies())
	})
}

func TestSocialPage_Session(t *testing.T) {
	const (
		code     = "https://app/cb?code="
		social   = "u/social?state="
		password = "u/login?state="
		required = "error=login_required"
	)
	sessionsOf := map[string]session.Login{
		"password user": {Subject: "auth0|jane", Name: "jane@example.com"},
		google:          {Subject: google + "|1", Name: "g@example.com", Connection: google},
		"github":        {Subject: "github|1", Name: "h@example.com", Connection: "github"},
	}
	for who, login := range sessionsOf {
		for _, connection := range []string{google, "", passwordConnection} {
			for _, prompt := range []string{"", "none", "login"} {
				want := code
				switch {
				case connection != google:
					if prompt == "login" {
						want = password
					}
				case who != google && prompt == "none":
					want = required
				case who != google || prompt == "login":
					want = social
				}
				t.Run(who+"/"+connection+"/"+prompt, func(t *testing.T) {
					r, sessions, clk, _ := newLoginPageRouter(t, true)
					l := login
					l.AuthTime = clk.Now()
					cookie := &http.Cookie{Name: loginCookieName, Value: sessions.StartLoginFor(l)}
					q := url.Values{"connection": {connection}, "prompt": {prompt}}
					loc := loginPageAuthorize(r, cookie, q).Header().Get("Location")
					if want == required {
						assert.Contains(t, loc, want)
						return
					}
					assert.True(t, strings.HasPrefix(loc, want), loc)
				})
			}
		}
	}

	// A matching session is still left behind when the request asks for more.
	for name, extra := range map[string]url.Values{
		"max_age=0":            {"max_age": {"0"}},
		"login_hint the email": {"login_hint": {"g@example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, sessions, clk, _ := newLoginPageRouter(t, true)
			l := sessionsOf[google]
			l.AuthTime = clk.Now()
			cookie := &http.Cookie{Name: loginCookieName, Value: sessions.StartLoginFor(l)}
			q := url.Values{"connection": {google}}
			for k, v := range extra {
				q[k] = v
			}
			socialID(t, loginPageAuthorize(r, cookie, q), google)
		})
	}
}

func TestSocialPage_Cancel(t *testing.T) {
	r, sessions, clk, _ := newLoginPageRouter(t, true)
	cookie := &http.Cookie{Name: loginCookieName, Value: sessions.StartLogin("alice", clk.Now(), 0)}
	id := socialID(t, loginPageAuthorize(r, cookie, url.Values{"connection": {google}}), google)

	w := cancelSocial(r, id, google)
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://app/cb", loc.Scheme+"://"+loc.Host+loc.Path)
	assert.Equal(t, url.Values{
		"error": {"access_denied"}, "error_description": {"User did not authorize the request"}, "state": {"s1"},
	}, loc.Query())
	assert.Empty(t, w.Result().Cookies())

	assert.Equal(t, http.StatusBadRequest, getSocialPage(r, id, google).Code)
	assert.Equal(t, http.StatusBadRequest, cancelSocial(r, id, google).Code)
	redirected := loginPageAuthorize(r, cookie, nil).Header().Get("Location")
	assert.True(t, strings.HasPrefix(redirected, "https://app/cb?code="), redirected)
}

// assertSocialRefused asserts that w shows the stand-in page again with text.
func assertSocialRefused(t *testing.T, w *httptest.ResponseRecorder, text string) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, w.Code)
	body := html.UnescapeString(w.Body.String())
	assert.Contains(t, body, "<h1>Continue with google-oauth2</h1>")
	assert.Contains(t, body, `role="alert">`+text+`</div>`)
	assert.Empty(t, w.Result().Cookies())
}

func TestSocialPage_Errors(t *testing.T) {
	const blocked = "blocked@example.com"
	tests := []struct{ name, email, want string }{
		{"empty", "", "Please enter an email address"},
		{"only spaces", "   ", "Please enter an email address"},
		{"with a name", "Jane <jane@example.com>", "Email is not valid."},
		{"no at sign", "nope", "Email is not valid."},
		{"failure rule", blocked, "No social logins"},
		{"failure rule without description", "other@example.com", "Something went wrong, please try again later"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _, _, errs := newLoginPageRouter(t, true)
			errs.Add(authorizeerr.Rule{
				Match: map[string]string{"username": blocked}, Error: "access_denied", ErrorDescription: "No social logins",
			})
			errs.Add(authorizeerr.Rule{Match: map[string]string{"username": "other@example.com"}, Error: "access_denied"})
			id := startSocial(t, r, google, nil)
			assertSocialRefused(t, postSocial(r, id, google, tc.email), tc.want)
			redirectCode(t, postSocial(r, id, google, "jane@example.com"))
		})
	}

	r, _, _, _ := newLoginPageRouter(t, true)
	bare := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid or expired login")
		assert.NotContains(t, w.Body.String(), "<form")
		assert.Empty(t, w.Result().Cookies())
	}
	used := startSocial(t, r, google, nil)
	redirectCode(t, postSocial(r, used, google, "jane@example.com"))
	open := startSocial(t, r, google, nil)
	for name, target := range map[string][2]string{
		"used state":          {used, google},
		"unknown state":       {"nope", google},
		"no connection":       {open, ""},
		"unknown connection":  {open, "unknown"},
		"database connection": {open, passwordConnection},
	} {
		t.Run(name, func(t *testing.T) {
			bare(t, getSocialPage(r, target[0], target[1]))
			bare(t, postSocial(r, target[0], target[1], "jane@example.com"))
			bare(t, cancelSocial(r, target[0], target[1]))
		})
	}
	t.Run("malformed body", func(t *testing.T) {
		bare(t, postSocialForm(r, open, google, "email=jane%40example.com&action=%zz"))
	})
	redirectCode(t, postSocial(r, open, google, "jane@example.com"))
}

func TestSocialPage_ConnectionRule(t *testing.T) {
	const text = "GitHub is down"
	rule := func(connection string) authorizeerr.Rule {
		return authorizeerr.Rule{
			Match: map[string]string{"connection": connection}, Error: "access_denied", ErrorDescription: text,
		}
	}
	// The app sends no connection, or another one than the button's.
	for name, sent := range map[string]url.Values{"none": nil, "another": {"connection": {passwordConnection}}} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.connection(t, "github", "github")
			id := f.authorizePage(t, sent)
			want := sent.Get("connection")

			// Added after /authorize, which would refuse a matching request itself.
			f.errs.Add(rule("github"))
			w := postSocial(f.r, id, "github", "jane@example.com")
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, w.Body.String(), `role="alert">`+text+`</div>`)
			assert.Empty(t, f.users(t))
			q, ok := f.sessions.Pending(id, time.Now())
			require.True(t, ok)
			assert.Equal(t, want, q.Get("connection"), "the pending query is the app's")

			f.errs.Clear()
			f.errs.Add(rule("google-oauth2"))
			if want != "" {
				f.errs.Add(rule(want))
			}
			f.exchange(t, postSocial(f.r, id, "github", "jane@example.com"))
		})
	}
}

func TestSocialPage_MFA(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id := startSocial(t, r, google, nil)

	w := postSocial(r, id, google, "jane@example.com")
	assert.Equal(t, pageOTP, nextPage(t, w, id))

	w = mfaPost(r, pageOTP, id, otpForm("123456"))
	sub := mgmtstore.ExternalSubject(google, google, "jane@example.com")
	_, idToken := loginExchange(t, r, redirectCode(t, w))
	assert.Equal(t, sub, idToken["sub"])
	assert.Equal(t, "jane@example.com", idToken["email"])

	w = loginPageAuthorize(r, loginCookieOf(t, w), codeQuery(url.Values{"connection": {google}}))
	_, idToken = loginExchange(t, r, redirectCode(t, w))
	assert.Equal(t, sub, idToken["sub"])
}

// requireBackAtSocial asserts that w sends the browser to the stand-in page of
// the login id, without logging anyone in.
func requireBackAtSocial(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Equal(t, "social?state="+url.QueryEscape(id)+"&connection="+google, w.Header().Get("Location"))
	assert.Empty(t, w.Header().Get("Set-Cookie"))
}

// socialStepUp logs jane@example.com in through google and starts a step-up of
// that session with a request for the same connection.
func socialStepUp(t *testing.T, r chi.Router) (cookie *http.Cookie, page, id string) {
	t.Helper()
	cookie = loginCookieOf(t, postSocial(r, startSocial(t, r, google, nil), google, "jane@example.com"))
	q := codeQuery(stepUpQuery())
	q.Set("connection", google)
	page, id = stepUpPage(t, loginPageAuthorize(r, cookie, q))
	return cookie, page, id
}

// requireSocialLogin logs in on the stand-in page of the login id, passes MFA
// and asserts that the app gets the social user.
func requireSocialLogin(t *testing.T, r chi.Router, id string) {
	t.Helper()
	page := nextPage(t, postSocial(r, id, google, "jane@example.com"), id)
	w := mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))
	_, idToken := loginExchange(t, r, redirectCode(t, w))
	assert.Equal(t, mgmtstore.ExternalSubject(google, google, "jane@example.com"), idToken["sub"])
}

// A pending login of a social request that has no user is back at the stand-in
// page, never at the password.
func TestSocialPage_StepUp(t *testing.T) {
	t.Run("logged out", func(t *testing.T) {
		r, _, _, _ := newMFAPageRouter(t)
		cookie, page, id := socialStepUp(t, r)
		logout(t, r, cookie)

		requireBackAtSocial(t, getAs(r, cookie, "/"+page+"?state="+url.QueryEscape(id)), id)
		requireBackAtSocial(t, mfaPostAs(r, cookie, page, id), id)
		requireSocialLogin(t, r, id)
	})

	t.Run("stored user deleted", func(t *testing.T) {
		f := newStoreFixture(t)
		cookie, page, id := socialStepUp(t, f.r)
		sub := mgmtstore.ExternalSubject(google, google, "jane@example.com")
		w := f.serve(http.MethodDelete, "/api/v2/users/"+url.PathEscape(sub), "")
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

		requireBackAtSocial(t, getAs(f.r, cookie, "/"+page+"?state="+url.QueryEscape(id)), id)
		requireSocialLogin(t, f.r, id)
	})

	t.Run("MFA page before the login", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		id := startSocial(t, r, google, nil)

		requireBackAtSocial(t, mfaGet(r, pageOTP, id), id)
		requireSocialLogin(t, r, id)
	})

	t.Run("session ends while submitting", func(t *testing.T) {
		// The session ends when the submission reads the clock for the nth time.
		for n := 1; ; n++ {
			r, _, sessions, clk := newMFAPageRouter(t)
			cookie, page, id := socialStepUp(t, r)
			reads := 0
			clk.onRead = func() {
				if reads++; reads == n {
					sessions.EndLogin(cookie.Value)
				}
			}
			w := mfaPostAs(r, cookie, page, id)
			clk.onRead = nil
			if strings.HasPrefix(w.Header().Get("Location"), "https://app/cb?code=") {
				require.Greater(t, n, 1)
				return
			}
			require.GreaterOrEqual(t, reads, n)
			requireBackAtSocial(t, w, id)
		}
	})

	t.Run("session from a button", func(t *testing.T) {
		r, _, _, _ := newMFAPageRouter(t)
		login := pageID(t, loginPageAuthorize(r, nil, codeQuery(nil)))
		cookie := loginCookieOf(t, postSocial(r, login, google, "jane@example.com"))
		page, id := stepUpPage(t, loginPageAuthorize(r, cookie, codeQuery(stepUpQuery())))
		logout(t, r, cookie)

		requireBackAtPassword(t, getAs(r, cookie, "/"+page+"?state="+url.QueryEscape(id)), id)
		requireBackAtPassword(t, mfaPostAs(r, cookie, page, id), id)
	})
}

func TestSocialPage_Organization(t *testing.T) {
	f := newStoreFixture(t)
	f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
	id := f.storeSocial(t, google, url.Values{"organization": {"acme"}})

	w := postSocial(f.r, id, google, "jane@example.com")
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "app", loc.Host)
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, "the user is not a member of the organization", loc.Query().Get("error_description"))
}

func TestLoginPage_SocialButtons(t *testing.T) {
	button := func(name string) string { return ">Continue with " + name + "</button>" }

	t.Run("no store", func(t *testing.T) {
		r, _, _, _ := newLoginPageRouter(t, true)
		body := getLoginPage(r, pageID(t, loginPageAuthorize(r, nil, nil))).Body.String()
		assert.NotContains(t, body, `action="social"`)
	})

	t.Run("database connections only", func(t *testing.T) {
		f := newStoreFixture(t)
		f.connection(t, passwordConnection, "auth0")
		body := getLoginPage(f.r, f.authorizePage(t, nil)).Body.String()
		assert.NotContains(t, body, `action="social"`)
	})

	t.Run("stored external connections", func(t *testing.T) {
		f := newStoreFixture(t)
		f.connection(t, "github-main", "github")
		f.connection(t, passwordConnection, "auth0")
		f.connection(t, "corp", "samlp")
		f.create(storedAlice)
		id := f.authorizePage(t, nil)

		renders := map[string]*httptest.ResponseRecorder{
			"GET":            getLoginPage(f.r, id),
			"empty username": f.pagePost(id, "", "x"),
			"empty password": f.pagePost(id, "alice@example.com", ""),
			"wrong password": f.pagePost(id, "alice@example.com", "nope-nope"),
		}
		for name, w := range renders {
			body := w.Body.String()
			assert.Equal(t, 2, strings.Count(body, `<form method="GET" action="social">`), name)
			first, second := strings.Index(body, button("github-main")), strings.Index(body, button("corp"))
			assert.Positive(t, first, name)
			assert.Greater(t, second, first, name)
			assert.NotContains(t, body, button(passwordConnection), name)
		}

		// What the browser asks for when the button is pressed.
		body := renders["GET"].Body.String()
		assert.Contains(t, body, `<input type="hidden" name="state" value="`+id+`">`)
		assert.Contains(t, body, `<input type="hidden" name="connection" value="corp">`)
		assert.Equal(t, http.StatusOK, getSocialPage(f.r, id, "corp").Code)
		resp := f.exchange(t, postSocial(f.r, id, "corp", "jane@example.com"))
		assert.Equal(t, mgmtstore.ExternalSubject("corp", "samlp", "jane@example.com"), jwtSub(t, resp.AccessToken))
	})
}

func TestSocialPage_Escapes(t *testing.T) {
	const hostile = `"><script>alert(1)</script>`
	r, _, _, _ := newLoginPageRouter(t, true)
	id := startSocial(t, r, google, url.Values{"client_id": {hostile}})
	// The store takes no such connection name, so the two pages that show names
	// are also rendered directly.
	social, login := httptest.NewRecorder(), httptest.NewRecorder()
	renderSocialPage(social, http.StatusOK, socialLogin{connection: hostile}, "", "")
	writeLoginPage(login, http.StatusOK, loginPageData{Form: true, Connections: []string{hostile}})

	for name, w := range map[string]*httptest.ResponseRecorder{
		"page":                    getSocialPage(r, id, google),
		"email":                   postSocial(r, id, google, hostile),
		"name on the social page": social,
		"name on the login page":  login,
	} {
		body := w.Body.String()
		assert.Contains(t, body, "&lt;script&gt;", name)
		assert.NotContains(t, body, "<script>alert", name)
	}
}
