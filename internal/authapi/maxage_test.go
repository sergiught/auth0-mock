package authapi

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/session"
)

func TestMaxAge_LoginPageOff(t *testing.T) {
	for name, tc := range map[string]struct {
		maxAge string
		age    time.Duration
		again  bool
	}{
		"older":        {"60", 61 * time.Second, true},
		"just as old":  {"60", 60 * time.Second, false},
		"younger":      {"60", 59 * time.Second, false},
		"zero":         {"0", 0, true},
		"empty":        {"", time.Hour, false},
		"not a number": {"soon", time.Hour, false},
		"negative":     {"-1", time.Hour, false},
		"a fraction":   {"1.5", time.Hour, false},
		"largest":      {"9223372036854775807", time.Hour, false},
		"too large":    {"9223372036854775808", time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, ks, clk, _ := newSilentRouter(t, session.NewStore())
			loggedIn := clk.Now()
			old := aliceLogin(t, r)
			clk.Advance(tc.age)

			w := silentAuthorize(r, old, url.Values{"max_age": {tc.maxAge}})
			claims := fragmentIDClaims(t, ks, w)
			assert.Equal(t, "auth0|alice", claims.Subject)
			if !tc.again {
				assert.EqualValues(t, loggedIn.Unix(), claims.Extra["auth_time"])
				assert.Empty(t, w.Header().Values("Set-Cookie"))
				return
			}
			assert.EqualValues(t, clk.Now().Unix(), claims.Extra["auth_time"])
			fresh := loginCookieOf(t, w)
			assert.NotEqual(t, old.Value, fresh.Value)
			silent := url.Values{"prompt": {"none"}}
			assert.Equal(t, "auth0|alice", fragmentIDClaims(t, ks, silentAuthorize(r, fresh, silent)).Subject)
			requireLoginRequired(t, silentAuthorize(r, old, silent), "login_required")
		})
	}
}

func TestMaxAge_LoginHint(t *testing.T) {
	for name, tc := range map[string]struct {
		extra url.Values
		want  string
	}{
		"same user":    {url.Values{"login_hint": {"auth0|alice"}}, "auth0|alice"},
		"another user": {url.Values{"login_hint": {"auth0|bob"}}, "auth0|bob"},
		"prompt=login": {url.Values{"prompt": {"login"}}, DefaultSubject},
	} {
		t.Run(name, func(t *testing.T) {
			r, ks, clk, _ := newSilentRouter(t, session.NewStore())
			old := aliceLogin(t, r)
			clk.Advance(61 * time.Second)

			tc.extra.Set("max_age", "60")
			claims := fragmentIDClaims(t, ks, silentAuthorize(r, old, tc.extra))
			assert.Equal(t, tc.want, claims.Subject)
			assert.EqualValues(t, clk.Now().Unix(), claims.Extra["auth_time"])
		})
	}
}

// silentMaxAge is a prompt=none request with max_age.
func silentMaxAge(maxAge string) url.Values {
	return url.Values{"prompt": {"none"}, "max_age": {maxAge}}
}

// hintSession logs jane@example.com in with the login page off and returns the
// session cookie.
func hintSession(t *testing.T, r chi.Router) *http.Cookie {
	t.Helper()
	return loginCookieOf(t, loginPageAuthorize(r, nil, url.Values{"login_hint": {"jane@example.com"}}))
}

func TestMaxAge_PromptNone(t *testing.T) {
	for name, on := range map[string]bool{"login page off": false, "login page on": true} {
		t.Run(name, func(t *testing.T) {
			r, _, clk, _ := newLoginPageRouter(t, on)
			var cookie *http.Cookie
			if on {
				cookie = passwordSession(t, r)
			} else {
				cookie = hintSession(t, r)
			}

			clk.Advance(59 * time.Second)
			appCode(t, loginPageAuthorize(r, cookie, silentMaxAge("60")))
			requireErrorRedirect(t, loginPageAuthorize(r, cookie, silentMaxAge("0")), "login_required", "Login required")

			clk.Advance(2 * time.Second)
			requireErrorRedirect(t, loginPageAuthorize(r, cookie, silentMaxAge("60")), "login_required", "Login required")
			// The refusal leaves the session as it was.
			appCode(t, loginPageAuthorize(r, cookie, url.Values{"prompt": {"none"}}))
		})
	}
}

func TestMaxAge_LoginPageOn(t *testing.T) {
	for name, tc := range map[string]struct {
		maxAge string
		age    time.Duration
		again  bool
	}{
		"younger": {"60", 59 * time.Second, false},
		"older":   {"60", 61 * time.Second, true},
		"zero":    {"0", 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, _, clk := newMFAPageRouter(t)
			loggedIn := clk.Now()
			cookie := passwordSession(t, r)
			clk.Advance(tc.age)

			w := loginPageAuthorize(r, cookie, url.Values{"max_age": {tc.maxAge}})
			authTime := loggedIn
			if tc.again {
				w = postLogin(r, pageID(t, w), "jane@example.com", "pw")
				authTime = clk.Now()
			}
			claims := exchangedIDClaims(t, r, appCode(t, w))
			assert.EqualValues(t, authTime.Unix(), claims["auth_time"])
		})
	}
}

func TestMaxAge_NoSession(t *testing.T) {
	extra := url.Values{"max_age": {"60"}}

	on, _, _, _ := newLoginPageRouter(t, true)
	pageID(t, loginPageAuthorize(on, nil, extra))

	off, _, _, _ := newLoginPageRouter(t, false)
	appCode(t, loginPageAuthorize(off, nil, extra))
	requireErrorRedirect(t, loginPageAuthorize(off, nil, silentMaxAge("60")), "login_required", "Login required")
}

func TestMaxAge_StepUp(t *testing.T) {
	extra := stepUpQuery()
	extra.Set("max_age", "60")

	t.Run("login page on, young enough", func(t *testing.T) {
		r, _, _, clk := newMFAPageRouter(t)
		cookie := passwordSession(t, r)
		clk.Advance(59 * time.Second)

		page, _ := stepUpPage(t, loginPageAuthorize(r, cookie, extra))
		assert.Equal(t, "u/"+pageOTP, page)
	})

	t.Run("login page on, too old", func(t *testing.T) {
		r, _, _, clk := newMFAPageRouter(t)
		cookie := passwordSession(t, r)
		clk.Advance(61 * time.Second)

		id := pageID(t, loginPageAuthorize(r, cookie, extra))
		assert.Equal(t, pageOTP, nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id))
	})

	t.Run("login page off, too old", func(t *testing.T) {
		r, _, clk, _ := newLoginPageRouter(t, false)
		cookie := hintSession(t, r)
		clk.Advance(61 * time.Second)

		claims := exchangedIDClaims(t, r, appCode(t, loginPageAuthorize(r, cookie, extra)))
		requireMFAClaims(t, claims)
		assert.Equal(t, "jane@example.com", claims["sub"])
		require.EqualValues(t, clk.Now().Unix(), claims["auth_time"])
	})
}

// The clock moves on at every reading, so the session passes the limit at a
// different moment of each request. None may get in as new without the password.
func TestMaxAge_DecidedOnce(t *testing.T) {
	kept, pages := 0, 0
	for age := 50; age <= 60; age++ {
		r, _, _, clk := newMFAPageRouter(t)
		loggedIn := clk.Now()
		cookie := passwordSession(t, r)
		clk.Advance(time.Duration(age) * time.Second)

		clk.onRead = func() { clk.Advance(time.Second) }
		w := loginPageAuthorize(r, cookie, url.Values{"max_age": {"60"}})
		clk.onRead = nil

		if strings.HasPrefix(w.Header().Get("Location"), "u/login?") {
			pages++
			continue
		}
		kept++
		claims := exchangedIDClaims(t, r, appCode(t, w))
		assert.InDelta(t, loggedIn.Unix(), claims["auth_time"], 0, "session %d seconds old", age)
	}
	require.Positive(t, kept, "no session was kept")
	require.Positive(t, pages, "no session got the login page")
}
