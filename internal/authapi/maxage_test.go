package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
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

// newMaxAgeStore is a store fixture holding alice, with the login page on or
// off and a clock the test can move.
func newMaxAgeStore(t *testing.T, loginPage bool) (*storeFixture, *steppedClock) {
	t.Helper()
	f := newStoreFixture(t)
	clk := &steppedClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ks := testkit.KeySet(t, jwks.Config{
		Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
	})
	f.r = chi.NewRouter()
	Mount(Deps{
		Router: f.r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: zerolog.Nop(), Mgmt: f.store, MFA: f.mfa, Sessions: f.sessions, PKCE: f.pkce, LoginPage: loginPage,
	})
	f.create(storedAlice)
	return f, clk
}

func TestMaxAge_Store(t *testing.T) {
	maxAge := url.Values{"max_age": {"60"}}
	silent := url.Values{"prompt": {"none"}}
	requireAlice := func(t *testing.T, f *storeFixture, w *httptest.ResponseRecorder, authTime time.Time) {
		t.Helper()
		claims := jwtClaims(t, f.exchange(t, w).IDToken)
		assert.Equal(t, "auth0|alice", claims["sub"])
		assert.EqualValues(t, authTime.Unix(), claims["auth_time"])
	}

	t.Run("login page on", func(t *testing.T) {
		f, clk := newMaxAgeStore(t, true)
		_, cookie := f.pageLogin(t)
		clk.Advance(61 * time.Second)

		id := pageID(t, loginPageAuthorize(f.r, cookie, maxAge))
		refused := f.pagePost(id, "alice@example.com", "nope-nope")
		assert.Contains(t, refused.Body.String(), "Wrong email or password.")
		assert.Empty(t, refused.Header().Get("Location"))
		requireAlice(t, f, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), clk.Now())
	})

	// With the page off: alice logs in and the session gets too old.
	aged := func(t *testing.T) (*storeFixture, *steppedClock, *http.Cookie) {
		t.Helper()
		f, clk := newMaxAgeStore(t, false)
		cookie := loginCookieOf(t, loginPageAuthorize(f.r, nil, url.Values{"login_hint": {"auth0|alice"}}))
		clk.Advance(61 * time.Second)
		return f, clk, cookie
	}

	t.Run("login page off", func(t *testing.T) {
		f, clk, old := aged(t)

		w := loginPageAuthorize(f.r, old, maxAge)
		fresh := loginCookieOf(t, w)
		assert.NotEqual(t, old.Value, fresh.Value)
		again := clk.Now()
		requireAlice(t, f, w, again)

		clk.Advance(time.Second)
		requireAlice(t, f, loginPageAuthorize(f.r, fresh, nil), again)
		requireAlice(t, f, loginPageAuthorize(f.r, fresh, silent), again)
	})

	// The new login is of the user as they were: not of one created later
	// under the same id.
	t.Run("user created again after the new login", func(t *testing.T) {
		f, _, old := aged(t)
		w := loginPageAuthorize(f.r, old, maxAge)
		fresh := loginCookieOf(t, w)
		code := appCode(t, w)

		deleted := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
		require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())
		f.create(storedAlice)

		requireErrorRedirect(t, loginPageAuthorize(f.r, fresh, silent), "login_required", "Login required")
		got := postTokenForm(f.r, url.Values{
			"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"},
		})
		assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
		assert.Contains(t, got.Body.String(), "invalid_grant")
	})
}
