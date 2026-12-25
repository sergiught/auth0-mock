package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

// newExpiryRouter mounts the endpoints with the settings set changes.
func newExpiryRouter(t *testing.T, set func(d *Deps)) (chi.Router, *jwks.KeySet, *steppedClock) {
	t.Helper()
	clk := &steppedClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ks := testkit.KeySet(t, jwks.Config{
		Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
	})
	r := chi.NewRouter()
	d := Deps{
		Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: zerolog.Nop(), PKCE: pkce.NewStore(pkce.WithNow(clk.Now)),
		Sessions: session.NewStore(), MFA: mfa.NewStore(mfa.WithNow(clk.Now)),
	}
	set(&d)
	Mount(d)
	return r, ks, clk
}

func TestSessionTTL(t *testing.T) {
	silent := url.Values{"prompt": {"none"}}
	for name, tc := range map[string]struct {
		ttl, age time.Duration
		live     bool
	}{
		"no limit":         {0, 400 * 24 * time.Hour, true},
		"before the limit": {time.Hour, time.Hour - time.Second, true},
		"at the limit":     {time.Hour, time.Hour, false},
		"after the limit":  {time.Hour, 2 * time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			r, ks, clk := newExpiryRouter(t, func(d *Deps) { d.SessionTTL = tc.ttl })
			loggedIn := clk.Now()
			cookie := aliceLogin(t, r)
			clk.Advance(tc.age)

			w := silentAuthorize(r, cookie, silent)
			if tc.live {
				claims := fragmentIDClaims(t, ks, w)
				assert.Equal(t, "auth0|alice", claims.Subject)
				assert.EqualValues(t, loggedIn.Unix(), claims.Extra["auth_time"])
				return
			}
			requireLoginRequired(t, w, "login_required")
			// The browser counts as logged out, so a normal request logs the
			// default user in, in a session with a limit of its own.
			w = silentAuthorize(r, cookie, nil)
			assert.Equal(t, DefaultSubject, fragmentIDClaims(t, ks, w).Subject)
			fresh := loginCookieOf(t, w)
			clk.Advance(time.Hour - time.Second)
			assert.Equal(t, DefaultSubject, fragmentIDClaims(t, ks, silentAuthorize(r, fresh, silent)).Subject)
		})
	}
}

func TestSessionTTL_UseDoesNotExtendIt(t *testing.T) {
	silent := url.Values{"prompt": {"none"}}
	r, ks, clk := newExpiryRouter(t, func(d *Deps) { d.SessionTTL = time.Hour })
	cookie := aliceLogin(t, r)
	clk.Advance(40 * time.Minute)
	fragmentIDClaims(t, ks, silentAuthorize(r, cookie, silent))
	clk.Advance(20 * time.Minute)
	requireLoginRequired(t, silentAuthorize(r, cookie, silent), "login_required")
}

func TestSessionTTL_LoginPage(t *testing.T) {
	r, _, clk := newExpiryRouter(t, func(d *Deps) { d.SessionTTL, d.LoginPage = 5*time.Minute, true })
	cookie := passwordSession(t, r)
	appCode(t, loginPageAuthorize(r, cookie, nil))
	page, stepUp := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	_, userCode := startDevice(t, r, url.Values{"client_id": {"demo"}})
	activate := func() string {
		return postActivate(r, cookie, url.Values{"code": {userCode}, "action": {"default"}}).Body.String()
	}
	const confirm = `value="confirm"`
	require.Contains(t, activate(), confirm)

	// A step-up that is still pending when its session ends starts at the password.
	clk.Advance(5 * time.Minute)
	requireBackAtPassword(t, mfaPostAs(r, cookie, page, stepUp), stepUp)
	pageID(t, loginPageAuthorize(r, cookie, nil))

	_, userCode = startDevice(t, r, url.Values{"client_id": {"demo"}})
	assert.NotContains(t, activate(), confirm)
}

func requireInvalidRefresh(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"invalid_grant","error_description":"Unknown or invalid refresh token."}`, w.Body.String())
}

func TestRefreshTokenTTL(t *testing.T) {
	for mode, strict := range map[string]bool{"default": false, "strict": true} {
		for name, tc := range map[string]struct {
			ttl, age time.Duration
			live     bool
		}{
			"no limit":         {0, 400 * 24 * time.Hour, true},
			"before the limit": {time.Hour, time.Hour - time.Second, true},
			"at the limit":     {time.Hour, time.Hour, false},
			"after the limit":  {time.Hour, 2 * time.Hour, false},
		} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				r, _, clk := newExpiryRouter(t, func(d *Deps) { d.RefreshTokenTTL, d.TokenEndpointStrict = tc.ttl, strict })
				login := passwordLogin(t, r, nil)
				clk.Advance(tc.age)

				w := refreshWith(r, login.RefreshToken, nil)
				if tc.live {
					decodeToken(t, w)
					return
				}
				requireInvalidRefresh(t, w)
				decodeToken(t, refreshWith(r, passwordLogin(t, r, nil).RefreshToken, nil))
			})
		}
	}
}

func TestRefreshTokenTTL_RefreshDoesNotExtendIt(t *testing.T) {
	for mode, strict := range map[string]bool{"default": false, "strict": true} {
		t.Run(mode, func(t *testing.T) {
			r, _, clk := newExpiryRouter(t, func(d *Deps) { d.RefreshTokenTTL, d.TokenEndpointStrict = time.Hour, strict })
			login := passwordLogin(t, r, nil)
			clk.Advance(40 * time.Minute)
			next := decodeToken(t, refreshWith(r, login.RefreshToken, nil)).RefreshToken
			clk.Advance(20 * time.Minute)
			requireInvalidRefresh(t, refreshWith(r, next, nil))
		})
	}
}

// The store keeps session.MaxEntries refresh tokens. One it dropped still ends at its limit in default mode.
func TestRefreshTokenTTL_DroppedToken(t *testing.T) {
	for name, tc := range map[string]struct {
		age  time.Duration
		live bool
	}{
		"before the limit": {time.Hour - time.Nanosecond, true},
		"at the limit":     {time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			sessions := session.NewStore()
			r, _, clk := newExpiryRouter(t, func(d *Deps) { d.RefreshTokenTTL, d.Sessions = time.Hour, sessions })
			// The limit falls in the year 10000, which RFC 3339 can't hold, at a fraction of a second.
			clk.now = time.Date(9999, 12, 31, 23, 30, 0, 999, time.UTC)
			token := passwordLogin(t, r, nil).RefreshToken
			for i := range session.MaxEntries {
				sessions.RememberRefresh(strconv.Itoa(i), session.Grant{})
			}
			_, known := sessions.Refresh(token)
			require.False(t, known)
			clk.Advance(tc.age)

			w := refreshWith(r, token, nil)
			if tc.live {
				decodeToken(t, w)
				return
			}
			requireInvalidRefresh(t, w)
			decodeToken(t, refreshWith(r, "never-issued", nil))
		})
	}
}

func TestRefreshTokenTTL_OffIgnoresTheExpiryInAToken(t *testing.T) {
	limited, _, _ := newExpiryRouter(t, func(d *Deps) { d.RefreshTokenTTL = time.Hour })
	token := passwordLogin(t, limited, nil).RefreshToken

	r, _, clk := newExpiryRouter(t, func(*Deps) {})
	clk.Advance(2 * time.Hour)
	decodeToken(t, refreshWith(r, token, nil))
}

func TestMount_CreatesSessionsForTTLs(t *testing.T) {
	t.Run("SessionTTL", func(t *testing.T) {
		r, ks, _ := newExpiryRouter(t, func(d *Deps) { d.SessionTTL, d.Sessions = time.Hour, nil })
		w := silentAuthorize(r, aliceLogin(t, r), url.Values{"prompt": {"none"}})
		assert.Equal(t, "auth0|alice", fragmentIDClaims(t, ks, w).Subject)
	})
	t.Run("RefreshTokenTTL", func(t *testing.T) {
		r, _, clk := newExpiryRouter(t, func(d *Deps) { d.RefreshTokenTTL, d.Sessions = time.Hour, nil })
		w := passwordLogin(t, r, nil)
		clk.Advance(time.Hour)
		requireInvalidRefresh(t, refreshWith(r, w.RefreshToken, nil))
	})
}
