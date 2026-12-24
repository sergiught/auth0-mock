package authapi

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

func requireMFAClaims(t *testing.T, claims map[string]any) {
	t.Helper()
	assert.Equal(t, []any{"mfa"}, claims["amr"])
	assert.Equal(t, "http://schemas.openid.net/pape/policies/2007/06/multi-factor", claims["acr"])
}

func requireNoMFAClaims(t *testing.T, claims map[string]any) {
	t.Helper()
	assert.NotContains(t, claims, "amr")
	assert.NotContains(t, claims, "acr")
}

// mfaLogin logs jane@example.com in through the OTP page of a login with extra
// on its /authorize query, and returns the response that ends it.
func mfaLogin(t *testing.T, r chi.Router, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	id := pageID(t, loginPageAuthorize(r, nil, extra))
	page := nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id)
	require.Equal(t, pageOTP, page)
	return mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))
}

// exchangedIDClaims exchanges code and returns the claims of the ID token.
func exchangedIDClaims(t *testing.T, r chi.Router, code string) map[string]any {
	t.Helper()
	return jwtClaims(t, decodeToken(t, exchangeCode(r, code, "")).IDToken)
}

func TestMFAClaims_Code(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)

	resp := decodeToken(t, exchangeCode(r, appCode(t, mfaLogin(t, r, nil)), ""))
	requireMFAClaims(t, jwtClaims(t, resp.IDToken))
	requireNoMFAClaims(t, jwtClaims(t, resp.AccessToken))
	requireNoMFAClaims(t, getUserinfo(t, r, resp.AccessToken))
}

func TestMFAClaims_FrontChannel(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)

	w := mfaLogin(t, r, url.Values{"response_type": {"code id_token"}, "nonce": {"n1"}})
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	frag, err := url.ParseQuery(loc.EscapedFragment())
	require.NoError(t, err)
	requireMFAClaims(t, jwtClaims(t, frag.Get("id_token")))
	requireMFAClaims(t, exchangedIDClaims(t, r, frag.Get("code")))
}

func TestMFAClaims_RecoveryCodeAndSetup(t *testing.T) {
	t.Run("recovery code", func(t *testing.T) {
		r, id, page := newMFALogin(t, recoveryAuth)
		page = nextPage(t, mfaPost(r, page, id, otpForm(mfa.AcceptedRecoveryCode)), id)
		require.Equal(t, pageNewCode, page)
		requireMFAClaims(t, exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, savedForm()))))
	})

	t.Run("setup", func(t *testing.T) {
		r, _, id := newSetupLogin(t)
		chooseSetup(t, r, id, "otp")
		page := nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id)
		require.Equal(t, pageSetupRecovery, page)
		requireMFAClaims(t, exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, savedForm()))))
	})
}

func TestMFAClaims_NotWithoutMFA(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	id := pageID(t, loginPageAuthorize(r, nil, nil))
	code := appCode(t, postLogin(r, id, "jane@example.com", "pw"))
	requireNoMFAClaims(t, exchangedIDClaims(t, r, code))
}

func TestMFAClaims_NotAfterRefresh(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	login := decodeToken(t, exchangeCode(r, appCode(t, mfaLogin(t, r, nil)), ""))

	refreshed := decodeToken(t, refreshWith(r, login.RefreshToken, nil))
	claims := jwtClaims(t, refreshed.IDToken)
	requireNoMFAClaims(t, claims)
	assert.Equal(t, jwtSub(t, login.IDToken), claims["sub"])
}

func TestMFAClaims_NotForReusedSession(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	cookie := loginCookieOf(t, mfaLogin(t, r, nil))

	for name, extra := range map[string]url.Values{"plain": nil, "prompt=none": {"prompt": {"none"}}} {
		t.Run(name, func(t *testing.T) {
			code := appCode(t, loginPageAuthorize(r, cookie, extra))
			requireNoMFAClaims(t, exchangedIDClaims(t, r, code))
		})
	}
}

func TestMFAClaims_NotFromMFAGrant(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	w := postTokenForm(r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"jane@example.com"},
		"password": {"pw"}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var challenge struct {
		MFAToken string `json:"mfa_token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &challenge))

	w = postTokenForm(r, mfaGrantForm(grantMFAOTP, challenge.MFAToken, url.Values{"otp": {mfa.AcceptedOTP}}))
	requireNoMFAClaims(t, jwtClaims(t, decodeToken(t, w).IDToken))
}

func TestMFAClaims_NotForDevice(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	dc, uc, id, page := startActivateMFA(t, r)
	confirm, _ := requireConfirm(t, r, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), uc)
	w := postActivate(r, nil, url.Values{"state": {stateOf(t, confirm)}, "action": {"confirm"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	requireNoMFAClaims(t, jwtClaims(t, decodeToken(t, pollDevice(r, dc, "app")).IDToken))
}

// stepUpQuery is what an app adds to /authorize to ask for MFA.
func stepUpQuery() url.Values {
	return url.Values{"acr_values": {"http://schemas.openid.net/pape/policies/2007/06/multi-factor"}}
}

// stepUpPage asserts that w sends a live session to an MFA page, without
// logging anyone in, and returns that page and the login id.
func stepUpPage(t *testing.T, w *httptest.ResponseRecorder) (page, id string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Empty(t, w.Header().Get("Set-Cookie"))
	page, query, _ := strings.Cut(w.Header().Get("Location"), "?state=")
	id, err := url.QueryUnescape(query)
	require.NoError(t, err)
	require.NotEmpty(t, id, w.Header().Get("Location"))
	return page, id
}

// mfaPostAs is mfaPost from a browser that holds cookie.
func mfaPostAs(r chi.Router, cookie *http.Cookie, page, id string) *httptest.ResponseRecorder {
	return formPostAs(r, cookie, page, id, otpForm(mfa.AcceptedOTP))
}

// formPostAs posts form to page from a browser that holds cookie.
func formPostAs(r chi.Router, cookie *http.Cookie, page, id string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/"+page+"?state="+url.QueryEscape(id), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// getAs gets target from a browser that holds cookie.
func getAs(r chi.Router, cookie *http.Cookie, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// requireBackAtPassword asserts that w sends the browser to the password page of
// the login id, without logging anyone in.
func requireBackAtPassword(t *testing.T, w *httptest.ResponseRecorder, id string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Equal(t, "login?state="+url.QueryEscape(id), w.Header().Get("Location"))
	assert.Empty(t, w.Header().Get("Set-Cookie"))
}

func logout(t *testing.T, r chi.Router, cookie *http.Cookie) {
	t.Helper()
	require.Less(t, getAs(r, cookie, "/v2/logout").Code, http.StatusBadRequest)
}

// passwordSession logs jane@example.com in on the login page without MFA and
// returns the session cookie.
func passwordSession(t *testing.T, r chi.Router) *http.Cookie {
	t.Helper()
	id := pageID(t, loginPageAuthorize(r, nil, nil))
	return loginCookieOf(t, postLogin(r, id, "jane@example.com", "pw"))
}

// requireErrorRedirect asserts that w sends the app an error with description.
func requireErrorRedirect(t *testing.T, w *httptest.ResponseRecorder, code, description string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "app", loc.Host, w.Header().Get("Location"))
	assert.Equal(t, code, loc.Query().Get("error"))
	assert.Equal(t, description, loc.Query().Get("error_description"))
	assert.Empty(t, loc.Query().Get("code"))
}

func TestAsksForMFA(t *testing.T) {
	const value = "http://schemas.openid.net/pape/policies/2007/06/multi-factor"
	for name, tc := range map[string]struct {
		query url.Values
		want  bool
	}{
		"alone":        {stepUpQuery(), true},
		"among others": {url.Values{"acr_values": {"urn:a  " + value + " urn:b"}}, true},
		"missing":      {url.Values{}, false},
		"empty":        {url.Values{"acr_values": {""}}, false},
		"other value":  {url.Values{"acr_values": {"urn:mace:incommon:iap:silver"}}, false},
		"longer value": {url.Values{"acr_values": {value + "x"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, asksForMFA(tc.query))
		})
	}
}

func TestStepUp_SessionGoesStraightToMFA(t *testing.T) {
	r, _, _, clk := newMFAPageRouter(t)
	cookie := passwordSession(t, r)
	clk.Advance(5 * time.Minute)

	page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	require.Equal(t, "u/mfa-otp-challenge", page)

	w := mfaPostAs(r, cookie, page, id)
	claims := exchangedIDClaims(t, r, appCode(t, w))
	assert.Equal(t, "jane@example.com", claims["sub"])
	requireMFAClaims(t, claims)
	assert.InDelta(t, clk.Now().Unix(), claims["auth_time"], 0)

	assert.NotEqual(t, cookie.Value, loginCookieOf(t, w).Value)
	old := loginPageAuthorize(r, cookie, url.Values{"prompt": {"none"}})
	requireErrorRedirect(t, old, "login_required", "Login required")
}

func TestStepUp_AskedEveryTime(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	cookie := passwordSession(t, r)
	page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	cookie = loginCookieOf(t, mfaPostAs(r, cookie, page, id))

	page, _ = stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	assert.Equal(t, "u/mfa-otp-challenge", page)

	code := appCode(t, loginPageAuthorize(r, cookie, nil))
	requireNoMFAClaims(t, exchangedIDClaims(t, r, code))
}

func TestStepUp_LoggedOut(t *testing.T) {
	notRequired := false
	for name, tc := range map[string]struct {
		session bool
		cfg     *mfa.UserConfig
		extra   url.Values
	}{
		"no session":       {},
		"prompt=login":     {session: true, extra: url.Values{"prompt": {"login"}}},
		"other login_hint": {session: true, extra: url.Values{"login_hint": {"bob@example.com"}}},
		"not required": {cfg: &mfa.UserConfig{
			Required: &notRequired, Authenticators: []mfa.AuthenticatorConfig{otpAuth},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r, factors, _, _ := newMFAPageRouter(t)
			var cookie *http.Cookie
			if tc.session {
				cookie = passwordSession(t, r)
			}
			if tc.cfg != nil {
				setMFAUser(t, factors, "bob@example.com", *tc.cfg)
			}
			extra := stepUpQuery()
			for k, v := range tc.extra {
				extra[k] = v
			}

			id := pageID(t, loginPageAuthorize(r, cookie, extra))
			page := nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id)
			require.Equal(t, pageOTP, page)
			claims := exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))))
			assert.Equal(t, "bob@example.com", claims["sub"])
			requireMFAClaims(t, claims)
		})
	}
}

func TestStepUp_LoginPageOff(t *testing.T) {
	for name, tc := range map[string]struct {
		session bool
		hint    string
		sub     string
	}{
		"no session":       {sub: DefaultSubject},
		"live session":     {session: true, sub: "jane@example.com"},
		"other login_hint": {session: true, hint: "bob@example.com", sub: "bob@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, clk, _ := newLoginPageRouter(t, false)
			var cookie *http.Cookie
			if tc.session {
				cookie = loginCookieOf(t, loginPageAuthorize(r, nil, url.Values{"login_hint": {"jane@example.com"}}))
				clk.Advance(5 * time.Minute)
			}
			extra := stepUpQuery()
			if tc.hint != "" {
				extra.Set("login_hint", tc.hint)
			}

			claims := exchangedIDClaims(t, r, appCode(t, loginPageAuthorize(r, cookie, extra)))
			assert.Equal(t, tc.sub, claims["sub"])
			assert.InDelta(t, clk.Now().Unix(), claims["auth_time"], 0)
			requireMFAClaims(t, claims)
		})
	}
}

func TestStepUp_PromptNone(t *testing.T) {
	for name, on := range map[string]bool{"login page on": true, "login page off": false} {
		t.Run(name, func(t *testing.T) {
			var r chi.Router
			var cookie *http.Cookie
			if on {
				r, _, _, _ = newMFAPageRouter(t)
				cookie = passwordSession(t, r)
			} else {
				r, _, _, _ = newLoginPageRouter(t, false)
				cookie = loginCookieOf(t, loginPageAuthorize(r, nil, nil))
			}
			silent := stepUpQuery()
			silent.Set("prompt", "none")

			requireErrorRedirect(t, loginPageAuthorize(r, cookie, silent), "login_required", "Multifactor authentication required")
			requireErrorRedirect(t, loginPageAuthorize(r, nil, silent), "login_required", "Login required")
			appCode(t, loginPageAuthorize(r, cookie, url.Values{"prompt": {"none"}}))
		})
	}
}

func TestStepUp_StoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	cookie := loginCookieOf(t, f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!"))
	setMFAUser(t, f.mfa, "alice@example.com", withAuthenticators(smsAuth))

	page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
	require.Equal(t, "u/mfa-sms-challenge", page)

	claims := jwtClaims(t, f.exchange(t, mfaPostAs(f.r, cookie, page, id)).IDToken)
	assert.Equal(t, "auth0|alice", claims["sub"])
	assert.Equal(t, "Alice A", claims["name"])
	requireMFAClaims(t, claims)
}

func TestStepUp_LoginPageOfAStepUp(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	cookie := passwordSession(t, r)
	_, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))

	page := nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id)
	require.Equal(t, pageOTP, page)
	claims := exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))))
	assert.Equal(t, "bob@example.com", claims["sub"])
	requireMFAClaims(t, claims)
}

func TestStepUp_FailureRuleWins(t *testing.T) {
	ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
	require.NoError(t, err)
	errs := authorizeerr.NewStore()
	r := chi.NewRouter()
	Mount(Deps{
		Router: r, Keys: ks, Issuer: "https://mock/", Log: zerolog.Nop(), PKCE: pkce.NewStore(),
		MFA: mfa.NewStore(), AuthorizeErrors: errs, LoginPage: true,
	})
	cookie := passwordSession(t, r)
	errs.Add(authorizeerr.Rule{Match: map[string]string{"acr_values": stepUpQuery().Get("acr_values")}, Error: "access_denied", ErrorDescription: "No MFA today"})

	requireErrorRedirect(t, loginPageAuthorize(r, cookie, stepUpQuery()), "access_denied", "No MFA today")
}

// An admin reset can clear the pending login before its user is saved.
func TestStepUp_ResetMeanwhile(t *testing.T) {
	r, _, sessions, clk := newMFAPageRouter(t)
	cookie := passwordSession(t, r)

	reads := 0
	clk.onRead = func() { reads++ }
	require.Equal(t, http.StatusFound, loginPageAuthorize(r, cookie, stepUpQuery()).Code)

	// The last clock reading of a step-up is the one that saves the user.
	last := reads
	reads = 0
	clk.onRead = func() {
		if reads++; reads == last {
			sessions.Clear()
		}
	}
	w := loginPageAuthorize(r, cookie, stepUpQuery())
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), errInvalidLogin)
	assert.Empty(t, w.Header().Get("Location"))
}

func TestStepUp_RefusedUser(t *testing.T) {
	for name, tc := range map[string]struct {
		blocked           bool
		extra             url.Values
		code, description string
	}{
		"blocked":    {blocked: true, code: "unauthorized", description: "user is blocked"},
		"non-member": {extra: url.Values{"organization": {"acme"}}, code: "access_denied", description: notMemberText},
	} {
		for _, prompt := range []string{"", "none"} {
			t.Run(name+" prompt="+prompt, func(t *testing.T) {
				f := newStoreFixture(t)
				f.create(storedAlice)
				f.seedAcme(t)
				_, cookie := f.pageLogin(t)
				if tc.blocked {
					f.block(t, "auth0|alice", true)
				}
				extra := stepUpQuery()
				maps.Copy(extra, tc.extra)
				extra.Set("prompt", prompt)

				w := loginPageAuthorize(f.r, cookie, extra)
				requireErrorRedirect(t, w, tc.code, tc.description)
			})
		}
	}
}

func TestStepUp_SessionEnded(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, r chi.Router, cookie *http.Cookie, page, id string){
		"logout": func(t *testing.T, r chi.Router, cookie *http.Cookie, page, id string) {
			t.Helper()
			logout(t, r, cookie)
			requireBackAtPassword(t, getAs(r, cookie, "/"+page+"?state="+url.QueryEscape(id)), id)
			requireBackAtPassword(t, mfaPostAs(r, cookie, page, id), id)
		},
		"another login": func(t *testing.T, r chi.Router, cookie *http.Cookie, page, id string) {
			t.Helper()
			other := pageID(t, loginPageAuthorize(r, cookie, url.Values{"prompt": {"login"}}))
			bob := loginCookieOf(t, formPostAs(r, cookie, "u/login", other, url.Values{"username": {"bob@example.com"}, "password": {"pw"}}))
			requireBackAtPassword(t, mfaPostAs(r, bob, page, id), id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, _, _ := newMFAPageRouter(t)
			cookie := passwordSession(t, r)
			page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
			end(t, r, cookie, page, id)
		})
	}
}

func TestStepUp_WithoutTheCookie(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	cookie := passwordSession(t, r)
	page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))

	// Unlike stepUpPage, mfaPost takes the page without its u/ prefix.
	requireBackAtPassword(t, mfaPost(r, strings.TrimPrefix(page, "u/"), id, otpForm(mfa.AcceptedOTP)), id)

	claims := exchangedIDClaims(t, r, appCode(t, mfaPostAs(r, cookie, page, id)))
	assert.Equal(t, "jane@example.com", claims["sub"])
}

func TestStepUp_PasswordAfterLogout(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	cookie := passwordSession(t, r)
	_, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	logout(t, r, cookie)

	page := nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id)
	require.Equal(t, pageOTP, page)
	claims := exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))))
	assert.Equal(t, "bob@example.com", claims["sub"])
	requireMFAClaims(t, claims)
}

// Deleting the user ends their session, even if the same id is created again:
// the open MFA page asks for the password.
func TestStepUp_UserDeletedMeanwhile(t *testing.T) {
	for name, recreated := range map[string]bool{"deleted": false, "created again": true} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			_, cookie := f.pageLogin(t)
			page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
			w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			if recreated {
				f.create(storedAlice)
			}

			requireBackAtPassword(t, mfaPostAs(f.r, cookie, page, id), id)

			w = f.pagePost(id, "alice@example.com", "Sup3r-secret!")
			if !recreated {
				assert.Empty(t, w.Header().Get("Location"))
				assert.Contains(t, w.Body.String(), errWrongCredentials)
				return
			}
			w = mfaPost(f.r, nextPage(t, w, id), id, otpForm(mfa.AcceptedOTP))
			claims := jwtClaims(t, f.exchange(t, w).IDToken)
			assert.Equal(t, "auth0|alice", claims["sub"])
			requireMFAClaims(t, claims)
		})
	}
}

func TestStepUp_SessionEndsMeanwhile(t *testing.T) {
	r, _, sessions, clk := newMFAPageRouter(t)
	reads := 0
	clk.onRead = func() { reads++ }
	cookie := passwordSession(t, r)
	reads = 0
	require.Equal(t, http.StatusFound, loginPageAuthorize(r, cookie, stepUpQuery()).Code)

	// The last clock reading of a step-up is the one that saves the user.
	last := reads
	reads = 0
	clk.onRead = func() {
		if reads++; reads == last {
			sessions.EndLogin(cookie.Value)
		}
	}
	page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
	clk.onRead = nil

	requireBackAtPassword(t, getAs(r, cookie, "/"+page+"?state="+url.QueryEscape(id)), id)
}

func TestStepUp_SessionEndsWhileSaving(t *testing.T) {
	// The session ends when the submission reads the clock for the nth time.
	for n := 1; ; n++ {
		r, factors, sessions, clk := newMFAPageRouter(t)
		cookie := passwordSession(t, r)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators())
		page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
		require.Equal(t, "u/mfa-begin-enroll-options", page)
		require.Equal(t, http.StatusFound, formPostAs(r, cookie, page, id, actionForm("otp")).Code)

		reads := 0
		clk.onRead = func() {
			if reads++; reads == n {
				sessions.EndLogin(cookie.Value)
			}
		}
		w := mfaPostAs(r, cookie, "u/"+pageSetupOTP, id)
		clk.onRead = nil
		cfg, ok := factors.GetUser("jane@example.com")
		require.True(t, ok)
		if reads < n {
			require.Greater(t, n, 1)
			assert.NotEmpty(t, cfg.Authenticators)
			return
		}
		assert.Empty(t, cfg.Authenticators, "ended at clock reading %d", n)
		requireBackAtPassword(t, w, id)
	}
}

// A session that ends while a code is being handled leaves the step-up asking
// for the password.
func TestStepUp_SessionEndsWhileSubmitting(t *testing.T) {
	code, recovery := otpForm(mfa.AcceptedOTP), otpForm(mfa.AcceptedRecoveryCode)
	for name, tc := range map[string]struct {
		auth        mfa.AuthenticatorConfig
		first, form url.Values // When set, first leads to the page that takes form.
		done        string     // Where the submission goes when it is in time.
	}{
		"right code":          {auth: otpAuth, form: code, done: "https://app/cb?code="},
		"right recovery code": {auth: recoveryAuth, form: recovery, done: pageNewCode},
		"new code saved":      {auth: recoveryAuth, first: recovery, form: savedForm(), done: "https://app/cb?code="},
	} {
		t.Run(name, func(t *testing.T) {
			// The session ends when the submission reads the clock for the nth time.
			for n := 1; ; n++ {
				r, factors, sessions, clk := newMFAPageRouter(t)
				cookie := passwordSession(t, r)
				setMFAUser(t, factors, "jane@example.com", withAuthenticators(tc.auth))
				page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
				if tc.first != nil {
					page = "u/" + nextPage(t, formPostAs(r, cookie, page, id, tc.first), id)
				}

				reads := 0
				clk.onRead = func() {
					if reads++; reads == n {
						sessions.EndLogin(cookie.Value)
					}
				}
				w := formPostAs(r, cookie, page, id, tc.form)
				clk.onRead = nil
				if strings.HasPrefix(w.Header().Get("Location"), tc.done) {
					require.Greater(t, n, 1)
					return
				}
				require.GreaterOrEqual(t, reads, n)
				requireBackAtPassword(t, w, id)
			}
		})
	}
}

// A new recovery code is shown on a page of its own, which may stay open a
// while: auth_time is still when MFA was passed.
func TestStepUp_AuthTimeIsWhenMFAWasPassed(t *testing.T) {
	// The recovery code page stays open a while before it is submitted.
	saveLater := func(t *testing.T, r chi.Router, clk *steppedClock, page, id string) (w *httptest.ResponseRecorder, passed time.Time) {
		t.Helper()
		passed = clk.Now()
		clk.Advance(3 * time.Minute)
		requirePage(t, mfaPost(r, page, id, url.Values{"action": {actionContinue}}), http.StatusBadRequest, newCodePage().Title)
		return mfaPost(r, page, id, savedForm()), passed
	}

	t.Run("recovery code", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(recoveryAuth))
		id, challenge := passPassword(t, r, "jane@example.com")
		page := nextPage(t, mfaPost(r, challenge, id, otpForm(mfa.AcceptedRecoveryCode)), id)
		passed := clk.Now()

		// Submitting the code again does not move it.
		clk.Advance(time.Minute)
		require.Equal(t, page, nextPage(t, mfaPost(r, challenge, id, otpForm(mfa.AcceptedRecoveryCode)), id))
		w, _ := saveLater(t, r, clk, page, id)

		claims := exchangedIDClaims(t, r, appCode(t, w))
		assert.InDelta(t, passed.Unix(), claims["auth_time"], 0)
	})

	t.Run("setup", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators())
		id, _ := passPassword(t, r, "jane@example.com")
		chooseSetup(t, r, id, "otp")
		clk.Advance(time.Minute)
		page := nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id)

		passed := clk.Now()
		clk.Advance(3 * time.Minute)
		claims := exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, savedForm())))
		assert.InDelta(t, passed.Unix(), claims["auth_time"], 0)
	})

	t.Run("step-up", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(recoveryAuth))
		cookie := passwordSession(t, r)
		challenge, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
		clk.Advance(time.Minute)
		page := nextPage(t, formPostAs(r, cookie, challenge, id, otpForm(mfa.AcceptedRecoveryCode)), id)

		passed := clk.Now()
		clk.Advance(3 * time.Minute)
		w := formPostAs(r, cookie, "u/"+page, id, savedForm())
		claims := exchangedIDClaims(t, r, appCode(t, w))
		requireMFAClaims(t, claims)
		assert.InDelta(t, passed.Unix(), claims["auth_time"], 0)

		// The new session keeps that time.
		code := appCode(t, loginPageAuthorize(r, loginCookieOf(t, w), nil))
		assert.InDelta(t, passed.Unix(), exchangedIDClaims(t, r, code)["auth_time"], 0)
	})

	t.Run("device", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(recoveryAuth))
		dc, uc, id, challenge := startActivateMFA(t, r)
		page := nextPage(t, mfaPost(r, challenge, id, otpForm(mfa.AcceptedRecoveryCode)), id)

		w, passed := saveLater(t, r, clk, page, id)
		confirm, _ := requireConfirm(t, r, w, uc)
		w = postActivate(r, nil, url.Values{"state": {stateOf(t, confirm)}, "action": {"confirm"}})
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		claims := jwtClaims(t, decodeToken(t, pollDevice(r, dc, "app")).IDToken)
		assert.InDelta(t, passed.Unix(), claims["auth_time"], 0)
	})
}

// A user who may not log in to the organization hears so for the password, not
// after a code.
func TestStepUp_NonMemberRefusedBeforeTheCode(t *testing.T) {
	for name, tc := range map[string]struct {
		extra    url.Values
		required bool
	}{
		"step-up":      {extra: stepUpQuery()},
		"required MFA": {extra: url.Values{}, required: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			f.seedAcme(t)
			f.mfa.SetRequired(tc.required)
			extra := url.Values{"organization": {"acme"}}
			maps.Copy(extra, tc.extra)

			id := f.authorizePage(t, extra)
			w := f.pagePost(id, "alice@example.com", "Sup3r-secret!")
			requireErrorRedirect(t, w, "access_denied", notMemberText)
			assert.Empty(t, w.Header().Get("Set-Cookie"))
			w = f.pagePost(id, "alice@example.com", "Sup3r-secret!")
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, w.Body.String(), errInvalidLogin)

			f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
			id = f.authorizePage(t, extra)
			assert.Equal(t, pageOTP, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
		})
	}
}

// Mount makes the MFA store itself, so a step-up challenges a live session and
// a logged-out browser alike.
func TestStepUp_WithoutAnMFAStore(t *testing.T) {
	t.Run("live session", func(t *testing.T) {
		r, _, _, _ := newLoginPageRouter(t, true)
		cookie := passwordSession(t, r)
		page, id := stepUpPage(t, loginPageAuthorize(r, cookie, stepUpQuery()))
		require.Equal(t, "u/mfa-otp-challenge", page)
		requireMFAClaims(t, exchangedIDClaims(t, r, appCode(t, mfaPostAs(r, cookie, page, id))))
	})
	t.Run("logged out", func(t *testing.T) {
		r, _, _, _ := newLoginPageRouter(t, true)
		id := pageID(t, loginPageAuthorize(r, nil, stepUpQuery()))
		page := nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id)
		require.Equal(t, pageOTP, page)
		requireMFAClaims(t, exchangedIDClaims(t, r, appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)))))
	})
}

// A step-up uses the MFA settings of the name the user typed to log in, when
// the email and the username of a stored user have their own.
func TestStepUp_SettingsOfTheTypedName(t *testing.T) {
	const bothNames = `{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","username":"alice","password":"Sup3r-secret!"}`
	notRequired := false
	newFixture := func(t *testing.T) *storeFixture {
		t.Helper()
		f := newStoreFixture(t)
		f.create(bothNames)
		for key, auth := range map[string]mfa.AuthenticatorConfig{"alice@example.com": smsAuth, "alice": voiceAuth} {
			setMFAUser(t, f.mfa, key, mfa.UserConfig{Required: &notRequired, Authenticators: []mfa.AuthenticatorConfig{auth}})
		}
		return f
	}
	// Step the session up, pass, and step the new one up.
	stepUpTwice := func(t *testing.T, f *storeFixture, cookie *http.Cookie, want string) {
		t.Helper()
		page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
		require.Equal(t, "u/"+want, page)
		cookie = loginCookieOf(t, mfaPostAs(f.r, cookie, page, id))
		page, _ = stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
		assert.Equal(t, "u/"+want, page)
	}

	for name, want := range map[string]string{"alice@example.com": pageSMS, "alice": pageVoice} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			w := f.pagePost(f.authorizePage(t, nil), name, "Sup3r-secret!")
			stepUpTwice(t, f, loginCookieOf(t, w), want)
		})
	}

	t.Run("session started on /activate", func(t *testing.T) {
		f := newFixture(t)
		_, userCode := startDevice(t, f.r, url.Values{"client_id": {"app"}})
		w := activatePost(f.r, activateStep(t, f.r, userCode), "alice", "Sup3r-secret!")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		stepUpTwice(t, f, loginCookieOf(t, w), pageVoice)
	})
}

// Of two step-ups of one session submitted at once, only one finishes.
func TestStepUp_TwoAtOnce(t *testing.T) {
	// The second is submitted when the first reads the clock for the nth time.
	for n := 1; ; n++ {
		// The code store reads the clock under its lock, where no second request
		// can be served, so it has a clock of its own.
		clk := &steppedClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
		ks, err := jwks.NewKeySet(jwks.Config{
			Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
		})
		require.NoError(t, err)
		r := chi.NewRouter()
		Mount(Deps{
			Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
			Log: zerolog.Nop(), PKCE: pkce.NewStore(), LoginPage: true,
		})
		cookie := passwordSession(t, r)
		// An ID token is minted after the finish, which reads the clock there.
		q := stepUpQuery()
		q.Set("response_type", "code id_token")
		q.Set("nonce", "n1")
		page, first := stepUpPage(t, loginPageAuthorize(r, cookie, q))
		_, second := stepUpPage(t, loginPageAuthorize(r, cookie, q))

		var other *httptest.ResponseRecorder
		reads := 0
		var hook func()
		hook = func() {
			if reads++; reads == n {
				clk.onRead = nil
				other = mfaPostAs(r, cookie, page, second)
				clk.onRead = hook
			}
		}
		clk.onRead = hook
		w := mfaPostAs(r, cookie, page, first)
		clk.onRead = nil
		if reads < n {
			require.Greater(t, n, 1)
			return
		}

		loser, id := other, second
		if !strings.Contains(w.Header().Get("Location"), "code=") {
			w, loser, id = other, w, first
		}
		assert.Contains(t, w.Header().Get("Location"), "code=")
		requireBackAtPassword(t, loser, id)
		if t.Failed() {
			t.Fatalf("submitted at clock reading %d", n)
		}
	}
}

func TestMount_OwnMFAStoreIsOnTheKeysClock(t *testing.T) {
	r, _, clk, _ := newLoginPageRouter(t, true)
	var factors *mfa.Store
	require.NoError(t, chi.Walk(r, func(_, _ string, h http.Handler, _ ...func(http.Handler) http.Handler) error {
		if a, ok := h.(*AuthorizeHandler); ok {
			factors = a.Token.MFA
		}
		return nil
	}))
	require.NotNil(t, factors)

	token := factors.Issue(mfa.Context{Subject: "jane@example.com"})
	_, ok := factors.Peek(token)
	assert.True(t, ok)
	clk.Advance(mfa.DefaultTokenTTL + time.Second)
	_, ok = factors.Peek(token)
	assert.False(t, ok)
}

// A step-up uses the typed name only while the user still logs in with it: after
// a rename it may be another user's.
func TestStepUp_RenamedUser(t *testing.T) {
	const withUsername = `{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","username":"alice","password":"Sup3r-secret!"}`
	notRequired := false
	for name, tc := range map[string]struct {
		typed, key string // Key has the voice settings, the email the SMS ones.
		rename     bool
		want       string
	}{
		"renamed":            {typed: "alice", key: "alice", rename: true, want: pageSMS},
		"typed another case": {typed: " ALICE ", key: "ALICE", want: pageVoice},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(withUsername)
			for key, auth := range map[string]mfa.AuthenticatorConfig{"alice@example.com": smsAuth, tc.key: voiceAuth} {
				setMFAUser(t, f.mfa, key, mfa.UserConfig{Required: &notRequired, Authenticators: []mfa.AuthenticatorConfig{auth}})
			}
			cookie := loginCookieOf(t, f.pagePost(f.authorizePage(t, nil), tc.typed, "Sup3r-secret!"))
			if tc.rename {
				w := f.serve(http.MethodPatch, "/api/v2/users/auth0%7Calice", `{"username":"alicia"}`)
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			}

			page, _ := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
			assert.Equal(t, "u/"+tc.want, page)
		})
	}
}

// A step-up that is refused after the code keeps its session, as a refused
// request that reuses one does.
func TestStepUp_RefusedKeepsTheSession(t *testing.T) {
	for name, setUp := range map[string]bool{"code page": false, "setup page": true} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			f.seedAcme(t)
			f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
			_, cookie := f.pageLogin(t)
			if setUp {
				setMFAUser(t, f.mfa, "alice@example.com", withAuthenticators())
			}
			extra := stepUpQuery()
			extra.Set("organization", "acme")
			page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, extra))
			if setUp {
				require.Equal(t, http.StatusFound, formPostAs(f.r, cookie, page, id, actionForm("otp")).Code)
				page = "u/" + pageSetupOTP
			}
			w := f.serve(http.MethodDelete, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
			require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

			requireErrorRedirect(t, mfaPostAs(f.r, cookie, page, id), "access_denied", notMemberText)
			assert.Equal(t, http.StatusBadRequest, mfaPostAs(f.r, cookie, page, id).Code)
			appCode(t, loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}}))
		})
	}
}

// A step-up that is refused after its session ended asks for the password.
func TestStepUp_SessionEndsWhileRefusing(t *testing.T) {
	for name, setUp := range map[string]bool{"code page": false, "setup page": true} {
		t.Run(name, func(t *testing.T) {
			// The session ends when the submission reads the clock for the nth time.
			finished := false
			for n := 1; ; n++ {
				f := newStoreFixture(t)
				f.create(storedAlice)
				_, cookie := f.pageLogin(t)
				if setUp {
					setMFAUser(t, f.mfa, "alice@example.com", withAuthenticators())
				}
				page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
				if setUp {
					require.Equal(t, http.StatusFound, formPostAs(f.r, cookie, page, id, actionForm("otp")).Code)
					page = "u/" + pageSetupOTP
				}
				f.block(t, "auth0|alice", true)

				reads := 0
				f.onRead = func() {
					if reads++; reads == n {
						f.sessions.EndLogin(cookie.Value)
					}
				}
				w := mfaPostAs(f.r, cookie, page, id)
				f.onRead = nil

				// Once the login is finished, ending the session changes nothing.
				if finished = finished || strings.HasPrefix(w.Header().Get("Location"), "https://app/cb"); finished {
					requireErrorRedirect(t, w, "unauthorized", "user is blocked")
				} else {
					requireBackAtPassword(t, w, id)
				}
				if reads < n {
					require.True(t, finished)
					require.Greater(t, n, 1)
					return
				}
				require.False(t, t.Failed(), "ended at clock reading %d", n)
			}
		})
	}
}

// A login that passed an MFA page was checked before its old session ended, so
// finishing it does not refuse it again: that would leave the user with none.
func TestStepUp_FinishDoesNotRefuseTwice(t *testing.T) {
	for name, tc := range map[string]struct {
		blocked           bool
		wantCode, wantMsg string
	}{
		"not a member": {wantCode: "access_denied", wantMsg: notMemberText},
		"blocked":      {blocked: true, wantCode: "unauthorized", wantMsg: "user is blocked"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			f.seedAcme(t)
			if tc.blocked {
				f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
				f.block(t, "auth0|alice", true)
			}
			h := &AuthorizeHandler{PKCE: f.pkce, Sessions: f.sessions, Token: &TokenHandler{Keys: f.keys, Mgmt: f.store, UserGeneration: f.store.UserGeneration}}
			q := url.Values{
				"client_id": {"app"}, "redirect_uri": {"https://app/cb"},
				"response_type": {"code"}, "state": {"s1"}, "organization": {"acme"},
			}
			u := session.PendingUser{Subject: "auth0|alice", Login: "alice@example.com", Stored: true, Gen: f.gen("auth0|alice")}
			finish := func(passedMFA bool) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				h.finishLogin(w, httptest.NewRequest("POST", "/u/"+pageOTP, nil), q, u, time.Now(), passedMFA)
				return w
			}

			appCode(t, finish(true))
			requireErrorRedirect(t, finish(false), tc.wantCode, tc.wantMsg)
		})
	}
}

// randHook calls before ahead of the next read of random bytes.
type randHook struct{ before func() }

func (h *randHook) Read(p []byte) (int, error) {
	if before := h.before; before != nil {
		h.before = nil
		before()
	}
	return rand.Read(p)
}

// Membership ends while a step-up saves its new method, after the login was
// checked: the old session still ends, and the login ends with a code and a new
// session. The user has a recovery code already, so saving is the last step.
func TestStepUp_MembershipEndsWhileSaving(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedAcme(t)
	f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
	_, cookie := f.pageLogin(t)
	recovery := recoveryAuth
	recovery.Active = new(bool) // Not confirmed, so there is still a method to set up.
	setMFAUser(t, f.mfa, "alice@example.com", withAuthenticators(recovery))
	extra := stepUpQuery()
	extra.Set("organization", "acme")
	page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, extra))
	require.Equal(t, http.StatusFound, formPostAs(f.r, cookie, page, id, actionForm("otp")).Code)

	// The first random bytes of the submission name the saved method.
	hook := &randHook{}
	uuid.SetRand(hook)
	defer uuid.SetRand(nil)
	left := 0
	hook.before = func() {
		assert.Contains(t, string(debug.Stack()), "mfa.(*Store).Enroll(", "membership must end during the save")
		left = f.serve(http.MethodDelete, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`).Code
	}
	w := mfaPostAs(f.r, cookie, "u/"+pageSetupOTP, id)
	require.Equal(t, http.StatusNoContent, left)

	cookie = loginCookieOf(t, w)
	appCode(t, w)
	appCode(t, loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}}))
}

// Without a code store Mount makes one, so the code of a login that asked for
// MFA still names its user and says that MFA was passed.
func TestStepUp_WithoutACodeStore(t *testing.T) {
	for name, loginPage := range map[string]bool{"login page": true, "approved at once": false} {
		t.Run(name, func(t *testing.T) {
			ks, err := jwks.NewKeySet(jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour})
			require.NoError(t, err)
			r := chi.NewRouter()
			Mount(Deps{Router: r, Keys: ks, Issuer: "https://mock/", Log: zerolog.Nop(), LoginPage: loginPage})
			extra := stepUpQuery()
			extra.Set("login_hint", "jane@example.com")

			var w *httptest.ResponseRecorder
			if loginPage {
				w = mfaLogin(t, r, extra)
			} else {
				w = loginPageAuthorize(r, nil, extra)
			}

			claims := exchangedIDClaims(t, r, appCode(t, w))
			requireMFAClaims(t, claims)
			assert.Equal(t, "jane@example.com", claims["sub"])
		})
	}
}
