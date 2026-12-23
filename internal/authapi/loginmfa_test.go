package authapi

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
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
)

// newMFAPageRouter is newLoginPageRouter with the login page on and an MFA store.
func newMFAPageRouter(t *testing.T) (chi.Router, *mfa.Store, *session.Store, *steppedClock) {
	t.Helper()
	clk := &steppedClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ks, err := jwks.NewKeySet(jwks.Config{
		Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clk.Now,
	})
	require.NoError(t, err)
	sessions := session.NewStore()
	factors := mfa.NewStore(mfa.WithNow(clk.Now))
	r := chi.NewRouter()
	Mount(Deps{
		Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: "https://mock/api/v2/",
		Log: zerolog.Nop(), PKCE: pkce.NewStore(pkce.WithNow(clk.Now)),
		Sessions: sessions, MFA: factors, LoginPage: true,
	})
	return r, factors, sessions, clk
}

func mfaGet(r chi.Router, page, id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/u/"+page+"?state="+url.QueryEscape(id), nil))
	return w
}

func mfaPost(r chi.Router, page, id string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/u/"+page+"?state="+url.QueryEscape(id), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// otpForm is what an MFA page submits with its Continue button.
func otpForm(code string) url.Values {
	return url.Values{"code": {code}, "action": {actionDefault}}
}

// nextPage asserts that w sends the login id on to another page, without
// logging anyone in, and returns that page.
func nextPage(t *testing.T, w *httptest.ResponseRecorder, id string) string {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Empty(t, w.Header().Get("Set-Cookie"))
	page, query, _ := strings.Cut(w.Header().Get("Location"), "?")
	require.Equal(t, "state="+url.QueryEscape(id), query, w.Header().Get("Location"))
	return page
}

func pageText(w *httptest.ResponseRecorder) string { return html.UnescapeString(w.Body.String()) }

// appCode asserts that w logs in to the app of loginPageAuthorize and returns
// the authorization code.
func appCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://app/cb", loc.Scheme+"://"+loc.Host+loc.Path)
	assert.Equal(t, "s1", loc.Query().Get("state"))
	require.NotEmpty(t, loc.Query().Get("code"))
	return loc.Query().Get("code")
}

// codeSubject exchanges code and returns the sub of the ID token.
func codeSubject(t *testing.T, r chi.Router, code string) string {
	t.Helper()
	return jwtSub(t, decodeToken(t, exchangeCode(r, code, "")).IDToken)
}

// passPassword starts a login, posts the password of username and returns the
// login id and the MFA page it was sent to.
func passPassword(t *testing.T, r chi.Router, username string) (id, page string) {
	t.Helper()
	id = pageID(t, loginPageAuthorize(r, nil, nil))
	return id, nextPage(t, postLogin(r, id, username, "pw"), id)
}

func setMFAUser(t *testing.T, factors *mfa.Store, key string, cfg mfa.UserConfig) {
	t.Helper()
	_, err := factors.SetUser(key, cfg)
	require.NoError(t, err)
}

var (
	otpAuth   = mfa.AuthenticatorConfig{Type: mfa.TypeOTP}
	smsAuth   = mfa.AuthenticatorConfig{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelSMS}
	emailAuth = mfa.AuthenticatorConfig{Type: mfa.TypeOOB, OOBChannel: mfa.ChannelEmail}
)

func withAuthenticators(auths ...mfa.AuthenticatorConfig) mfa.UserConfig {
	return mfa.UserConfig{Authenticators: auths}
}

func TestLoginMFA_NotNeeded(t *testing.T) {
	notRequired := false
	tests := map[string]func(t *testing.T, factors *mfa.Store){
		"mfa off": func(*testing.T, *mfa.Store) {},
		"required for everyone but this user": func(t *testing.T, factors *mfa.Store) {
			factors.SetRequired(true)
			setMFAUser(t, factors, "jane@example.com", mfa.UserConfig{Required: &notRequired, Authenticators: []mfa.AuthenticatorConfig{otpAuth}})
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			r, factors, _, _ := newMFAPageRouter(t)
			setup(t, factors)
			id := pageID(t, loginPageAuthorize(r, nil, nil))
			w := postLogin(r, id, "jane@example.com", "pw")
			appCode(t, w)
			assert.Contains(t, w.Header().Get("Set-Cookie"), loginCookieName+"=")
		})
	}
}

func TestLoginMFA_AsksWhenNeeded(t *testing.T) {
	required := true
	tests := []struct {
		name   string
		global bool
		cfg    *mfa.UserConfig
		want   string
	}{
		{name: "required for everyone, no settings", global: true, want: pageOTP},
		{name: "required for this user", cfg: &mfa.UserConfig{Required: &required, Authenticators: []mfa.AuthenticatorConfig{smsAuth}}, want: pageSMS},
		{name: "first of the user's list", global: true, cfg: &mfa.UserConfig{Authenticators: []mfa.AuthenticatorConfig{emailAuth, otpAuth}}, want: pageEmail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, factors, _, _ := newMFAPageRouter(t)
			factors.SetRequired(tc.global)
			if tc.cfg != nil {
				setMFAUser(t, factors, "jane@example.com", *tc.cfg)
			}
			_, page := passPassword(t, r, "jane@example.com")
			assert.Equal(t, tc.want, page)
		})
	}

	t.Run("stored user with settings under her email", func(t *testing.T) {
		f := newStoreFixture(t)
		f.create(storedAlice)
		setMFAUser(t, f.mfa, "alice@example.com", mfa.UserConfig{Required: &required, Authenticators: []mfa.AuthenticatorConfig{smsAuth}})
		id := f.authorizePage(t, nil)
		assert.Equal(t, pageSMS, nextPage(t, f.pagePost(id, "ALICE@example.com", "Sup3r-secret!"), id))
	})
}

func TestLoginMFA_CodePages(t *testing.T) {
	for _, page := range []string{pageOTP, pageSMS, pageVoice, pageEmail} {
		t.Run(page, func(t *testing.T) {
			r, factors, _, _ := newMFAPageRouter(t)
			factors.SetRequired(true)
			id, _ := passPassword(t, r, "jane@example.com")

			w := mfaGet(r, page, id)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			methods := mfaMethods(mfa.UserConfig{}, false)
			i := slices.IndexFunc(methods, func(m mfaMethod) bool { return m.page == page })
			require.GreaterOrEqual(t, i, 0)
			assert.Contains(t, pageText(w), methods[i].shown)
			assert.NotContains(t, w.Body.String(), `class="error"`)

			w = mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))
			code := appCode(t, w)
			assert.Contains(t, w.Header().Get("Set-Cookie"), loginCookieName+"=")
			assert.Equal(t, "jane@example.com", codeSubject(t, r, code))
		})
	}
}

func TestLoginMFA_CodeInput(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id, page := passPassword(t, r, "jane@example.com")

	for code, want := range map[string]string{
		"":        errCodeEmpty,
		"   ":     errCodeEmpty,
		"12345":   errCodeFormat,
		"1234567": errCodeFormat,
		"12345a":  errCodeFormat,
		"１２３４５６":  errCodeFormat,
		"000000":  errCodeWrong,
	} {
		w := mfaPost(r, page, id, otpForm(code))
		assert.Equal(t, http.StatusBadRequest, w.Code, "%q", code)
		assert.Contains(t, pageText(w), `<div class="error" role="alert">`+want+"</div>", "%q", code)
		assert.Contains(t, pageText(w), `value="`+code+`">`, "%q", code)
		assert.Empty(t, w.Header().Get("Set-Cookie"), "%q", code)
		assert.Empty(t, w.Header().Get("Location"), "%q", code)
	}
	appCode(t, mfaPost(r, page, id, otpForm(" 123456\r\n")))
}

func TestCodeError_RecoveryCode(t *testing.T) {
	recovery := mfaKinds[len(mfaKinds)-1]
	require.Equal(t, mfa.TypeRecoveryCode, recovery.typ)
	assert.Empty(t, codeError(recovery, " "+mfa.AcceptedRecoveryCode+" "))
	assert.Equal(t, errCodeEmpty, codeError(recovery, " "))
	assert.Equal(t, errCodeWrong, codeError(recovery, mfa.AcceptedOTP))
}

func TestLoginMFA_Buttons(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id, _ := passPassword(t, r, "jane@example.com")

	w := mfaPost(r, pageSMS, id, url.Values{"action": {actionResendCode}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `id="code"`)
	assert.Contains(t, pageText(w), "text message")
	assert.NotContains(t, w.Body.String(), `class="error"`)

	w = mfaPost(r, pageSMS, id, url.Values{"action": {actionPick}, "code": {"000000"}})
	assert.Equal(t, pagePicker, nextPage(t, w, id))

	for name, form := range map[string]url.Values{
		"unknown action": {"action": {"nope"}, "code": {mfa.AcceptedOTP}},
		"no action":      {"code": {mfa.AcceptedOTP}},
	} {
		t.Run(name, func(t *testing.T) {
			id, page := passPassword(t, r, "jane@example.com")
			appCode(t, mfaPost(r, page, id, form))
		})
	}
}

func TestLoginMFA_WrongPage(t *testing.T) {
	t.Run("before the password", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		id := pageID(t, loginPageAuthorize(r, nil, nil))
		assert.Equal(t, "login", nextPage(t, mfaGet(r, pageOTP, id), id))
		assert.Equal(t, "login", nextPage(t, mfaPost(r, pageOTP, id, otpForm(mfa.AcceptedOTP)), id))
		assert.Equal(t, http.StatusOK, getLoginPage(r, id).Code)
	})

	t.Run("a method the user does not have", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(smsAuth))
		id, _ := passPassword(t, r, "jane@example.com")
		assert.Equal(t, pageSMS, nextPage(t, mfaGet(r, pageEmail, id), id))
		assert.Equal(t, pageSMS, nextPage(t, mfaPost(r, pageEmail, id, otpForm(mfa.AcceptedOTP)), id))
		appCode(t, mfaPost(r, pageSMS, id, otpForm(mfa.AcceptedOTP)))
	})
}

func TestLoginMFA_NoActiveMethod(t *testing.T) {
	inactive := false
	unconfirmed := smsAuth
	unconfirmed.Active = &inactive
	for name, cfg := range map[string]mfa.UserConfig{
		"empty list":       withAuthenticators(),
		"only unconfirmed": withAuthenticators(unconfirmed),
	} {
		t.Run(name, func(t *testing.T) {
			r, factors, sessions, clk := newMFAPageRouter(t)
			factors.SetRequired(true)
			setMFAUser(t, factors, "jane@example.com", cfg)
			id := pageID(t, loginPageAuthorize(r, nil, nil))
			w := postLogin(r, id, "jane@example.com", "pw")
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, pageText(w), `role="alert">`+errNoMFAMethod+"</div>")
			assert.Contains(t, w.Body.String(), `value="jane@example.com"`)
			assert.Contains(t, w.Body.String(), `id="password"`)
			assert.Empty(t, w.Header().Get("Set-Cookie"))
			st, ok := sessions.PendingState(id, clk.Now())
			require.True(t, ok)
			assert.Nil(t, st.User)
		})
	}

	t.Run("emptied after the password", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		id, page := passPassword(t, r, "jane@example.com")
		setMFAUser(t, factors, "jane@example.com", withAuthenticators())
		for _, w := range []*httptest.ResponseRecorder{mfaGet(r, page, id), mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))} {
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, pageText(w), `role="alert">`+errNoMFAMethod+"</div>")
			assert.Empty(t, w.Header().Get("Set-Cookie"))
			assert.Empty(t, w.Header().Get("Location"))
		}
	})
}

func TestLoginMFA_SettingsAreLive(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	setMFAUser(t, factors, "jane@example.com", withAuthenticators(otpAuth))
	id, page := passPassword(t, r, "jane@example.com")
	require.Equal(t, pageOTP, page)

	factors.SetRequired(false)
	assert.Equal(t, http.StatusOK, mfaGet(r, pageOTP, id).Code)

	setMFAUser(t, factors, "jane@example.com", withAuthenticators(smsAuth))
	assert.Equal(t, pageSMS, nextPage(t, mfaGet(r, pageOTP, id), id))
}

func TestLoginMFA_UsedState(t *testing.T) {
	requireInvalid := func(t *testing.T, r chi.Router, id string) {
		t.Helper()
		for _, w := range []*httptest.ResponseRecorder{
			mfaGet(r, pageOTP, id),
			mfaPost(r, pageOTP, id, otpForm(mfa.AcceptedOTP)),
			getLoginPage(r, id),
			postLogin(r, id, "jane@example.com", "pw"),
		} {
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Contains(t, pageText(w), errInvalidLogin)
			assert.Empty(t, w.Header().Get("Set-Cookie"))
			assert.Empty(t, w.Header().Get("Location"))
		}
	}

	t.Run("finished", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		id, page := passPassword(t, r, "jane@example.com")
		appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)))
		requireInvalid(t, r, id)
	})

	t.Run("expired", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		id, _ := passPassword(t, r, "jane@example.com")
		clk.Advance(10 * time.Minute)
		requireInvalid(t, r, id)
	})

	t.Run("password at minute 9", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		id := pageID(t, loginPageAuthorize(r, nil, nil))
		clk.Advance(9 * time.Minute)
		nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id)
		clk.Advance(time.Minute)
		requireInvalid(t, r, id)
	})
}

func TestLoginMFA_LoginAgainStartsOver(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id, page := passPassword(t, r, "jane@example.com")
	require.Equal(t, pageOTP, page)
	require.Equal(t, page, nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id))
	code := appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)))
	assert.Equal(t, "bob@example.com", codeSubject(t, r, code))
}

func TestLoginMFA_TwoSubmissions(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id, page := passPassword(t, r, "jane@example.com")

	results := make([]*httptest.ResponseRecorder, 20)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))
		}()
	}
	wg.Wait()

	finished := 0
	for _, w := range results {
		if w.Code == http.StatusFound {
			appCode(t, w)
			finished++
			continue
		}
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
	assert.Equal(t, 1, finished)
}

func TestLoginMFA_StoredUserChanged(t *testing.T) {
	changes := map[string]struct {
		query       url.Values
		apply       func(t *testing.T, f *storeFixture)
		error, desc string
	}{
		"blocked": {
			apply: func(t *testing.T, f *storeFixture) { f.block(t, "auth0|alice", true) },
			error: "unauthorized", desc: blockedText,
		},
		"deleted": {
			apply: func(t *testing.T, f *storeFixture) {
				w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
				require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			},
			error: "access_denied", desc: errWrongCredentials,
		},
		"removed from the organization": {
			query: url.Values{"organization": {"acme"}},
			apply: func(t *testing.T, f *storeFixture) {
				w := f.serve(http.MethodDelete, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
				require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			},
			error: "access_denied", desc: notMemberText,
		},
	}
	setup := func(t *testing.T) *storeFixture {
		t.Helper()
		f := newStoreFixture(t)
		f.create(storedAlice)
		f.seedAcme(t)
		f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
		return f
	}
	refused := func(t *testing.T, f *storeFixture, w *httptest.ResponseRecorder, wantError, wantDesc string) {
		t.Helper()
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "https://app/cb", loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, wantError, loc.Query().Get("error"))
		assert.Equal(t, wantDesc, loc.Query().Get("error_description"))
		assert.Empty(t, loc.Query().Get("code"))
		for _, cookie := range w.Result().Cookies() {
			silent := loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}})
			assert.NotContains(t, silent.Header().Get("Location"), "code=")
		}
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Run("between password check and finish", func(t *testing.T) {
				f := setup(t)
				afterStoredLogin = func() {
					afterStoredLogin = func() {}
					change.apply(t, f)
				}
				t.Cleanup(func() { afterStoredLogin = func() {} })
				w := f.pagePost(f.authorizePage(t, change.query), "alice@example.com", "Sup3r-secret!")
				refused(t, f, w, change.error, change.desc)
			})

			t.Run("between password and code", func(t *testing.T) {
				f := setup(t)
				f.mfa.SetRequired(true)
				id := f.authorizePage(t, change.query)
				page := nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id)
				before := f.loginCount(t)
				change.apply(t, f)
				w := mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP))
				refused(t, f, w, change.error, change.desc)
				assert.Equal(t, before, f.loginCount(t))
			})
		})
	}
}

var formCodeRe = regexp.MustCompile(`(name="code" value=")[^"]*`)

func TestLoginMFA_FinishMatchesPlainLogin(t *testing.T) {
	codeParamRe := regexp.MustCompile(`code=[^&]*`)
	for name, extra := range map[string]url.Values{
		"form_post":             {"response_mode": {"form_post"}},
		"relative redirect_uri": {"redirect_uri": {"cb"}},
		"organization":          {"organization": {"acme"}},
	} {
		t.Run(name, func(t *testing.T) {
			// The answer with its random code blanked.
			shape := func(w *httptest.ResponseRecorder) (int, string, string) {
				return w.Code, formCodeRe.ReplaceAllString(w.Body.String(), "$1"),
					codeParamRe.ReplaceAllString(w.Header().Get("Location"), "code=")
			}
			plain, _, _, _ := newMFAPageRouter(t)
			want := postLogin(plain, pageID(t, loginPageAuthorize(plain, nil, extra)), "jane@example.com", "pw")

			r, factors, _, _ := newMFAPageRouter(t)
			factors.SetRequired(true)
			id := pageID(t, loginPageAuthorize(r, nil, extra))
			page := nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id)
			got := mfaPost(r, page, id, otpForm(mfa.AcceptedOTP))

			wantStatus, wantBody, wantLocation := shape(want)
			gotStatus, gotBody, gotLocation := shape(got)
			assert.Equal(t, wantStatus, gotStatus)
			assert.Equal(t, wantBody, gotBody)
			assert.Equal(t, wantLocation, gotLocation)
		})
	}

	t.Run("auth_time is the moment of the code", func(t *testing.T) {
		r, factors, _, clk := newMFAPageRouter(t)
		factors.SetRequired(true)
		id, page := passPassword(t, r, "jane@example.com")
		clk.Advance(3 * time.Minute)
		code := appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)))
		idc := jwtClaims(t, decodeToken(t, exchangeCode(r, code, "")).IDToken)
		assert.InDelta(t, clk.Now().Unix(), idc["auth_time"], 0)
	})
}

// The picker and the last page have no route yet, so pageFor is asked directly.
func TestPageFor(t *testing.T) {
	two := mfaMethods(withAuthenticators(smsAuth, otpAuth), true)
	passed := session.PendingState{User: &session.PendingUser{}}
	accepted := session.PendingState{User: &session.PendingUser{}, Progress: session.PendingProgress{LastPage: pageNewCode}}

	assert.Equal(t, pagePicker, pageFor(passed, two, pagePicker))
	assert.Equal(t, pageSMS, pageFor(passed, two[:1], pagePicker))
	assert.Equal(t, pageNewCode, pageFor(accepted, two, pageOTP))
	assert.Equal(t, pageNewCode, pageFor(accepted, nil, pageOTP))
}

func TestLoginMFA_MalformedForm(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	id, page := passPassword(t, r, "jane@example.com")

	req := httptest.NewRequest("POST", "/u/"+page+"?state="+url.QueryEscape(id), strings.NewReader("code=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, pageText(w), errInvalidLogin)
	appCode(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)))
}
