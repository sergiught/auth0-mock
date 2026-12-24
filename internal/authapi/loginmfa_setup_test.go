package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
)

// unconfirmed is a as an enrollment that was never confirmed.
func unconfirmed(a mfa.AuthenticatorConfig) mfa.AuthenticatorConfig {
	a.Active = new(bool)
	return a
}

// newSetupLogin is a password-passed login of jane@example.com, who needs MFA
// and has no active method.
func newSetupLogin(t *testing.T) (r chi.Router, factors *mfa.Store, id string) {
	t.Helper()
	r, factors, _, _ = newMFAPageRouter(t)
	factors.SetRequired(true)
	setMFAUser(t, factors, "jane@example.com", withAuthenticators())
	id, page := passPassword(t, r, "jane@example.com")
	require.Equal(t, pageSetup, page)
	return r, factors, id
}

// chooseSetup picks the kind with the button value action on the first setup
// page.
func chooseSetup(t *testing.T, r chi.Router, id, action string) {
	t.Helper()
	page := mfaSetups[setupIndex(action)].page
	require.Equal(t, page, nextPage(t, mfaPost(r, pageSetup, id, actionForm(action)), id))
}

// phoneForm is what a phone number page submits.
func phoneForm(phone string) url.Values {
	return url.Values{"phone": {phone}, "action": {actionDefault}}
}

// kindText is the text of the challenge of the kind action for name.
func kindText(action, name string) string {
	return strings.Replace(kindOf(action).text, "%s", name, 1)
}

// authTypes is the type of every authenticator of key, with whether it is
// active.
func authTypes(t *testing.T, factors *mfa.Store, key string) []string {
	t.Helper()
	cfg, ok := factors.GetUser(key)
	require.True(t, ok, key)
	out := []string{}
	for _, a := range cfg.Authenticators {
		state := " active"
		if a.Active != nil && !*a.Active {
			state = " unconfirmed"
		}
		out = append(out, a.Type+state)
	}
	return out
}

var enrolledOTP = []string{"otp active", "recovery-code active"}

func savedForm() url.Values { return url.Values{"saved": {"on"}, "action": {actionContinue}} }

// endWhileSaving submits the code of the setup start returns, a new one for
// every time the submission reads the clock, and calls end at that reading. All
// readings come before the save, so nothing may be saved for key.
func endWhileSaving(t *testing.T, key string, start func() (r chi.Router, factors *mfa.Store, onRead *func(), id string, end func())) {
	t.Helper()
	for n := 1; ; n++ {
		r, factors, onRead, id, end := start()
		reads := 0
		*onRead = func() {
			if reads++; reads == n {
				end()
			}
		}
		mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
		*onRead = nil
		if reads < n {
			require.Greater(t, n, 1)
			return
		}
		cfg, _ := factors.GetUser(key)
		assert.Empty(t, cfg.Authenticators, "ended at clock reading %d", n)
	}
}

func TestLoginMFASetup_StartPage(t *testing.T) {
	required := true
	for name, cfg := range map[string]mfa.UserConfig{
		"empty list":       withAuthenticators(),
		"no list":          {Required: &required},
		"only unconfirmed": withAuthenticators(unconfirmed(smsAuth)),
	} {
		t.Run(name, func(t *testing.T) {
			r, factors, sessions, clk := newMFAPageRouter(t)
			factors.SetRequired(true)
			setMFAUser(t, factors, "jane@example.com", cfg)

			id, page := passPassword(t, r, "jane@example.com")
			require.Equal(t, pageSetup, page)
			w := mfaGet(r, pageSetup, id)
			requirePage(t, w, http.StatusOK, titleSetup)
			assert.Contains(t, pageText(w), textSetup)
			assert.Equal(t, []string{"otp", "sms", "voice", "push-notification"}, buttonValues(w.Body.String()))
			assert.Contains(t, pageText(w), ">"+kindOf("otp").button+"</button>")

			requirePage(t, mfaPost(r, pageSetup, id, actionForm("email")), http.StatusOK, titleSetup)
			st, ok := sessions.PendingState(id, clk.Now())
			require.True(t, ok)
			assert.Empty(t, st.Progress.Method)

			_, uc := startDevice(t, r, url.Values{"client_id": {"app"}})
			_, page = activateMFA(t, activatePost(r, activateStep(t, r, uc), "jane@example.com", "pw"))
			assert.Equal(t, pageSetup, page)
		})
	}
}

func TestLoginMFASetup_OTP(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseSetup(t, r, id, "otp")

	w := mfaGet(r, pageSetupOTP, id)
	requirePage(t, w, http.StatusOK, titleSetupMethod)
	assert.Contains(t, pageText(w), textSetupOTP)
	assert.Contains(t, pageText(w), "<strong>"+associateSecret+"</strong>")
	assert.Contains(t, pageText(w), ">"+kindOf("otp").label+"</label>")
	assert.Contains(t, pageText(w), hintCode)
	assert.Equal(t, []string{actionDefault, actionPick}, buttonValues(w.Body.String()))
	assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageSetupOTP, id, actionForm(actionPick)), id))

	for code, msg := range map[string]string{"": errCodeEmpty, "12ab": errCodeFormat, "999999": errCodeWrong} {
		w = mfaPost(r, pageSetupOTP, id, otpForm(code))
		requirePage(t, w, http.StatusBadRequest, titleSetupMethod)
		assert.Contains(t, pageText(w), `role="alert">`+msg+"</div>", code)
	}

	assert.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	assert.Equal(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
	assert.Equal(t, pageSetupRecovery, nextPage(t, mfaGet(r, pageSetup, id), id))

	w = mfaGet(r, pageSetupRecovery, id)
	requirePage(t, w, http.StatusOK, titleSaveCode)
	assert.Contains(t, pageText(w), "<strong>"+mfa.AcceptedRecoveryCode+"</strong>")
	assert.Equal(t, []string{actionContinue}, buttonValues(w.Body.String()))
	w = mfaPost(r, pageSetupRecovery, id, actionForm(actionContinue))
	requirePage(t, w, http.StatusBadRequest, titleSaveCode)
	assert.Contains(t, pageText(w), `role="alert">`+errCodeUnsaved+"</div>")

	requireLogin(t, r, mfaPost(r, pageSetupRecovery, id, savedForm()))

	_, page := passPassword(t, r, "jane@example.com")
	assert.Equal(t, pageOTP, page)
}

func TestLoginMFASetup_Device(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	setMFAUser(t, factors, "jane@example.com", withAuthenticators())
	_, uc, id, page := startActivateMFA(t, r)
	require.Equal(t, pageSetup, page)
	chooseSetup(t, r, id, "otp")
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	requireConfirm(t, r, mfaPost(r, pageSetupRecovery, id, savedForm()), uc)
}

func TestLoginMFASetup_DeviceStepGone(t *testing.T) {
	// The login of jane@example.com, up to the code of the authenticator app.
	setup := func(t *testing.T) (r chi.Router, factors *mfa.Store, clk *steppedClock, step, uc string) {
		t.Helper()
		r, factors, _, clk = newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators())
		_, uc = startDevice(t, r, url.Values{"client_id": {"app"}})
		// So that the device code can expire while the login is still pending.
		clk.Advance(6 * time.Minute)
		return r, factors, clk, activateStep(t, r, uc), uc
	}
	chosen := func(t *testing.T, r chi.Router, step string) (id string) {
		t.Helper()
		id, page := activateMFA(t, activatePost(r, step, "jane@example.com", "pw"))
		require.Equal(t, pageSetup, page)
		chooseSetup(t, r, id, "otp")
		return id
	}
	refused := func(t *testing.T, r chi.Router, factors *mfa.Store, id string) {
		t.Helper()
		requireActivateError(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), errInvalidCode)
		assert.Empty(t, authTypes(t, factors, "jane@example.com"))
	}

	t.Run("used up", func(t *testing.T) {
		r, factors, _, step, uc := setup(t)
		id := chosen(t, r, step)
		other, page := activateMFA(t, activatePost(r, step, "bob@example.com", "pw"))
		requireConfirm(t, r, mfaPost(r, page, other, otpForm(mfa.AcceptedOTP)), uc)
		refused(t, r, factors, id)
	})

	t.Run("expired", func(t *testing.T) {
		r, factors, clk, step, _ := setup(t)
		id := chosen(t, r, step)
		// Past the device code's 15 minutes, within the login's 10.
		clk.Advance(9*time.Minute + time.Second)
		refused(t, r, factors, id)
	})

	for name, end := range map[string]func(t *testing.T, r chi.Router, factors *mfa.Store, step, uc string){
		"used up while saving": func(t *testing.T, r chi.Router, factors *mfa.Store, step, _ string) {
			t.Helper()
			factors.SetRequired(false)
			require.Equal(t, http.StatusOK, activatePost(r, step, "bob@example.com", "pw").Code)
		},
		"replaced while saving": func(t *testing.T, r chi.Router, _ *mfa.Store, _, uc string) {
			t.Helper()
			activateStep(t, r, uc)
		},
	} {
		t.Run(name, func(t *testing.T) {
			endWhileSaving(t, "jane@example.com", func() (chi.Router, *mfa.Store, *func(), string, func()) {
				r, factors, clk, step, uc := setup(t)
				return r, factors, &clk.onRead, chosen(t, r, step), func() { end(t, r, factors, step, uc) }
			})
		})
	}
}

func TestLoginMFASetup_NothingSavedEarly(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	before, ok := factors.GetUser("jane@example.com")
	require.True(t, ok)

	mfaGet(r, pageSetup, id)
	chooseSetup(t, r, id, "otp")
	mfaGet(r, pageSetupOTP, id)
	mfaPost(r, pageSetupOTP, id, otpForm("999999"))
	mfaPost(r, pageSetupOTP, id, actionForm(actionPick))

	after, ok := factors.GetUser("jane@example.com")
	require.True(t, ok)
	assert.Equal(t, before, after)
}

func TestLoginMFASetup_ExistingRecoveryCode(t *testing.T) {
	recovery := mfa.AuthenticatorConfig{Type: mfa.TypeRecoveryCode}

	t.Run("unconfirmed", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(unconfirmed(recovery)))
		id, page := passPassword(t, r, "jane@example.com")
		require.Equal(t, pageSetup, page)
		chooseSetup(t, r, id, "otp")
		requireLogin(t, r, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)))
		assert.ElementsMatch(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
	})

	// An active recovery code is a method of its own, so it is asked for.
	t.Run("active", func(t *testing.T) {
		_, _, page := newMFALogin(t, recovery)
		assert.Equal(t, pageRecovery, page)
	})
}

func TestLoginMFASetup_KeyByLogin(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.mfa.SetRequired(true)
	setMFAUser(t, f.mfa, "alice@example.com", withAuthenticators())
	id := f.authorizePage(t, nil)
	require.Equal(t, pageSetup, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
	chooseSetup(t, f.r, id, "otp")
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))

	assert.Equal(t, enrolledOTP, authTypes(t, f.mfa, "alice@example.com"))
	_, ok := f.mfa.GetUser("auth0|alice")
	assert.False(t, ok)
}

func TestLoginMFASetup_WrongPages(t *testing.T) {
	t.Run("during setup", func(t *testing.T) {
		r, factors, id := newSetupLogin(t)
		for _, page := range []string{pageOTP, pagePicker, pageSetupOTP, pageSetupRecovery} {
			assert.Equal(t, pageSetup, nextPage(t, mfaGet(r, page, id), id), page)
			assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), id), page)
			assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, page, id, savedForm()), id), page)
		}
		assert.Empty(t, authTypes(t, factors, "jane@example.com"))

		require.Equal(t, pageSetupSMS, nextPage(t, mfaPost(r, pageSetup, id, actionForm("sms")), id))
		assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
		assert.Empty(t, authTypes(t, factors, "jane@example.com"))

		require.Equal(t, pageSetupSMSVerify, nextPage(t, mfaPost(r, pageSetupSMS, id, phoneForm("+15550100123")), id))
		assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageSetupVoiceVerify, id, otpForm(mfa.AcceptedOTP)), id))
		assert.Empty(t, authTypes(t, factors, "jane@example.com"))
	})

	t.Run("user with a method", func(t *testing.T) {
		r, id, page := newMFALogin(t, smsAuth)
		require.Equal(t, pageSMS, page)
		for _, setup := range []string{pageSetup, pageSetupOTP, pageSetupRecovery} {
			assert.Equal(t, pageSMS, nextPage(t, mfaGet(r, setup, id), id), setup)
			assert.Equal(t, pageSMS, nextPage(t, mfaPost(r, setup, id, actionForm("otp")), id), setup)
		}
	})
}

// A choice the session store refuses goes to the first setup page, which sorts
// out where the login stands.
func TestLoginMFASetup_ChoiceRefused(t *testing.T) {
	sessions := session.NewStore()
	h := &LoginMFAHandler{Authorize: &AuthorizeHandler{Sessions: sessions}}
	now := time.Now()
	id := sessions.StartPending(url.Values{}, now.Add(time.Minute))
	require.True(t, sessions.SetPendingUser(id, session.PendingUser{Subject: "jane@example.com"}, now))
	last := session.PendingProgress{LastPage: pageSetupRecovery}
	require.True(t, sessions.SetPendingProgress(id, 1, last, now))

	for name, attempt := range map[string]uint64{"last page recorded": 1, "old attempt": 0} {
		w := httptest.NewRecorder()
		h.choose(w, id, attempt, session.PendingProgress{Method: "otp"}, pageSetupOTP)
		assert.Equal(t, pageSetup, nextPage(t, w, id), name)
		st, ok := sessions.PendingState(id, now)
		require.True(t, ok, name)
		assert.Equal(t, last, st.Progress, name)
	}
}

func TestLoginMFASetup_UserChanged(t *testing.T) {
	remove := func(t *testing.T, f *storeFixture, path, body string) {
		t.Helper()
		w := f.serve(http.MethodDelete, path, body)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	}
	changes := map[string]struct {
		org               url.Values
		apply             func(t *testing.T, f *storeFixture)
		error, desc, page string // What the app gets, and what /activate shows.
	}{
		"blocked": {
			apply: func(t *testing.T, f *storeFixture) { f.block(t, "auth0|alice", true) },
			error: "unauthorized", desc: blockedText, page: blockedText,
		},
		"deleted": {
			apply: func(t *testing.T, f *storeFixture) { remove(t, f, "/api/v2/users/auth0%7Calice", "") },
			error: "access_denied", desc: errWrongCredentials, page: errInvalidCode,
		},
		"left the organization": {
			org: url.Values{"organization": {"acme"}},
			apply: func(t *testing.T, f *storeFixture) {
				remove(t, f, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
			},
			error: "access_denied", desc: notMemberText, page: notMemberText,
		},
	}
	setup := func(t *testing.T) *storeFixture {
		t.Helper()
		f := newStoreFixture(t)
		f.create(storedAlice)
		f.seedAcme(t)
		f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
		f.mfa.SetRequired(true)
		setMFAUser(t, f.mfa, "auth0|alice", withAuthenticators())
		return f
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Run("app", func(t *testing.T) {
				f := setup(t)
				id := f.authorizePage(t, change.org)
				require.Equal(t, pageSetup, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
				chooseSetup(t, f.r, id, "otp")
				change.apply(t, f)

				w := mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
				require.Equal(t, http.StatusFound, w.Code, w.Body.String())
				loc, err := url.Parse(w.Header().Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, "https://app/cb", loc.Scheme+"://"+loc.Host+loc.Path)
				assert.Equal(t, change.error, loc.Query().Get("error"))
				assert.Equal(t, change.desc, loc.Query().Get("error_description"))
				assert.Empty(t, loc.Query().Get("code"))
				assert.Empty(t, authTypes(t, f.mfa, "auth0|alice"))
			})

			t.Run("device", func(t *testing.T) {
				f := setup(t)
				form := url.Values{"client_id": {"app"}}
				if org := change.org.Get("organization"); org != "" {
					form.Set("organization", org)
				}
				_, uc := startDevice(t, f.r, form)
				id, page := activateMFA(t, activatePost(f.r, activateStep(t, f.r, uc), "alice@example.com", "Sup3r-secret!"))
				require.Equal(t, pageSetup, page)
				chooseSetup(t, f.r, id, "otp")
				change.apply(t, f)

				requireActivateError(t, mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), change.page)
				assert.Empty(t, authTypes(t, f.mfa, "auth0|alice"))
			})

			t.Run("while saving", func(t *testing.T) {
				endWhileSaving(t, "auth0|alice", func() (chi.Router, *mfa.Store, *func(), string, func()) {
					f := setup(t)
					id := f.authorizePage(t, change.org)
					require.Equal(t, pageSetup, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
					chooseSetup(t, f.r, id, "otp")
					return f.r, f.mfa, &f.onRead, id, func() { change.apply(t, f) }
				})
			})
		})
	}
}

// A blocked user who is unblocked while their code is submitted either sets up
// the method or is refused, but never logs in without it.
func TestLoginMFASetup_UnblockedWhileRefused(t *testing.T) {
	for name, login := range map[string]func(t *testing.T, f *storeFixture) (id string){
		"app": func(t *testing.T, f *storeFixture) string {
			t.Helper()
			id := f.authorizePage(t, nil)
			require.Equal(t, pageSetup, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
			return id
		},
		"device": func(t *testing.T, f *storeFixture) string {
			t.Helper()
			_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
			id, page := activateMFA(t, activatePost(f.r, activateStep(t, f.r, uc), "alice@example.com", "Sup3r-secret!"))
			require.Equal(t, pageSetup, page)
			return id
		},
	} {
		t.Run(name, func(t *testing.T) {
			// Unblocked when the submission reads the clock for the nth time.
			for n := 1; ; n++ {
				f := newStoreFixture(t)
				f.create(storedAlice)
				f.mfa.SetRequired(true)
				setMFAUser(t, f.mfa, "auth0|alice", withAuthenticators())
				id := login(t, f)
				chooseSetup(t, f.r, id, "otp")
				f.block(t, "auth0|alice", true)

				reads := 0
				f.onRead = func() {
					if reads++; reads == n {
						f.block(t, "auth0|alice", false)
					}
				}
				w := mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
				f.onRead = nil

				location := w.Header().Get("Location")
				if strings.HasPrefix(location, pageSetupRecovery+"?") {
					assert.Equal(t, enrolledOTP, authTypes(t, f.mfa, "auth0|alice"))
				} else {
					assert.Empty(t, authTypes(t, f.mfa, "auth0|alice"))
					assert.Empty(t, w.Header().Get("Set-Cookie"), "unblocked at clock reading %d", n)
					assert.Contains(t, location+pageText(w), map[string]string{
						"app": url.QueryEscape(blockedText), "device": blockedText,
					}[name], "unblocked at clock reading %d", n)
				}
				if reads < n {
					require.Greater(t, n, 1)
					return
				}
			}
		})
	}
}

// A refused setup whose login ends before the refusal is an invalid login.
func TestLoginMFASetup_LoginEndsWhileRefused(t *testing.T) {
	for n := 1; ; n++ {
		f := newStoreFixture(t)
		f.create(storedAlice)
		f.mfa.SetRequired(true)
		setMFAUser(t, f.mfa, "auth0|alice", withAuthenticators())
		id := f.authorizePage(t, nil)
		require.Equal(t, pageSetup, nextPage(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"), id))
		chooseSetup(t, f.r, id, "otp")
		f.block(t, "auth0|alice", true)

		reads := 0
		f.onRead = func() {
			if reads++; reads == n {
				f.sessions.Clear()
			}
		}
		w := mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
		f.onRead = nil
		if reads < n {
			require.Greater(t, n, 1)
			return
		}

		assert.Equal(t, http.StatusBadRequest, w.Code, "ended at clock reading %d", n)
		assert.Contains(t, pageText(w), errInvalidLogin, "ended at clock reading %d", n)
		assert.Empty(t, w.Header().Get("Location"))
		assert.Empty(t, authTypes(t, f.mfa, "auth0|alice"))
	}
}

func TestLoginMFASetup_TwoSubmissions(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseSetup(t, r, id, "otp")

	const n = 20
	results := make([]*httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results[i] = mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
		}()
	}
	close(start)
	wg.Wait()

	for _, w := range results {
		assert.Equal(t, pageSetupRecovery, nextPage(t, w, id))
	}
	assert.Equal(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
}

// Whatever ends or replaces the login before its setup is saved, nothing is
// saved.
func TestLoginMFASetup_LoginEndsWhileSaving(t *testing.T) {
	ends := map[string]func(t *testing.T, r chi.Router, factors *mfa.Store, sessions *session.Store, id string){
		"another user's password": func(t *testing.T, r chi.Router, _ *mfa.Store, _ *session.Store, id string) {
			t.Helper()
			require.Equal(t, pageOTP, nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id))
		},
		"a login without MFA": func(t *testing.T, r chi.Router, factors *mfa.Store, _ *session.Store, id string) {
			t.Helper()
			factors.SetRequired(false)
			appCode(t, postLogin(r, id, "bob@example.com", "pw"))
		},
		"a reset": func(_ *testing.T, _ chi.Router, factors *mfa.Store, sessions *session.Store, _ string) {
			sessions.Clear()
			factors.Reset()
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			endWhileSaving(t, "jane@example.com", func() (chi.Router, *mfa.Store, *func(), string, func()) {
				r, factors, sessions, clk := newMFAPageRouter(t)
				factors.SetRequired(true)
				setMFAUser(t, factors, "jane@example.com", withAuthenticators())
				id, page := passPassword(t, r, "jane@example.com")
				require.Equal(t, pageSetup, page)
				chooseSetup(t, r, id, "otp")
				return r, factors, &clk.onRead, id, func() { end(t, r, factors, sessions, id) }
			})
		})
	}
}

// A user who picks another method or phone number while the code of the first
// is submitted keeps that choice, and nothing is saved.
func TestLoginMFASetup_ChoiceChangesWhileSaving(t *testing.T) {
	for name, tc := range map[string]struct {
		from, to session.PendingProgress
		page     string
	}{
		"another method": {
			from: session.PendingProgress{Method: "otp"}, page: pageSetupOTP,
			to: session.PendingProgress{Method: "sms"},
		},
		"another phone number": {
			from: session.PendingProgress{Method: "sms", Phone: "+15550100123"}, page: pageSetupSMSVerify,
			to: session.PendingProgress{Method: "sms", Phone: "+15550100456"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			// At the first clock reading the submission has not read the login
			// yet, so a change there comes before it.
			for n := 2; ; n++ {
				r, factors, sessions, clk := newMFAPageRouter(t)
				factors.SetRequired(true)
				setMFAUser(t, factors, "jane@example.com", withAuthenticators())
				id, _ := passPassword(t, r, "jane@example.com")
				require.True(t, sessions.SetPendingProgress(id, 1, tc.from, clk.now))

				reads := 0
				clk.onRead = func() {
					if reads++; reads == n {
						require.True(t, sessions.SetPendingProgress(id, 1, tc.to, clk.now))
					}
				}
				w := mfaPost(r, tc.page, id, otpForm(mfa.AcceptedOTP))
				clk.onRead = nil
				if reads < n {
					require.Greater(t, n, 2)
					return
				}

				assert.Equal(t, pageSetup, nextPage(t, w, id), "changed at clock reading %d", n)
				assert.Empty(t, authTypes(t, factors, "jane@example.com"), "changed at clock reading %d", n)
				st, ok := sessions.PendingState(id, clk.now)
				require.True(t, ok)
				assert.Equal(t, tc.to, st.Progress, "changed at clock reading %d", n)
			}
		})
	}
}

func TestLoginMFASetup_BecameEnrolled(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseSetup(t, r, id, "otp")

	token := challengeToken(t, r, userPasswordForm("jane@example.com"))
	require.Equal(t, http.StatusOK, associateJSON(r, token, `{"authenticator_types":["otp"]}`).Code)
	w := postTokenForm(r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}}))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, pageOTP, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	assert.Equal(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
}

// A user who gets a method elsewhere while their code is submitted is asked for
// that method, and nothing is added to it.
func TestLoginMFASetup_BecameEnrolledWhileSaving(t *testing.T) {
	for name, tc := range map[string]struct {
		auth mfa.AuthenticatorConfig
		page string
		want []string
	}{
		"SMS":                {smsAuth, pageSMS, []string{"oob active"}},
		"only recovery code": {recoveryAuth, pageRecovery, []string{"recovery-code active"}},
	} {
		t.Run(name, func(t *testing.T) {
			for n := 1; ; n++ {
				r, factors, _, clk := newMFAPageRouter(t)
				factors.SetRequired(true)
				setMFAUser(t, factors, "jane@example.com", withAuthenticators())
				id, _ := passPassword(t, r, "jane@example.com")
				chooseSetup(t, r, id, "otp")

				reads := 0
				clk.onRead = func() {
					if reads++; reads == n {
						setMFAUser(t, factors, "jane@example.com", withAuthenticators(tc.auth))
					}
				}
				w := mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP))
				clk.onRead = nil
				if reads < n {
					require.Greater(t, n, 1)
					return
				}

				assert.Equal(t, tc.page, nextPage(t, w, id), "enrolled at clock reading %d", n)
				assert.Equal(t, tc.want, authTypes(t, factors, "jane@example.com"), "enrolled at clock reading %d", n)
			}
		})
	}
}

func TestLoginMFASetup_LoginAgainKeepsMethod(t *testing.T) {
	r, _, id := newSetupLogin(t)
	chooseSetup(t, r, id, "otp")
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))

	assert.Equal(t, pageOTP, nextPage(t, postLogin(r, id, "jane@example.com", "pw"), id))
}

func TestLoginMFASetup_SecondUserTakesOver(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	setMFAUser(t, factors, "alice@example.com", withAuthenticators(otpAuth))
	setMFAUser(t, factors, "bob@example.com", withAuthenticators())
	id, page := passPassword(t, r, "alice@example.com")
	require.Equal(t, pageOTP, page)

	require.Equal(t, pageSetup, nextPage(t, postLogin(r, id, "bob@example.com", "pw"), id))
	assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageOTP, id, otpForm(mfa.AcceptedOTP)), id))
	chooseSetup(t, r, id, "otp")
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	code := appCode(t, mfaPost(r, pageSetupRecovery, id, savedForm()))
	assert.Equal(t, "bob@example.com", codeSubject(t, r, code))
}

func TestCleanPhone(t *testing.T) {
	for typed, want := range map[string]struct{ phone, errText string }{
		"+1 (555) 010-0123": {phone: "+15550100123"},
		" 555.010.0123 ":    {phone: "5550100123"},
		"123456":            {phone: "123456"},
		"+123456789012345":  {phone: "+123456789012345"},
		"":                  {errText: errPhoneEmpty},
		"  ":                {errText: errPhoneEmpty},
		"+":                 {errText: errPhoneWrong},
		"()":                {errText: errPhoneWrong},
		"12345":             {errText: errPhoneWrong},
		"1234567890123456":  {errText: errPhoneWrong},
		"12a456":            {errText: errPhoneDigits},
		"1+23456":           {errText: errPhoneDigits},
		"++123456":          {errText: errPhoneDigits},
		"１２３４５６":            {errText: errPhoneDigits},
	} {
		phone, errText := cleanPhone(typed)
		assert.Equal(t, want.phone, phone, "%q", typed)
		assert.Equal(t, want.errText, errText, "%q", typed)
	}
}

func TestLoginMFASetup_Phone(t *testing.T) {
	const number = "+15550100123"
	for _, tc := range []struct {
		action, channel, page, verify, challenge, text string
	}{
		{"sms", mfa.ChannelSMS, pageSetupSMS, pageSetupSMSVerify, pageSMS, textSetupSMS},
		{"voice", mfa.ChannelVoice, pageSetupVoice, pageSetupVoiceVerify, pageVoice, textSetupVoice},
	} {
		t.Run(tc.action, func(t *testing.T) {
			r, factors, id := newSetupLogin(t)
			chooseSetup(t, r, id, tc.action)

			w := mfaGet(r, tc.page, id)
			requirePage(t, w, http.StatusOK, titleSetupMethod)
			assert.Contains(t, pageText(w), tc.text)
			assert.Contains(t, pageText(w), `<label for="phone">`+labelPhone+"</label>")
			assert.Contains(t, pageText(w), hintPhone)
			assert.Equal(t, []string{actionDefault, actionPick}, buttonValues(w.Body.String()))
			// No number was typed yet.
			assert.Equal(t, tc.page, nextPage(t, mfaGet(r, tc.verify, id), id))
			assert.Equal(t, tc.page, nextPage(t, mfaPost(r, tc.verify, id, otpForm(mfa.AcceptedOTP)), id))
			assert.Empty(t, authTypes(t, factors, "jane@example.com"))
			assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, tc.page, id, actionForm(actionPick)), id))

			// The page takes a number, not a code.
			w = mfaPost(r, tc.page, id, otpForm(mfa.AcceptedOTP))
			requirePage(t, w, http.StatusBadRequest, titleSetupMethod)
			assert.Contains(t, pageText(w), `role="alert">`+errPhoneEmpty+"</div>")
			assert.Empty(t, authTypes(t, factors, "jane@example.com"))

			w = mfaPost(r, tc.page, id, phoneForm(`<b>"12`))
			requirePage(t, w, http.StatusBadRequest, titleSetupMethod)
			assert.Contains(t, pageText(w), `role="alert">`+errPhoneDigits+"</div>")
			assert.Contains(t, w.Body.String(), `value="&lt;b&gt;&#34;12"`)
			assert.NotContains(t, w.Body.String(), "<b>")

			require.Equal(t, tc.verify, nextPage(t, mfaPost(r, tc.page, id, phoneForm("+1 (555) 010-0123")), id))
			w = mfaGet(r, tc.verify, id)
			requirePage(t, w, http.StatusOK, titleSetupMethod)
			kind := kindOf(tc.action)
			assert.Contains(t, pageText(w), kindText(tc.action, number))
			assert.Contains(t, pageText(w), `<label for="code">`+kind.label+"</label>")
			assert.Contains(t, pageText(w), ">"+kind.resend+"</button>")
			assert.Contains(t, pageText(w), kind.hint)
			assert.Equal(t, []string{actionDefault, actionResendCode, actionPick}, buttonValues(w.Body.String()))
			assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, tc.verify, id, actionForm(actionPick)), id))

			w = mfaPost(r, tc.verify, id, actionForm(actionResendCode))
			requirePage(t, w, http.StatusOK, titleSetupMethod)
			assert.Contains(t, pageText(w), kindText(tc.action, number))
			assert.NotContains(t, pageText(w), `role="alert"`)

			w = mfaPost(r, tc.verify, id, otpForm("999999"))
			requirePage(t, w, http.StatusBadRequest, titleSetupMethod)
			assert.Contains(t, pageText(w), `role="alert">`+errCodeWrong+"</div>")
			assert.Contains(t, pageText(w), kindText(tc.action, number))
			assert.Contains(t, w.Body.String(), `value=""`)
			assert.Empty(t, authTypes(t, factors, "jane@example.com"))

			require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, tc.verify, id, otpForm(mfa.AcceptedOTP)), id))
			assert.Equal(t, []string{"oob active", "recovery-code active"}, authTypes(t, factors, "jane@example.com"))
			cfg, ok := factors.GetUser("jane@example.com")
			require.True(t, ok)
			assert.Equal(t, tc.channel, cfg.Authenticators[0].OOBChannel)
			assert.Equal(t, number, cfg.Authenticators[0].Name)
			requireLogin(t, r, mfaPost(r, pageSetupRecovery, id, savedForm()))

			id, page := passPassword(t, r, "jane@example.com")
			require.Equal(t, tc.challenge, page)
			assert.Contains(t, pageText(mfaGet(r, tc.challenge, id)), kindText(tc.action, number))
		})
	}
}

func TestLoginMFASetup_Push(t *testing.T) {
	for name, form := range map[string]url.Values{
		"continue": actionForm(actionContinue),
		"default":  actionForm(actionDefault),
		"unknown":  actionForm("other"),
		"missing":  {},
	} {
		t.Run(name, func(t *testing.T) {
			r, factors, id := newSetupLogin(t)
			chooseSetup(t, r, id, "push-notification")

			w := mfaGet(r, pageSetupPush, id)
			requirePage(t, w, http.StatusOK, titleSetupMethod)
			assert.Contains(t, pageText(w), textSetupPush)
			assert.Contains(t, pageText(w), hintSetupPush)
			assert.NotContains(t, w.Body.String(), "<input")
			assert.Equal(t, []string{actionContinue, actionPick}, buttonValues(w.Body.String()))
			assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageSetupPush, id, actionForm(actionPick)), id))
			assert.Empty(t, authTypes(t, factors, "jane@example.com"))

			require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupPush, id, form), id))
			assert.Equal(t, []string{"oob active", "otp active", "recovery-code active"}, authTypes(t, factors, "jane@example.com"))
			cfg, ok := factors.GetUser("jane@example.com")
			require.True(t, ok)
			assert.Equal(t, mfa.ChannelPush, cfg.Authenticators[0].OOBChannel)

			id, page := passPassword(t, r, "jane@example.com")
			require.Equal(t, pagePush, page)
			assert.Contains(t, pageText(mfaGet(r, pagePush, id)), ">"+buttonEnterOTP+"</button>")
		})
	}
}

func TestLoginMFASetup_ChangeMind(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseSetup(t, r, id, "sms")
	require.Equal(t, pageSetupSMSVerify, nextPage(t, mfaPost(r, pageSetupSMS, id, phoneForm("+15550100123")), id))
	requirePage(t, mfaGet(r, pageSetup, id), http.StatusOK, titleSetup)

	chooseSetup(t, r, id, "otp")
	assert.Equal(t, pageSetup, nextPage(t, mfaGet(r, pageSetupSMSVerify, id), id))
	assert.Equal(t, pageSetup, nextPage(t, mfaPost(r, pageSetupSMSVerify, id, otpForm(mfa.AcceptedOTP)), id))
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	assert.Equal(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
}

func TestLoginMFASetup_Activate(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	setMFAUser(t, factors, "jane@example.com", withAuthenticators())
	_, uc, id, page := startActivateMFA(t, r)
	require.Equal(t, pageSetup, page)
	chooseSetup(t, r, id, "sms")
	require.Equal(t, pageSetupSMSVerify, nextPage(t, mfaPost(r, pageSetupSMS, id, phoneForm("+15550100123")), id))
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupSMSVerify, id, otpForm(mfa.AcceptedOTP)), id))
	requireConfirm(t, r, mfaPost(r, pageSetupRecovery, id, savedForm()), uc)
}
