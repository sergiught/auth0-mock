package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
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

// chooseOTP picks the authenticator app on the first setup page.
func chooseOTP(t *testing.T, r chi.Router, id string) {
	t.Helper()
	require.Equal(t, pageSetupOTP, nextPage(t, mfaPost(r, pageSetup, id, actionForm("otp")), id))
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
	chooseOTP(t, r, id)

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
	chooseOTP(t, r, id)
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
		chooseOTP(t, r, id)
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
}

func TestLoginMFASetup_NothingSavedEarly(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	before, ok := factors.GetUser("jane@example.com")
	require.True(t, ok)

	mfaGet(r, pageSetup, id)
	chooseOTP(t, r, id)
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
		chooseOTP(t, r, id)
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
	chooseOTP(t, f.r, id)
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
				chooseOTP(t, f.r, id)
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
				chooseOTP(t, f.r, id)
				change.apply(t, f)

				requireActivateError(t, mfaPost(f.r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), change.page)
				assert.Empty(t, authTypes(t, f.mfa, "auth0|alice"))
			})
		})
	}
}

func TestLoginMFASetup_TwoSubmissions(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseOTP(t, r, id)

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

func TestLoginMFASetup_BecameEnrolled(t *testing.T) {
	r, factors, id := newSetupLogin(t)
	chooseOTP(t, r, id)

	token := challengeToken(t, r, userPasswordForm("jane@example.com"))
	require.Equal(t, http.StatusOK, associateJSON(r, token, `{"authenticator_types":["otp"]}`).Code)
	w := postTokenForm(r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}}))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	assert.Equal(t, pageOTP, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	assert.Equal(t, enrolledOTP, authTypes(t, factors, "jane@example.com"))
}

func TestLoginMFASetup_LoginAgainKeepsMethod(t *testing.T) {
	r, _, id := newSetupLogin(t)
	chooseOTP(t, r, id)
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
	chooseOTP(t, r, id)
	require.Equal(t, pageSetupRecovery, nextPage(t, mfaPost(r, pageSetupOTP, id, otpForm(mfa.AcceptedOTP)), id))
	code := appCode(t, mfaPost(r, pageSetupRecovery, id, savedForm()))
	assert.Equal(t, "bob@example.com", codeSubject(t, r, code))
}
