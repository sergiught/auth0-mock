package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

// A login paused between its check and its save, while the password is reset,
// leaves nothing usable behind.
func TestResetPage_LoginDuringReset(t *testing.T) {
	const email, oldPassword, newPassword = "alice@example.com", "Sup3r-secret!", "n3w-pw"

	// Calls pause once a stored password has passed.
	atPasswordCheck := func(t *testing.T, pause func()) {
		afterStoredLogin = func() {
			afterStoredLogin = func() {}
			pause()
		}
		t.Cleanup(func() { afterStoredLogin = func() {} })
	}
	// Calls pause at the first reading of the clock where at is true.
	atClockRead := func(f *storeFixture, at func() bool, pause func()) {
		var paused atomic.Bool
		f.onRead = func() {
			if at() && paused.CompareAndSwap(false, true) {
				pause()
			}
		}
	}
	silentRefused := func(t *testing.T, f *storeFixture, cookie *http.Cookie) {
		w := loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}})
		assert.Contains(t, w.Header().Get("Location"), "error=login_required")
	}
	activate := func(t *testing.T, f *storeFixture, pause func()) *httptest.ResponseRecorder {
		_, userCode := startDevice(t, f.r, url.Values{"client_id": {"app"}})
		step := activateStep(t, f.r, userCode)
		atPasswordCheck(t, pause)
		return activatePost(f.r, step, email, oldPassword)
	}

	// Each case logs in, calling pause in the middle, and returns the check that
	// the login left nothing usable.
	tests := map[string]func(t *testing.T, f *storeFixture, pause func()) (check func()){
		"login page": func(t *testing.T, f *storeFixture, pause func()) func() {
			id := f.authorizePage(t, nil)
			atPasswordCheck(t, pause)
			cookie := loginCookieOf(t, f.pagePost(id, email, oldPassword))
			return func() { silentRefused(t, f, cookie) }
		},
		"login page with MFA": func(t *testing.T, f *storeFixture, pause func()) func() {
			f.mfa.SetRequired(true)
			id := f.authorizePage(t, nil)
			atPasswordCheck(t, pause)
			page := nextPage(t, f.pagePost(id, email, oldPassword), id)
			return func() {
				assert.Equal(t, "login", nextPage(t, mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP)), id))
			}
		},
		"activate": func(t *testing.T, f *storeFixture, pause func()) func() {
			cookie := loginCookieOf(t, activate(t, f, pause))
			return func() { silentRefused(t, f, cookie) }
		},
		"activate with MFA": func(t *testing.T, f *storeFixture, pause func()) func() {
			f.mfa.SetRequired(true)
			id, page := activateMFA(t, activate(t, f, pause))
			return func() {
				w := mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP))
				assert.Contains(t, pageText(w), errInvalidLogin)
				assert.Empty(t, w.Header().Get("Set-Cookie"))
			}
		},
		"code page": func(t *testing.T, f *storeFixture, pause func()) func() {
			f.mfa.SetRequired(true)
			// An ID token is minted, and the clock read, before the session starts.
			id := f.authorizePage(t, url.Values{"response_type": {"code id_token"}, "nonce": {"n1"}})
			page := nextPage(t, f.pagePost(id, email, oldPassword), id)
			atClockRead(f, func() bool {
				_, waiting := f.sessions.PendingState(id, time.Now())
				return !waiting
			}, pause)
			cookie := loginCookieOf(t, mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP)))
			return func() { silentRefused(t, f, cookie) }
		},
		"step-up": func(t *testing.T, f *storeFixture, pause func()) func() {
			_, cookie := f.pageLogin(t)
			// The first reading follows that of the live session.
			atClockRead(f, func() bool { return true }, pause)
			page, id := stepUpPage(t, loginPageAuthorize(f.r, cookie, stepUpQuery()))
			return func() { requireBackAtPassword(t, mfaPostAs(f.r, cookie, page, id), id) }
		},
	}

	for name, login := range tests {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			link := resetLink(t, f.r, f.authorizePage(t, nil), email)
			reset := make(chan *httptest.ResponseRecorder, 1)
			var paused bool
			// The reset answers during the pause only if it does not wait for
			// the login.
			pause := func() {
				paused = true
				answered := make(chan struct{})
				go func() {
					reset <- postReset(f.r, link, newPassword, newPassword)
					close(answered)
				}()
				select {
				case <-answered:
				case <-time.After(100 * time.Millisecond):
				}
			}

			check := login(t, f, pause)
			require.True(t, paused, "the login was not paused")
			assertChanged(t, <-reset)

			check()
			f.mfa.SetRequired(false)
			refused := f.pagePost(f.authorizePage(t, nil), email, oldPassword)
			assert.Contains(t, refused.Body.String(), errWrongLogin)
			f.exchange(t, f.pagePost(f.authorizePage(t, nil), email, newPassword))
		})
	}
}

// The same for a social login: the Management API gives its user an auth0| id
// too, so a password reset can end the login.
func TestResetPage_SocialLoginDuringReset(t *testing.T) {
	const email = "jane@example.com"
	f := newStoreFixture(t)
	tickets := &ticketFixture{storeFixture: f, h: &PasswordTicketHandler{Keys: f.keys, Sessions: f.sessions, Mgmt: f.store}}
	sub := tickets.stored(t, "/api/v2/users", `{"connection":"`+google+`","email":"`+email+`"}`, "user_id")
	link := tickets.link(t, `{"user_id":"`+sub+`"}`)
	// An ID token is minted, and the clock read, before the session starts.
	id := f.storeSocial(t, google, url.Values{"response_type": {"code id_token"}, "nonce": {"n1"}})

	reset := make(chan *httptest.ResponseRecorder, 1)
	f.onRead = func() {
		if _, waiting := f.sessions.PendingState(id, time.Now()); waiting {
			return
		}
		f.onRead = nil
		answered := make(chan struct{})
		go func() {
			reset <- postReset(f.r, link, "n3w-pw", "n3w-pw")
			close(answered)
		}()
		// The reset answers here only if it does not wait for the login.
		select {
		case <-answered:
		case <-time.After(100 * time.Millisecond):
		}
	}
	cookie := loginCookieOf(t, postSocial(f.r, id, google, email))
	require.Nil(t, f.onRead, "the login was not paused")
	assertChanged(t, <-reset)

	w := loginPageAuthorize(f.r, cookie, url.Values{"connection": {google}, "prompt": {"none"}})
	assert.Contains(t, w.Header().Get("Location"), "error=login_required")
}

// A reset that waits for a login has not used its link yet, so a newer link
// replaces it, and the older one cannot overwrite the newer password.
func TestResetPage_NewerLinkDuringReset(t *testing.T) {
	const email = "alice@example.com"
	f := newStoreFixture(t)
	f.create(storedAlice)
	loginID, resetID := f.authorizePage(t, nil), f.authorizePage(t, nil)
	older := resetLink(t, f.r, resetID, email)

	var newer string
	answer := make(chan *httptest.ResponseRecorder, 1)
	afterStoredLogin = func() {
		afterStoredLogin = func() {}
		go func() { answer <- postReset(f.r, older, "older-pw", "older-pw") }()
		time.Sleep(100 * time.Millisecond) // Lets the older reset reach its wait.
		newer = resetLink(t, f.r, resetID, email)
	}
	t.Cleanup(func() { afterStoredLogin = func() {} })
	f.pagePost(loginID, email, "Sup3r-secret!")
	require.NotEmpty(t, newer, "the login was not paused")

	assert.Equal(t, http.StatusBadRequest, (<-answer).Code)
	assertChanged(t, postReset(f.r, newer, "newer-pw", "newer-pw"))
	f.exchange(t, f.pagePost(f.authorizePage(t, nil), email, "newer-pw"))
}
