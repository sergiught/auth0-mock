package authapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

// activateStep runs the code step of /activate and returns the login step id.
func activateStep(t *testing.T, r chi.Router, userCode string) string {
	t.Helper()
	w := postActivate(r, nil, url.Values{"code": {userCode}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return stateOf(t, w)
}

// activatePost posts the password of username on the login step.
func activatePost(r chi.Router, step, username, password string) *httptest.ResponseRecorder {
	return postActivate(r, nil, url.Values{
		"state": {step}, "username": {username}, "password": {password}, "action": {"default"},
	})
}

// activateMFA asserts that w sends the browser to an MFA page without logging
// anyone in, and returns that page and the pending login id.
func activateMFA(t *testing.T, w *httptest.ResponseRecorder) (id, page string) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	assert.Empty(t, w.Header().Get("Set-Cookie"))
	path, id, ok := strings.Cut(w.Header().Get("Location"), "?state=")
	require.True(t, ok, w.Header().Get("Location"))
	page, ok = strings.CutPrefix(path, "u/")
	require.True(t, ok, w.Header().Get("Location"))
	return id, page
}

// startActivateMFA starts a device login of jane@example.com up to its MFA page.
func startActivateMFA(t *testing.T, r chi.Router) (deviceCode, userCode, id, page string) {
	t.Helper()
	deviceCode, userCode = startDevice(t, r, url.Values{"client_id": {"app"}})
	id, page = activateMFA(t, activatePost(r, activateStep(t, r, userCode), "jane@example.com", "pw"))
	return deviceCode, userCode, id, page
}

// requireConfirm asserts that w logs in and returns to /activate, follows it and
// returns the confirm page and the session cookie.
func requireConfirm(t *testing.T, r chi.Router, w *httptest.ResponseRecorder, userCode string) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	require.Equal(t, http.StatusFound, w.Code, w.Body.String())
	location := w.Header().Get("Location")
	require.True(t, strings.HasPrefix(location, "../activate?state="), location)
	cookie := loginCookieOf(t, w)

	confirm := httptest.NewRecorder()
	r.ServeHTTP(confirm, httptest.NewRequest("GET", strings.TrimPrefix(location, ".."), nil))
	require.Equal(t, http.StatusOK, confirm.Code, confirm.Body.String())
	assert.Contains(t, confirm.Body.String(), "Device Confirmation")
	assert.Contains(t, confirm.Body.String(), userCode)
	return confirm, cookie
}

// confirmDevice confirms the confirm page w and returns the tokens the device
// then gets.
func confirmDevice(t *testing.T, r chi.Router, w *httptest.ResponseRecorder, deviceCode string) tokenResponse {
	t.Helper()
	w = postActivate(r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return decodeToken(t, pollDevice(r, deviceCode, "app"))
}

// requireActivateError asserts that w is the activation error page with msg and
// logs no one in.
func requireActivateError(t *testing.T, w *httptest.ResponseRecorder, msg string) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Contains(t, pageText(w), "<title>Activate your device</title>")
	assert.Contains(t, pageText(w), `<div class="error" role="alert">`+msg+"</div>")
	assert.Empty(t, w.Header().Get("Set-Cookie"))
	assert.Empty(t, w.Header().Get("Location"))
}

func TestActivateMFA_RoundTrip(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	dc, uc := startDevice(t, r, url.Values{"client_id": {"app"}, "scope": {"openid offline_access"}})
	id, page := activateMFA(t, activatePost(r, activateStep(t, r, uc), "jane@example.com", "pw"))
	require.Equal(t, pageOTP, page)
	assert.Contains(t, pollDevice(r, dc, "app").Body.String(), "authorization_pending")

	confirm, _ := requireConfirm(t, r, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), uc)
	assert.Contains(t, pollDevice(r, dc, "app").Body.String(), "authorization_pending")

	tok := confirmDevice(t, r, confirm, dc)
	assert.Equal(t, "jane@example.com", jwtSub(t, tok.IDToken))
	requireMFAClaims(t, rawClaims(t, tok.IDToken))

	refreshed := decodeToken(t, refreshWith(r, tok.RefreshToken, url.Values{"client_id": {"app"}}))
	requireNoMFAClaims(t, rawClaims(t, refreshed.IDToken))
}

// A new login on the same device code replaces what the one before recorded.
func TestActivateMFA_LaterLoginWithoutMFA(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	dc, uc, id, page := startActivateMFA(t, r)
	requireConfirm(t, r, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), uc)

	factors.SetRequired(false)
	confirm := activatePost(r, activateStep(t, r, uc), "jane@example.com", "pw")
	requireNoMFAClaims(t, rawClaims(t, confirmDevice(t, r, confirm, dc).IDToken))
}

func TestActivateMFA_OtherEndings(t *testing.T) {
	t.Run("push", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(pushAuth))
		_, uc, id, page := startActivateMFA(t, r)
		require.Equal(t, pagePush, page)
		requireConfirm(t, r, mfaPost(r, page, id, actionForm(actionContinue)), uc)
	})

	t.Run("recovery code", func(t *testing.T) {
		r, factors, _, _ := newMFAPageRouter(t)
		factors.SetRequired(true)
		setMFAUser(t, factors, "jane@example.com", withAuthenticators(recoveryAuth))
		_, uc, id, page := startActivateMFA(t, r)
		require.Equal(t, pageRecovery, page)
		page = nextPage(t, mfaPost(r, page, id, otpForm(mfa.AcceptedRecoveryCode)), id)
		require.Equal(t, pageNewCode, page)
		requireConfirm(t, r, mfaPost(r, page, id, url.Values{"saved": {"on"}, "action": {actionDefault}}), uc)
	})
}

func TestActivateMFA_TwoLoginsForOneStep(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	_, uc := startDevice(t, r, url.Values{"client_id": {"app"}})
	step := activateStep(t, r, uc)
	first, page := activateMFA(t, activatePost(r, step, "jane@example.com", "pw"))
	second, _ := activateMFA(t, activatePost(r, step, "jane@example.com", "pw"))
	require.NotEqual(t, first, second)

	requireConfirm(t, r, mfaPost(r, page, second, otpForm(mfa.AcceptedOTP)), uc)
	requireActivateError(t, mfaPost(r, page, first, otpForm(mfa.AcceptedOTP)), errInvalidCode)
}

func TestActivateMFA_StoredUserChanged(t *testing.T) {
	changes := map[string]struct {
		device url.Values
		apply  func(t *testing.T, f *storeFixture)
		want   string
	}{
		"blocked": {
			apply: func(t *testing.T, f *storeFixture) { f.block(t, "auth0|alice", true) },
			want:  blockedText,
		},
		"deleted": {
			apply: func(t *testing.T, f *storeFixture) {
				w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
				require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			},
			want: errInvalidCode,
		},
		"removed from the organization": {
			device: url.Values{"organization": {"acme"}},
			apply: func(t *testing.T, f *storeFixture) {
				w := f.serve(http.MethodDelete, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
				require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			},
			want: notMemberText,
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			f := newStoreFixture(t)
			f.create(storedAlice)
			f.seedAcme(t)
			f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
			f.mfa.SetRequired(true)
			form := url.Values{"client_id": {"app"}}
			if org := change.device.Get("organization"); org != "" {
				form.Set("organization", org)
			}
			dc, uc := startDevice(t, f.r, form)
			step := activateStep(t, f.r, uc)
			before := f.loginCount(t)
			id, page := activateMFA(t, activatePost(f.r, step, "alice@example.com", "Sup3r-secret!"))
			assert.Equal(t, before, f.loginCount(t), "the password alone is not a login")
			change.apply(t, f)

			requireActivateError(t, mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP)), change.want)
			assert.Equal(t, before, f.loginCount(t))
			assert.Contains(t, pollDevice(f.r, dc, "app").Body.String(), "authorization_pending")
		})
	}
}

func TestActivateMFA_StoredUser(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.mfa.SetRequired(true)
	dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	step := activateStep(t, f.r, uc)
	before := f.loginCount(t)
	id, page := activateMFA(t, activatePost(f.r, step, "alice@example.com", "Sup3r-secret!"))

	confirm, _ := requireConfirm(t, f.r, mfaPost(f.r, page, id, otpForm(mfa.AcceptedOTP)), uc)
	w := postActivate(f.r, nil, url.Values{"state": {stateOf(t, confirm)}, "action": {"confirm"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = pollDevice(f.r, dc, "app")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "auth0|alice", jwtSub(t, decodeToken(t, w).IDToken))
	assert.Equal(t, before+1, f.loginCount(t))
}

func TestActivateMFA_StateBelongsToOneFlow(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	_, uc, id, page := startActivateMFA(t, r)

	for _, w := range []*httptest.ResponseRecorder{getLoginPage(r, id), postLogin(r, id, "jane@example.com", "pw")} {
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, pageText(w), errInvalidLogin)
		assert.Empty(t, w.Header().Get("Set-Cookie"))
		assert.Empty(t, w.Header().Get("Location"))
	}
	requireConfirm(t, r, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), uc)
}

func TestActivateMFA_DeviceExpires(t *testing.T) {
	r, factors, _, clk := newMFAPageRouter(t)
	factors.SetRequired(true)
	_, uc := startDevice(t, r, url.Values{"client_id": {"app"}})
	clk.Advance(6 * time.Minute)
	id, page := activateMFA(t, activatePost(r, activateStep(t, r, uc), "jane@example.com", "pw"))
	// Past the device code's 15 minutes, within the login's 10.
	clk.Advance(9*time.Minute + time.Second)
	requireActivateError(t, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), errInvalidCode)
}

func TestActivateMFA_LiveSessionSkipsBoth(t *testing.T) {
	r, factors, _, _ := newMFAPageRouter(t)
	factors.SetRequired(true)
	_, uc, id, page := startActivateMFA(t, r)
	_, cookie := requireConfirm(t, r, mfaPost(r, page, id, otpForm(mfa.AcceptedOTP)), uc)

	dc2, uc2 := startDevice(t, r, url.Values{"client_id": {"app"}})
	w := postActivate(r, cookie, url.Values{"code": {uc2}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "Device Confirmation")
	assert.Contains(t, w.Body.String(), uc2)
	// As on a reused session of /authorize, the tokens do not say MFA.
	requireNoMFAClaims(t, rawClaims(t, confirmDevice(t, r, w, dc2).IDToken))
}

func TestActivate_GetState(t *testing.T) {
	r, _, _, _ := newMFAPageRouter(t)
	get := func(state string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/activate?state="+url.QueryEscape(state), nil))
		return w
	}
	requireActivateError(t, get("nope"), errInvalidCode)

	_, uc := startDevice(t, r, url.Values{"client_id": {"app"}})
	requireActivateError(t, get(activateStep(t, r, uc)), errInvalidCode)

	w := get("")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `name="code"`)
}
