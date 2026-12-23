package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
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
