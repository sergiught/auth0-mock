package authapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/mfa"
)

// Values no code path may print. The password is alice's, so a stored login,
// a signup and a login-page post all carry it.
const (
	canaryPassword = "Sup3r-secret"
	canarySecret   = "canary-client-secret-5521"
	canaryOTP      = "704391"
	canaryBinding  = "BCANARY5588"
	canaryRecovery = "RCANARYRECOVERY99"
	canaryOOB      = "canary-oob-4410"
	canarySignup   = "SignupCanary-8842"
	canaryReset    = "ResetCanary-3317"
)

// TestDebugLogsNeverHoldSecrets runs a password grant, a signup, a login-page
// post, two password reset posts and every MFA grant with the debug request
// dump on and the logger at debug level, then checks that no password, client
// secret, otp, recovery code or binding code appears in anything logged or
// dumped.
func TestDebugLogsNeverHoldSecrets(t *testing.T) {
	var logs, dump bytes.Buffer
	log := zerolog.New(&logs).Level(zerolog.DebugLevel)
	f := newStoreFixtureLogged(t, false, log, &dump)
	f.create(storedAlice)
	// A rejected store write must not echo the password into the debug log.
	f.serve(http.MethodPost, "/api/v2/users", `{"connection":"`+storeConn+`","email":"x@example.com","password":"`+canaryPassword+`","blocked":"yes"}`)

	form := func(grant string, kv ...string) url.Values {
		v := url.Values{"grant_type": {grant}, "client_id": {"demo"}, "client_secret": {canarySecret}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	// Password grants: right and wrong password, form and JSON bodies.
	postTokenForm(f.r, form("password", "username", "alice@example.com", "password", canaryPassword+"!", "scope", "openid"))
	postTokenForm(f.r, form("password", "username", "alice@example.com", "password", canaryPassword+"-wrong"))
	postTokenForm(f.r, form(realmGrant, "username", "alice@example.com", "password", canaryPassword+"!", "realm", storeConn))
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(
		`{"grant_type":"password","client_id":"demo","client_secret":"`+canarySecret+`","username":"alice@example.com","password":"`+canaryPassword+`!"}`))
	req.Header.Set("Content-Type", "application/json")
	f.r.ServeHTTP(httptest.NewRecorder(), req)

	// Signup: created, duplicate and rejected.
	signup := `{"client_id":"x","email":"new@example.com","password":"` + canarySignup + `","connection":"` + storeConn + `"}`
	f.signup(signup)
	f.signup(signup)
	f.signup(`{"client_id":"x","email":"two@example.com","password":["` + canarySignup + `"],"connection":"` + storeConn + `"}`)

	// Login page: a wrong and a right password.
	id := f.authorizePage(t, nil)
	f.pagePost(id, "alice@example.com", canaryPassword+"-wrong")
	f.pagePost(id, "alice@example.com", canaryPassword+"!")

	// Password reset: a mismatch and a success.
	link := resetLink(t, f.r, f.authorizePage(t, nil), "new@example.com")
	postReset(f.r, link, canaryReset, canaryReset+"-other")
	assertChanged(t, postReset(f.r, link, canaryReset, canaryReset))

	// MFA: grants and endpoints with every code the request can carry.
	tok := f.mfaToken(t)
	postTokenForm(f.r, mfaGrantForm("http://auth0.com/oauth/grant-type/mfa-otp", tok, url.Values{"otp": {canaryOTP}, "client_secret": {canarySecret}}))
	postTokenForm(f.r, mfaGrantForm("http://auth0.com/oauth/grant-type/mfa-oob", tok, url.Values{"oob_code": {canaryOOB}, "binding_code": {canaryBinding}}))
	postTokenForm(f.r, mfaGrantForm("http://auth0.com/oauth/grant-type/mfa-recovery-code", tok, url.Values{"recovery_code": {canaryRecovery}}))
	postChallenge(f.r, url.Values{"mfa_token": {tok}, "challenge_type": {"oob"}})
	associateJSON(f.r, tok, `{"authenticator_types":["otp"]}`)

	// Keys in any case: encoding/json decodes them, so they must be redacted
	// too, in JSON at every depth and in form bodies.
	for _, body := range []string{
		`{"grant_type":"password","client_id":"demo","Client_Secret":"` + canarySecret + `","username":"alice@example.com","PASSWORD":"` + canaryPassword + `!"}`,
		`{"grant_type":"http://auth0.com/oauth/grant-type/mfa-otp","client_id":"demo","mfa_token":"` + tok + `","OTP":"` + canaryOTP + `","Binding_Code":"` + canaryBinding + `","RECOVERY_CODE":"` + canaryRecovery + `","Oob_Code":"` + canaryOOB + `","Subject_Token":"` + canaryPassword + `","nested":{"Password":"` + canaryPassword + `"}}`,
	} {
		mixed := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body))
		mixed.Header.Set("Content-Type", "application/json")
		f.r.ServeHTTP(httptest.NewRecorder(), mixed)
	}
	postTokenForm(f.r, url.Values{"grant_type": {"password"}, "client_id": {"demo"}, "Client_Secret": {canarySecret}, "username": {"alice@example.com"}, "Password": {canaryPassword + "!"}, "OTP": {canaryOTP}, "Binding_Code": {canaryBinding}, "RECOVERY_CODE": {canaryRecovery}, "OOB_Code": {canaryOOB}, "Subject_Token": {canaryPassword}})

	logged := logs.String() + dump.String()
	require.NotEmpty(t, dump.String(), "the request dump ran")
	for name, secret := range map[string]string{
		"password":          canaryPassword,
		"signup password":   canarySignup,
		"reset password":    canaryReset,
		"client_secret":     canarySecret,
		"otp":               canaryOTP,
		"binding code":      canaryBinding,
		"recovery code":     canaryRecovery,
		"oob code":          canaryOOB,
		"canned otp secret": associateSecret,
		"canned recovery":   mfa.AcceptedRecoveryCode,
	} {
		assert.NotContains(t, logged, secret, "%s reached the logs", name)
		assert.NotContains(t, logged, url.QueryEscape(secret), "%s (encoded) reached the logs", name)
	}
}
