package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
)

// mfaTokenFor logs alice in with MFA required and returns the mfa_token.
func (f *storeFixture) mfaTokenFor(t *testing.T) string {
	t.Helper()
	f.mfa.SetRequired(true)
	w := postTokenForm(f.r, url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "scope": {"openid"},
	})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	var ch mfaChallengeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ch))
	f.mfa.SetRequired(false)
	return ch.MFAToken
}

// mfaAPIToken is an access token for the MFA API for alice, minted before any
// block.
func (f *storeFixture) mfaAPIToken(t *testing.T) string {
	t.Helper()
	tok, err := f.keys.Mint(jwks.MintOpts{
		Issuer: "https://mock/", Subject: "auth0|alice", Scope: "read:authenticators remove:authenticators", TTL: time.Hour,
		Audience: []string{"https://mock/mfa/"},
	})
	require.NoError(t, err)
	return tok
}

// activateAs runs the /activate code and login steps as alice and returns the
// confirm response.
func (f *storeFixture) activateAs(t *testing.T, userCode string) *httptest.ResponseRecorder {
	t.Helper()
	w := postActivate(f.r, nil, url.Values{"code": {userCode}, "action": {"default"}})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
	require.Contains(t, w.Body.String(), "Device Confirmation", w.Body.String())
	return w
}

// TestBlockedUserRefusedOnEveryRetainedPath blocks alice after a session,
// code, device approval, refresh token or mfa_token exists, and then uses
// each of them.
func TestBlockedUserRefusedOnEveryRetainedPath(t *testing.T) {
	const blocked = "user is blocked"
	redirectError := func(t *testing.T, w *httptest.ResponseRecorder) {
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err, w.Body.String())
		assert.Equal(t, "unauthorized", loc.Query().Get("error"), w.Header().Get("Location"))
		assert.Equal(t, blocked, loc.Query().Get("error_description"))
	}
	refused := func(t *testing.T, w *httptest.ResponseRecorder) {
		assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), blocked)
	}
	page := func(t *testing.T, w *httptest.ResponseRecorder) {
		assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), blocked)
	}
	cases := []struct {
		name string
		run  func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder
		want func(t *testing.T, w *httptest.ResponseRecorder)
	}{
		{"authorize with a live session", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			_, cookie := f.pageLogin(t)
			f.block(t, "auth0|alice", true)
			return loginPageAuthorize(f.r, cookie, nil)
		}, redirectError},
		{"authorize prompt=none", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			_, cookie := f.pageLogin(t)
			f.block(t, "auth0|alice", true)
			return loginPageAuthorize(f.r, cookie, url.Values{"prompt": {"none"}})
		}, redirectError},
		{"authorize with a live session and a login_hint of the same user", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			_, cookie := f.pageLogin(t)
			f.block(t, "auth0|alice", true)
			return loginPageAuthorize(f.r, cookie, url.Values{"login_hint": {"auth0|alice"}})
		}, redirectError},
		{"login page reached again by a blocked user", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			f.block(t, "auth0|alice", true)
			return f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!")
		}, func(t *testing.T, w *httptest.ResponseRecorder) {
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Contains(t, w.Body.String(), blocked)
		}},
		{"activate with a live session", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			_, cookie := f.pageLogin(t)
			f.block(t, "auth0|alice", true)
			_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
			return postActivate(f.r, cookie, url.Values{"code": {uc}, "action": {"default"}})
		}, page},
		{"activate confirm after the block", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
			w := f.activateAs(t, uc)
			f.block(t, "auth0|alice", true)
			return postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
		}, page},
		{"device poll", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
			w := postActivate(f.r, nil, url.Values{"state": {stateOf(t, f.activateAs(t, uc))}, "action": {"confirm"}})
			require.Contains(t, w.Body.String(), "all set")
			f.block(t, "auth0|alice", true)
			return pollDevice(f.r, dc, "app")
		}, refused},
		{"code exchange", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			w, _ := f.pageLogin(t)
			loc, err := url.Parse(w.Header().Get("Location"))
			require.NoError(t, err)
			f.block(t, "auth0|alice", true)
			return postTokenForm(f.r, url.Values{
				"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://app/cb"},
			})
		}, refused},
		{"refresh", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
			require.NotEmpty(t, tok.RefreshToken)
			f.block(t, "auth0|alice", true)
			return refreshWith(f.r, tok.RefreshToken, nil)
		}, refused},
		{"mfa-otp grant", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			mt := f.mfaTokenFor(t)
			f.block(t, "auth0|alice", true)
			return postTokenForm(f.r, mfaGrantForm(grantMFAOTP, mt, url.Values{"otp": {mfa.AcceptedOTP}}))
		}, refused},
		{"mfa associate", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			mt := f.mfaTokenFor(t)
			f.block(t, "auth0|alice", true)
			return associateJSON(f.r, mt, `{"authenticator_types":["otp"]}`)
		}, refused},
		{"mfa challenge", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			mt := f.mfaTokenFor(t)
			f.block(t, "auth0|alice", true)
			return postChallenge(f.r, url.Values{"mfa_token": {mt}, "client_id": {"demo"}})
		}, refused},
		{"mfa authenticators list with an mfa_token", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			mt := f.mfaTokenFor(t)
			f.block(t, "auth0|alice", true)
			return authenticatorsReq(f.r, http.MethodGet, "/mfa/authenticators", mt)
		}, refused},
		{"mfa authenticators list with an access token", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			at := f.mfaAPIToken(t)
			f.block(t, "auth0|alice", true)
			return authenticatorsReq(f.r, http.MethodGet, "/mfa/authenticators", at)
		}, refused},
		{"mfa authenticators delete", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			at := f.mfaAPIToken(t)
			f.block(t, "auth0|alice", true)
			return authenticatorsReq(f.r, http.MethodDelete, "/mfa/authenticators/x", at)
		}, refused},
		{"token exchange", func(t *testing.T, f *storeFixture) *httptest.ResponseRecorder {
			f.block(t, "auth0|alice", true)
			return postTokenForm(f.r, url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"demo"}, "subject_token": {"auth0|alice"},
				"subject_token_type": {"urn:acme:legacy"}, "audience": {"https://api/"},
			})
		}, refused},
	}
	for _, strict := range []bool{false, true} {
		mode := map[bool]string{false: "lenient", true: "strict"}[strict]
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				f := newStoreFixtureStrict(t, strict)
				f.create(storedAlice)
				tc.want(t, tc.run(t, f))
			})
		}
	}
}

// TestFormerOrgMemberRefusedOnRetainedDeviceAndMFA removes alice from the
// organization after a device code or an mfa_token carrying it was issued,
// and then redeems it, or refreshes a token it minted.
func TestFormerOrgMemberRefusedOnRetainedDeviceAndMFA(t *testing.T) {
	const notMember = `{"error":"access_denied","error_description":"` + notMemberText + `"}`
	setup := func(t *testing.T, strict bool) (*storeFixture, string) {
		f := newStoreFixtureStrict(t, strict)
		f.create(storedAlice)
		org := f.post(t, "/api/v2/organizations", `{"name":"acme"}`)
		f.post(t, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
		return f, org
	}
	leave := func(t *testing.T, f *storeFixture, org string) {
		w := f.serve(http.MethodDelete, "/api/v2/organizations/"+org+"/members", `{"members":["auth0|alice"]}`)
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
	}
	deviceForm := func(org string) url.Values {
		return url.Values{"client_id": {"app"}, "scope": {"openid offline_access"}, "audience": {"https://api/"}, "organization": {org}}
	}
	approved := func(t *testing.T, f *storeFixture, org string) string {
		dc, uc := startDevice(t, f.r, deviceForm(org))
		w := postActivate(f.r, nil, url.Values{"state": {stateOf(t, f.activateAs(t, uc))}, "action": {"confirm"}})
		require.Contains(t, w.Body.String(), "all set", w.Body.String())
		return dc
	}
	mfaToken := func(f *storeFixture, org string) string {
		return f.mfa.Issue(mfa.Context{
			ClientID: "demo", Audience: "https://api/", Scope: "openid offline_access", Subject: "auth0|alice",
			Stored: true, Gen: f.gen("auth0|alice"), OrgID: org, OrgName: "acme",
		})
	}
	otp := func(f *storeFixture, token string) *httptest.ResponseRecorder {
		return postTokenForm(f.r, mfaGrantForm(grantMFAOTP, token, url.Values{"otp": {mfa.AcceptedOTP}}))
	}
	cases := []struct {
		name string
		run  func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder
	}{
		{"device poll", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			dc := approved(t, f, org)
			leave(t, f, org)
			return pollDevice(f.r, dc, "app")
		}},
		{"device login step", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			_, uc := startDevice(t, f.r, deviceForm(org))
			leave(t, f, org)
			w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
			require.Equal(t, http.StatusOK, w.Code)
			return postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
		}},
		{"device confirm", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			_, uc := startDevice(t, f.r, deviceForm(org))
			w := f.activateAs(t, uc)
			leave(t, f, org)
			return postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
		}},
		{"refresh of a device token", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			tok := decodeToken(t, pollDevice(f.r, approved(t, f, org), "app"))
			require.NotEmpty(t, tok.RefreshToken)
			assert.Equal(t, org, jwtClaims(t, tok.IDToken)["org_id"], "the device token carries the organization")
			leave(t, f, org)
			return refreshWith(f.r, tok.RefreshToken, url.Values{"client_id": {"app"}})
		}},
		{"mfa-otp grant", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			mt := mfaToken(f, org)
			leave(t, f, org)
			return otp(f, mt)
		}},
		{"mfa associate", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			mt := mfaToken(f, org)
			leave(t, f, org)
			return associateJSON(f.r, mt, `{"authenticator_types":["otp"]}`)
		}},
		{"mfa authenticators list", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			mt := mfaToken(f, org)
			leave(t, f, org)
			return authenticatorsReq(f.r, http.MethodGet, "/mfa/authenticators", mt)
		}},
		{"refresh of an mfa token", func(t *testing.T, f *storeFixture, org string) *httptest.ResponseRecorder {
			tok := decodeToken(t, otp(f, mfaToken(f, org)))
			require.NotEmpty(t, tok.RefreshToken)
			assert.Equal(t, org, jwtClaims(t, tok.IDToken)["org_id"], "the mfa token carries the organization")
			leave(t, f, org)
			return refreshWith(f.r, tok.RefreshToken, nil)
		}},
	}
	for _, strict := range []bool{false, true} {
		mode := map[bool]string{false: "lenient", true: "strict"}[strict]
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				f, org := setup(t, strict)
				got := tc.run(t, f, org)
				switch {
				case strings.Contains(tc.name, "device login step"):
					assert.Equal(t, http.StatusOK, got.Code)
					assert.Contains(t, got.Body.String(), notMemberText)
				case strings.Contains(tc.name, "device confirm"):
					assert.Equal(t, http.StatusBadRequest, got.Code, got.Body.String())
					assert.Contains(t, got.Body.String(), notMemberText)
				default:
					assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
					assert.JSONEq(t, notMember, got.Body.String())
				}
			})
		}
	}
}
