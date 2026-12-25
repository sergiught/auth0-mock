package authapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/mfa"
)

var errBoom = errors.New("boom")

func jsonBodyRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func failingBodyRequest(method, path, contentType string) *http.Request {
	req := httptest.NewRequest(method, path, iotest.ErrReader(errBoom))
	req.Header.Set("Content-Type", contentType)
	return req
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestMethodNotAllowed(t *testing.T) {
	handlers := map[string]http.Handler{
		"/activate": &ActivateHandler{},
		"/u/login":  &LoginPageHandler{},
		"/u/signup": &SignupPageHandler{},
		"/u/social": &SocialPageHandler{},

		"/u/reset-password/request": &ResetRequestHandler{},
		"/u/reset-verify":           &ResetVerifyHandler{},
	}
	for path, h := range handlers {
		t.Run(path, func(t *testing.T) {
			w := serve(h, httptest.NewRequest(http.MethodPut, path, nil))
			assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
			assert.Equal(t, "GET, POST", w.Header().Get("Allow"))
			assert.Equal(t, "method not allowed\n", w.Body.String())
		})
	}
}

func TestActivate_PostRejections(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)

	t.Run("malformed form body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/activate", strings.NewReader("code=%zz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := serve(r, req)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid or expired code")
	})

	t.Run("unknown action with a state", func(t *testing.T) {
		w := postActivate(r, nil, url.Values{"state": {"s"}, "action": {"bogus"}})
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid or expired code")
	})

	t.Run("login with an unknown state", func(t *testing.T) {
		w := postActivate(r, nil, url.Values{"state": {"nope"}, "action": {"default"}, "username": {"a"}, "password": {"b"}})
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid or expired code")
	})

	t.Run("confirm with an unknown state", func(t *testing.T) {
		w := postActivate(r, nil, url.Values{"state": {"nope"}, "action": {"confirm"}})
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid or expired code")
	})
}

func TestLoginPage_MalformedFormBody(t *testing.T) {
	r, _, _, _ := newLoginPageRouter(t, true)
	req := httptest.NewRequest(http.MethodPost, "/u/login", strings.NewReader("username=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := serve(r, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "Invalid or expired login")
}

func TestJSONEndpointRejections(t *testing.T) {
	r, _ := newAuthRouter(t)
	tests := []struct {
		name string
		req  *http.Request
		want string
	}{
		{"change_password malformed JSON", jsonBodyRequest("POST", "/dbconnections/change_password", "{"), "unexpected EOF"},
		{"change_password missing connection", jsonBodyRequest("POST", "/dbconnections/change_password", `{"email":"a@x"}`), "email and connection are required"},
		{"change_password missing email", jsonBodyRequest("POST", "/dbconnections/change_password", `{"connection":"c"}`), "email and connection are required"},
		{"passwordless start malformed JSON", jsonBodyRequest("POST", "/passwordless/start", "{"), "unexpected EOF"},
		{"passwordless start missing connection", jsonBodyRequest("POST", "/passwordless/start", `{"email":"a@x"}`), "connection and one of (email, phone_number) are required"},
		{"passwordless start missing recipient", jsonBodyRequest("POST", "/passwordless/start", `{"connection":"email"}`), "connection and one of (email, phone_number) are required"},
		{"passwordless verify malformed JSON", jsonBodyRequest("POST", "/passwordless/verify", "{"), "unexpected end of JSON input"},
		{"device code malformed JSON", jsonBodyRequest("POST", "/oauth/device/code", "{"), "unexpected end of JSON input"},
		{"token malformed JSON", jsonBodyRequest("POST", "/oauth/token", "{"), "unexpected end of JSON input"},
		{"token unreadable JSON body", failingBodyRequest("POST", "/oauth/token", "application/json"), "boom"},
		{"token malformed form body", func() *http.Request {
			req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader("a=%zz"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return req
		}(), `invalid URL escape "%zz"`},
		{"signup unreadable body", failingBodyRequest("POST", "/dbconnections/signup", "application/json"), "boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := serve(r, tt.req)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.JSONEq(t, `{"error":"invalid_request","error_description":`+jsonString(t, tt.want)+`}`, w.Body.String())
		})
	}
}

func TestMFAAuthenticators_NotConfigured(t *testing.T) {
	h := &MFAAuthenticatorsHandler{}
	for name, fn := range map[string]http.HandlerFunc{"list": h.List, "delete": h.Delete} {
		t.Run(name, func(t *testing.T) {
			w := serve(fn, httptest.NewRequest(http.MethodGet, "/mfa/authenticators", nil))
			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.JSONEq(t, `{"error":"invalid_request","error_description":"mfa not configured on this server"}`, w.Body.String())
		})
	}
}

func TestMFAAuthenticators_DeleteMalformedEscape(t *testing.T) {
	r, ks, _, _ := newRefreshRouter(t)
	req := httptest.NewRequest(http.MethodDelete, "http://mock/mfa/authenticators/x", nil)
	// Exercises a defensive guard: net/http rejects this request line before routing.
	req.URL.RawPath = "/mfa/authenticators/%zz"
	req.Header.Set("Authorization", "Bearer "+mfaAccessToken(t, ks, "<iss>mfa/", "remove:authenticators"))
	w := serve(r, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"error":"invalid_request","error_description":"invalid id: invalid URL escape \"%zz\""}`, w.Body.String())
}

func TestUnreadableBodies(t *testing.T) {
	t.Run("revoke ignores an unreadable body", func(t *testing.T) {
		assert.Empty(t, revokeToken(failingBodyRequest("POST", "/oauth/revoke", "application/json")))
	})
	t.Run("revoke ignores a malformed JSON body", func(t *testing.T) {
		assert.Empty(t, revokeToken(jsonBodyRequest("POST", "/oauth/revoke", "{")))
	})
	t.Run("userinfo form body", func(t *testing.T) {
		_, err := bodyForm(failingBodyRequest("POST", "/userinfo", "application/x-www-form-urlencoded"))
		assert.ErrorIs(t, err, errBoom)
	})
	t.Run("userinfo POST answers 400", func(t *testing.T) {
		r, _ := newAuthRouter(t)
		w := serve(r, failingBodyRequest("POST", "/userinfo", "application/x-www-form-urlencoded"))
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "malformed request body")
	})
}

func TestNilReceivers(t *testing.T) {
	var h *TokenHandler
	status, code, text := h.userRefusal("auth0|x", "org")
	assert.Zero(t, status)
	assert.Empty(t, code)
	assert.Empty(t, text)
	assert.Nil(t, h.storedLoginsOf("auth0|x"))
	assert.Nil(t, h.storedBySubject("auth0|x", true))
}

func TestUserCurrent_NoLookup(t *testing.T) {
	assert.True(t, userCurrent(nil, "auth0|x", 0), "a subject never stored stays valid")
	assert.False(t, userCurrent(nil, "auth0|x", 3), "a stored subject with no lookup is not current")
}

func TestStoredBySubject_UnknownUser(t *testing.T) {
	f := newStoreFixture(t)
	h := &TokenHandler{Mgmt: f.store}
	assert.Nil(t, h.storedBySubject("auth0|ghost", true))
}

func TestRecordStoredLogin_RemoteAddrWithoutPort(t *testing.T) {
	f := newStoreFixture(t)
	f.create(`{"user_id":"auth0|alice","connection":"` + storeConn + `","email":"alice@example.com","password":"Sup3r-secret!"}`)

	form := url.Values{
		"grant_type": {"password"}, "client_id": {"demo"}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"},
	}
	req := httptest.NewRequest("POST", "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9"
	require.Equal(t, http.StatusOK, serve(f.r, req).Code)

	w := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"last_ip":"203.0.113.9"`)
}

func TestApplyBasicAuth_FillsEmptyParams(t *testing.T) {
	req := httptest.NewRequest("POST", "/oauth/token", nil)
	req.Header.Set("Authorization", basicHeader("cid", "sec"))
	tr := &tokenRequest{}
	applyBasicAuth(req, tr)
	assert.Equal(t, "cid", tr.ClientID)
	assert.Equal(t, "sec", tr.ClientSecret)
	assert.Equal(t, map[string]any{"client_id": "cid", "client_secret": "sec"}, tr.Params)
}

func TestIsSafeRedirect_UnparseableURL(t *testing.T) {
	assert.False(t, isSafeRedirect("https://exa mple.com/%zz", []string{"https://exa mple.com"}))
}

func TestIsJSONSegment(t *testing.T) {
	assert.False(t, isJSONSegment("!!not-base64!!"))
	assert.False(t, isJSONSegment("bnVsbA"), "null is not an object")
	assert.True(t, isJSONSegment("e30"), "{} is an object")
}

func TestDeviceCodeGrant_NoDeviceStore(t *testing.T) {
	h := &TokenHandler{}
	w := httptest.NewRecorder()
	h.respondDeviceCode(w, httptest.NewRequest("POST", "/oauth/token", nil), &tokenRequest{DeviceCode: "dc"})
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.JSONEq(t, `{"error":"invalid_grant","error_description":`+jsonString(t, errInvalidDeviceCode)+`}`, w.Body.String())
}

func TestSignupStored_PassesThroughProfileFields(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"P4ss!","connection":"Username-Password-Authentication",` +
		`"nickname":"ally","given_name":"Al","user_metadata":{"k":"v"}}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "ally", resp["nickname"])
	assert.Equal(t, "Al", resp["given_name"])
	assert.NotContains(t, resp, "user_metadata", "user_metadata is stored but not echoed")
}

func TestAugmentExtraFor_NilExtra(t *testing.T) {
	got := (&TokenHandler{}).augmentExtraFor("", claims.User{}, nil, "https://api", nil)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestPKCE_MethodDefaultsToPlain(t *testing.T) {
	r, _, _ := newNonceRouter(t)
	verifier := strings.Repeat("v", 43)
	code := authorizeCode(t, r, url.Values{"code_challenge": {verifier}})

	w := exchangeCode(r, code, "wrong"+verifier[5:])
	assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.JSONEq(t, `{"error":"invalid_grant","error_description":"PKCE verification failed: plain mismatch"}`, w.Body.String())

	code = authorizeCode(t, r, url.Values{"code_challenge": {verifier}})
	assert.Equal(t, http.StatusOK, exchangeCode(r, code, verifier).Code)
}

func jsonString(t *testing.T, v string) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

// A user who enrolls an OOB authenticator through /mfa/associate can redeem
// the code it returns; once the authenticator is removed (here directly in the
// store, as DELETE /mfa/authenticators/{id} does) the same code is refused.
func TestMFAOOBGrant_AssociatedAuthenticatorRemoved(t *testing.T) {
	assoc := `{"authenticator_types":["oob"],"oob_channels":["sms"],"phone_number":"+15551234567"}`
	redeem := func(r chi.Router, tok, code string) *httptest.ResponseRecorder {
		return postTokenForm(r, mfaGrantForm(grantMFAOOB, tok, url.Values{
			"oob_code": {code}, "binding_code": {mfa.AcceptedBindingCode},
		}))
	}

	r, _, tok := associateSetup(t)
	w := associateJSON(r, tok, assoc)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, http.StatusOK, redeem(r, tok, decodeMap(t, w)["oob_code"].(string)).Code, "own code redeems")

	r, ms, tok := associateSetup(t)
	w = associateJSON(r, tok, assoc)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	code := decodeMap(t, w)["oob_code"].(string)
	rec, found := ms.OOB(code)
	require.True(t, found)
	require.True(t, ms.RemoveAuthenticator("alice@example.com", rec.AuthenticatorID))

	got := redeem(r, tok, code)
	assert.Equal(t, http.StatusForbidden, got.Code)
	assert.JSONEq(t, `{"error":"invalid_grant","error_description":"Invalid oob_code"}`, got.Body.String())
}
