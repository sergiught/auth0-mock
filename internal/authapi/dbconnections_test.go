package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDBConnections_Signup_201(t *testing.T) {
	r, _ := newAuthRouter(t)
	body := `{"client_id":"abc","email":"alice@example.com","password":"pw","connection":"Username-Password-Authentication"}`

	req := httptest.NewRequest("POST", "/dbconnections/signup", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusCreated, w.Code)
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "alice@example.com", resp["email"])
	assert.NotEmpty(t, resp["_id"])
}

func TestDBConnections_Signup_MissingEmail_400(t *testing.T) {
	r, _ := newAuthRouter(t)
	body := `{"client_id":"abc","password":"pw","connection":"x"}`
	req := httptest.NewRequest("POST", "/dbconnections/signup", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestDBConnections_ChangePassword_200(t *testing.T) {
	r, _ := newAuthRouter(t)
	body := `{"client_id":"abc","email":"alice@example.com","connection":"x"}`
	req := httptest.NewRequest("POST", "/dbconnections/change_password", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "We've just sent you an email")
}

func (f *storeFixture) signup(body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/dbconnections/signup", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.r.ServeHTTP(w, req)
	return w
}

const signupBody = `{"client_id":"x","email":"a@x.io","password":"P4ss!","connection":"Username-Password-Authentication","user_metadata":{"k":"v"}}`

func TestSignupStoresUser(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(signupBody)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	id, _ := resp["_id"].(string)
	assert.Regexp(t, `^[0-9a-f]{24}$`, id)
	assert.Equal(t, map[string]any{"_id": id, "email": "a@x.io", "email_verified": false}, resp)

	got := f.serve(http.MethodGet, "/api/v2/users/auth0%7C"+id, "")
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	assert.Contains(t, got.Body.String(), `"user_metadata":{"k":"v"}`)
	assert.NotContains(t, got.Body.String(), "P4ss!")

	grant := f.grant("password", "a@x.io", "P4ss!", "")
	assert.Equal(t, http.StatusOK, grant.Code, grant.Body.String())
}

func TestSignupDuplicate(t *testing.T) {
	f := newStoreFixture(t)
	require.Equal(t, http.StatusOK, f.signup(signupBody).Code)
	w := f.signup(signupBody)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"name":"BadRequestError","code":"invalid_signup","description":"Invalid sign up","statusCode":400}`, w.Body.String())
}

func TestSignupEmptyPassword(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"","connection":"Username-Password-Authentication"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"name":"BadRequestError","code":"invalid_signup","description":"Invalid sign up","statusCode":400}`, w.Body.String())
	_, found := f.store.FindLoginUser("Username-Password-Authentication", "a@x.io")
	assert.False(t, found)
}

func TestSignupStoreErrorDoesNotLeak(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"p","connection":"Username-Password-Authentication","user_metadata":"nope"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, `{"name":"BadRequestError","code":"invalid_signup","description":"Invalid sign up","statusCode":400}`, w.Body.String())
	assert.NotContains(t, w.Body.String(), "mgmtstore")
}

// Every refusal of a signup on a stored connection has the Auth0 error shape
// (name, code, description, statusCode equal to the HTTP status).
func TestSignupStoredErrorBodies(t *testing.T) {
	const conn = `"connection":"Username-Password-Authentication"`
	tests := []struct {
		name   string
		body   string
		status int
		want   string
	}{
		{"malformed json", `{"email":`, 400, invalidSignupJSON},
		{"empty body", ``, 400, invalidSignupJSON},
		{"wrong type", `{"email":"a@x.io","password":"p",` + conn + `,"username":1}`, 400, invalidSignupJSON},
		{"trailing data", `{"email":"a@x.io","password":"p",` + conn + `} {}`, 400, invalidSignupJSON},
		{"missing password", `{"email":"a@x.io",` + conn + `}`, 400, invalidSignupJSON},
		{"empty password", `{"email":"a@x.io","password":"",` + conn + `}`, 400, invalidSignupJSON},
		{"empty email", `{"email":"","password":"p",` + conn + `}`, 400, invalidSignupJSON},
		{"bad metadata", `{"email":"a@x.io","password":"p",` + conn + `,"user_metadata":"x"}`, 400, invalidSignupJSON},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newStoreFixture(t)
			w := f.signup(tt.body)
			assert.Equal(t, tt.status, w.Code)
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.JSONEq(t, tt.want, w.Body.String())
		})
	}

	// Filling the store takes too long to do here, so the limit answer is
	// checked at its writer.
	t.Run("store limit", func(t *testing.T) {
		w := httptest.NewRecorder()
		writeSignupLimit(w)
		assert.Equal(t, http.StatusTooManyRequests, w.Code)
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.JSONEq(t, `{"name":"TooManyRequestsError","code":"too_many_requests","description":"Too many users in the mock store","statusCode":429}`, w.Body.String())
	})

	t.Run("duplicate", func(t *testing.T) {
		f := newStoreFixture(t)
		require.Equal(t, http.StatusOK, f.signup(signupBody).Code)
		w := f.signup(signupBody)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, invalidSignupJSON, w.Body.String())
	})
	// Fields the mock does not know, and a client_id it does not check, are
	// not errors.
	t.Run("unknown fields and client", func(t *testing.T) {
		f := newStoreFixture(t)
		w := f.signup(`{"client_id":"nobody","bogus":1,"email":"a@x.io","password":"p",` + conn + `}`)
		assert.Equal(t, http.StatusOK, w.Code)
	})
}

// With the store off, the signup body is parsed as it was before the store
// existed: an empty body reports EOF and trailing data is ignored.
func TestDBConnections_Signup_StoreOffBodyParsing(t *testing.T) {
	r, _ := newAuthRouter(t)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/dbconnections/signup", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	w := post("")
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), `"error_description":"EOF"`)

	w = post(`{"email":"a@x.io","password":"p","connection":"x"} {"more":1}`)
	assert.Equal(t, http.StatusCreated, w.Code)
}

const invalidSignupJSON = `{"name":"BadRequestError","code":"invalid_signup","description":"Invalid sign up","statusCode":400}`

func TestSignupTypeInvalidBodyOnStoredConnection(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"p","connection":"Username-Password-Authentication","username":123}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.JSONEq(t, invalidSignupJSON, w.Body.String())
	_, found := f.store.FindLoginUser("Username-Password-Authentication", "a@x.io")
	assert.False(t, found)
}

func TestSignupTypeInvalidBodyOnOtherConnectionKeepsLegacyError(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"p","connection":"nope","username":123}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_request")
}

func TestSignupTrailingDataOnStoredConnection(t *testing.T) {
	f := newStoreFixture(t)
	for _, tail := range []string{` {"more":1}`, ` garbage`} {
		w := f.signup(`{"client_id":"x","email":"a@x.io","password":"p","connection":"Username-Password-Authentication"}` + tail)
		assert.Equal(t, http.StatusBadRequest, w.Code, tail)
		assert.JSONEq(t, invalidSignupJSON, w.Body.String(), tail)
	}
	_, found := f.store.FindLoginUser("Username-Password-Authentication", "a@x.io")
	assert.False(t, found)
}

func TestSignupStoreOnOtherConnection(t *testing.T) {
	f := newStoreFixture(t)
	w := f.signup(`{"client_id":"x","email":"a@x.io","password":"p","connection":"nope"}`)
	assert.Equal(t, http.StatusCreated, w.Code)
	_, found := f.store.FindLoginUser("nope", "a@x.io")
	assert.False(t, found)
}
