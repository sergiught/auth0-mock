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

	"github.com/sergiught/auth0-mock/api"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/spec"
)

func TestStoredLoginOutcomes(t *testing.T) {
	const conn = "Username-Password-Authentication"
	openapi, err := spec.Load(api.ManagementOpenAPIJSON)
	require.NoError(t, err)
	v, err := spec.NewValidator(openapi)
	require.NoError(t, err)
	store := mgmtstore.NewEngine(openapi, v).NewStore(func() time.Time { return time.Unix(0, 0) })

	create := func(body string) {
		t.Helper()
		op, err := v.Resolve(http.MethodPost, "/api/v2/users")
		require.NoError(t, err)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/v2/users", strings.NewReader(body))
		store.Serve(w, r, op, []byte(body))
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}
	create(`{"connection":"` + conn + `","email":"nopw@example.com"}`)
	create(`{"connection":"` + conn + `","email":"pw@example.com","password":"Sup3r-secret!"}`)
	create(`{"connection":"` + conn + `","email":"blocked@example.com","blocked":true}`)

	tests := []struct {
		name       string
		store      *mgmtstore.Store
		login, pw  string
		found      bool
		status     int
		code, desc string
	}{
		{name: "store off", store: nil, login: "pw@example.com", pw: "x"},
		{name: "not found", store: store, login: "nobody@example.com", pw: "x"},
		{name: "found without password", store: store, login: "nopw@example.com", pw: "anything", found: true},
		{name: "right password", store: store, login: "PW@example.com", pw: "Sup3r-secret!", found: true},
		{name: "wrong password", store: store, login: "pw@example.com", pw: "nope", found: true,
			status: http.StatusForbidden, code: "invalid_grant", desc: "Wrong email or password."},
		{name: "blocked", store: store, login: "blocked@example.com", pw: "x", found: true,
			status: http.StatusUnauthorized, code: "unauthorized", desc: "user is blocked"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &TokenHandler{Mgmt: tc.store}
			u, found, fail := h.storedLogin(conn, tc.login, tc.pw)
			assert.Equal(t, tc.found, found)
			if tc.status == 0 {
				assert.Nil(t, fail)
			} else {
				require.NotNil(t, fail)
				assert.Equal(t, authFailure{tc.status, tc.code, tc.desc}, *fail)
			}
			if tc.found {
				assert.NotEmpty(t, u.UserID)
				b, _ := json.Marshal(u)
				assert.NotContains(t, string(b), "Sup3r-secret!")
			}
		})
	}
}

func TestDeletedStoredUserRefused(t *testing.T) {
	const realm = "http://auth0.com/oauth/grant-type/password-realm"
	f := newStoreFixture(t)
	f.create(storedAlice)
	w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())

	refused := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "invalid_grant")
		assert.Contains(t, w.Body.String(), "Wrong email or password.")
	}
	refused(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
	refused(t, f.grant(realm, "alice@example.com", "Sup3r-secret!", storeConn))

	page := f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!")
	assert.Equal(t, http.StatusOK, page.Code)
	assert.Contains(t, page.Body.String(), "Wrong email or password.")

	_, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
	act := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
	require.Equal(t, http.StatusOK, act.Code)
	act = postActivate(f.r, nil, url.Values{"state": {stateOf(t, act)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
	assert.Equal(t, http.StatusOK, act.Code)
	assert.Contains(t, act.Body.String(), "Wrong email or password.")

	// A name the store never held still logs in.
	assert.Equal(t, http.StatusOK, f.grant("password", "stranger@example.com", "x", "").Code)
}
