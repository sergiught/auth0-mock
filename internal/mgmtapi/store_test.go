package mgmtapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/journal"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

type storeEnv struct {
	r     chi.Router
	stubs *matches.Store
	j     *journal.Journal
	token string
}

func newStoreEnv(t *testing.T, withStore bool) *storeEnv {
	t.Helper()
	return newStoreEnvLog(t, withStore, zerolog.Nop())
}

func newStoreEnvLog(t *testing.T, withStore bool, log zerolog.Logger) *storeEnv {
	t.Helper()
	s, v := testkit.Management(t)
	ks := testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: 3600e9})
	stubs := matches.NewStore()
	j := journal.New(50)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	opts := MountOpts{Router: r, Spec: s, Validator: v, Store: stubs, Keys: ks, Log: log, Strict: true}
	if withStore {
		opts.Mgmt = mgmtstore.NewEngine(s, v).NewStore(time.Now)
	}
	require.NoError(t, Mount(opts))
	return &storeEnv{r: r, stubs: stubs, j: j, token: mintBearer(t, ks)}
}

func (e *storeEnv) do(method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return w
}

func (e *storeEnv) createRole(t *testing.T) string {
	t.Helper()
	w := e.do("POST", "/api/v2/roles", `{"name":"r1"}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	return jsonField(t, w.Body.Bytes(), "id")
}

func TestStoreAnswersHandledOp(t *testing.T) {
	e := newStoreEnv(t, true)
	id := e.createRole(t)
	w := e.do("GET", "/api/v2/roles/"+id, "")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "r1", jsonField(t, w.Body.Bytes(), "name"))
	entries := e.j.List(journal.Filter{})
	require.NotEmpty(t, entries)
	assert.Equal(t, journal.OutcomeStored, entries[len(entries)-1].Outcome)
}

func TestStoreIgnoresPlainStub(t *testing.T) {
	e := newStoreEnv(t, true)
	id := e.createRole(t)
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles/{id}", Kind: matches.KindTemplate,
		Response: matches.ResponseDef{Status: 200, Body: []byte(`{"id":"x","name":"stub"}`)}})
	w := e.do("GET", "/api/v2/roles/"+id, "")
	assert.Equal(t, "r1", jsonField(t, w.Body.Bytes(), "name"))
	// An id the store never saw is 404 from the store, not the stub.
	w = e.do("GET", "/api/v2/roles/nope", "")
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestStoreWarnsWhenItSkipsAMatchingStub(t *testing.T) {
	var logs strings.Builder
	e := newStoreEnvLog(t, true, zerolog.New(&logs))
	stub := e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles", Kind: matches.KindExact,
		Response: matches.ResponseDef{Status: 429, Body: []byte(`{}`)}})

	assert.Equal(t, http.StatusOK, e.do("GET", "/api/v2/roles", "").Code)

	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 1)
	assert.Equal(t, journal.OutcomeStored, entries[0].Outcome)
	assert.Equal(t, []matches.NearMiss{{
		ExpectationID: stub.ID, Method: "GET", Path: "/api/v2/roles",
		Differences: []matches.Difference{{Field: "override", Reason: "missing", Want: json.RawMessage("true")}},
	}}, entries[0].NearMisses)
	assert.Contains(t, logs.String(), `"level":"warn"`)
	assert.Contains(t, logs.String(), stub.ID)
	assert.Zero(t, e.stubs.GetByID(stub.ID).Hits, "a skipped stub was not served")
}

func TestStoreDoesNotWarnWhenNoStubMatches(t *testing.T) {
	var logs strings.Builder
	e := newStoreEnvLog(t, true, zerolog.New(&logs))
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles", Kind: matches.KindExact,
		Request:  &matches.RequestMatcher{Query: map[string][]string{"name_filter": {"admin"}}},
		Response: matches.ResponseDef{Status: 429, Body: []byte(`{}`)}})

	assert.Equal(t, http.StatusOK, e.do("GET", "/api/v2/roles", "").Code)

	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 1)
	assert.Empty(t, entries[0].NearMisses)
	assert.NotContains(t, logs.String(), `"level":"warn"`)
}

// An override stub can be registered after the override lookup missed and
// before the store answers. It does not lack override, so it is no near miss.
func TestSkippedStubIgnoresAnOverrideStub(t *testing.T) {
	var logs strings.Builder
	stubs := matches.NewStore()
	stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles", Kind: matches.KindExact, Override: true,
		Response: matches.ResponseDef{Status: 429, Body: []byte(`{}`)}})
	h := &GenericHandler{Store: stubs, Op: spec.Operation{Method: "GET", Template: "/api/v2/roles"}, Log: zerolog.New(&logs)}

	got := h.skippedStub(httptest.NewRequest(http.MethodGet, "/api/v2/roles", nil), matches.MatchableRequest{})

	assert.Empty(t, got)
	assert.Empty(t, logs.String())
}

func TestStoreUnhandledUsesStubs(t *testing.T) {
	e := newStoreEnv(t, true)
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/users/{id}/enrollments", Kind: matches.KindTemplate,
		Response: matches.ResponseDef{Status: 200, Body: []byte(`[]`)}})
	w := e.do("GET", "/api/v2/users/u1/enrollments", "")
	assert.Equal(t, http.StatusOK, w.Code)
	entries := e.j.List(journal.Filter{})
	assert.Equal(t, journal.OutcomeMatched, entries[len(entries)-1].Outcome)
}

func TestOverrideBeatsStore(t *testing.T) {
	e := newStoreEnv(t, true)
	id := e.createRole(t)
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles/{id}", Kind: matches.KindTemplate, Override: true,
		Response: matches.ResponseDef{Status: 429, Body: []byte(`{"statusCode":429,"error":"Too Many Requests","message":"slow down"}`)}})
	w := e.do("GET", "/api/v2/roles/"+id, "")
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	// A non-matching path still reaches the store.
	e.stubs.ResetAll()
	assert.Equal(t, http.StatusOK, e.do("GET", "/api/v2/roles/"+id, "").Code)
}

func TestOverrideForAnIDWithASlash(t *testing.T) {
	e := newStoreEnv(t, true)
	w := e.do("POST", "/api/v2/resource-servers", `{"identifier":"https://api.example.com"}`)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	const path = "/api/v2/resource-servers/https:%2F%2Fapi.example.com"
	require.Equal(t, http.StatusOK, e.do("GET", path, "").Code)

	_, v := testkit.Management(t)
	stub, err := matches.Prepare(v, matches.Registration{Method: "GET", Path: "/api/v2/resource-servers/https%3A%2F%2Fapi.example.com", Override: true,
		Response: matches.ResponseDef{Status: 429, Body: []byte(`{"statusCode":429,"error":"Too Many Requests","message":"slow down"}`)}})
	require.NoError(t, err)
	e.stubs.Put(stub)
	assert.Equal(t, http.StatusTooManyRequests, e.do("GET", path, "").Code)
}

func TestStoreOffOverrideIsPlain(t *testing.T) {
	e := newStoreEnv(t, false)
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/roles/{id}", Kind: matches.KindTemplate, Override: true,
		Response: matches.ResponseDef{Status: 200, Body: []byte(`{"id":"x","name":"stub"}`)}})
	w := e.do("GET", "/api/v2/roles/abc", "")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "stub", jsonField(t, w.Body.Bytes(), "name"))
	assert.Equal(t, http.StatusNotFound, e.do("POST", "/api/v2/roles", `{"name":"r"}`).Code)
}

func TestStoreValidatesFirst(t *testing.T) {
	e := newStoreEnv(t, true)
	w := e.do("POST", "/api/v2/roles", `{"name":123}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, "invalid_request", jsonField(t, w.Body.Bytes(), "errorCode"))
	entries := e.j.List(journal.Filter{})
	assert.NotEqual(t, journal.OutcomeStored, entries[len(entries)-1].Outcome)
}

func jsonField(t *testing.T, body []byte, key string) string {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(body, &m), string(body))
	s, _ := m[key].(string)
	return s
}

func TestStoreUserCreateMissingConnection(t *testing.T) {
	e := newStoreEnv(t, true)
	w := e.do("POST", "/api/v2/users", `{"email":"a@x.io"}`)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Equal(t, "Payload validation error: 'Missing required property: connection'.", jsonField(t, w.Body.Bytes(), "message"))
}

// TestStoreRejectedUserWriteHidesPassword guards the write-only password on
// a write the store handles but validation rejects: the response, the
// journal entry and the validation log must not carry it.
func TestStoreRejectedUserWriteHidesPassword(t *testing.T) {
	var logs strings.Builder
	e := newStoreEnvLog(t, true, zerolog.New(&logs).Level(zerolog.DebugLevel))
	for _, body := range []string{
		`{"connection":"Username-Password-Authentication","email":123,"password":"s3cret-pw"}`,
		`{"connection":"Username-Password-Authentication","email":"a@x.io","password":["s3cret-pw"]}`,
	} {
		w := e.do("POST", "/api/v2/users", body)
		require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
		assert.NotContains(t, w.Body.String(), "s3cret-pw")
	}
	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 2)
	for _, en := range entries {
		assert.NotContains(t, string(en.Body), "s3cret-pw")
		assert.Contains(t, string(en.Body), "connection")
	}
	assert.NotContains(t, logs.String(), "s3cret-pw")
}

func TestStoreOffKeepsRejectedBodyInJournal(t *testing.T) {
	e := newStoreEnv(t, false)
	e.do("POST", "/api/v2/users", `{"connection":"c","email":123,"password":"visible-pw"}`)
	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 1)
	assert.Contains(t, string(entries[0].Body), "visible-pw")
}

func TestLookupOverrideStubWins(t *testing.T) {
	e := newStoreEnv(t, true)
	e.stubs.Put(matches.Expectation{Method: "GET", Path: "/api/v2/users-by-email", Kind: matches.KindTemplate, Override: true,
		Response: matches.ResponseDef{Status: 200, Body: []byte(`[{"user_id":"auth0|stub"}]`)}})
	w := e.do("GET", "/api/v2/users-by-email?email=a@b.co", "")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "auth0|stub")
}

// A store-handled write whose body exceeds the size cap fails while the body
// is read; the journal must still withhold the password in the prefix it kept.
func TestStoreOversizedUserWriteHidesPassword(t *testing.T) {
	var logs strings.Builder
	e := newStoreEnvLog(t, true, zerolog.New(&logs).Level(zerolog.DebugLevel))
	body := `{"connection":"c","password":"s3cret-pw","user_metadata":{"pad":"` + strings.Repeat("x", 200) + `"}}`
	req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	w := httptest.NewRecorder()
	req.Body = http.MaxBytesReader(w, req.Body, 64)
	e.r.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 1)
	assert.NotContains(t, string(entries[0].Body), "s3cret-pw")
	assert.NotContains(t, w.Body.String(), "s3cret-pw")
	assert.NotContains(t, logs.String(), "s3cret-pw")
}

// A user write the bearer or scope check rejects must not leave its password
// in the journal entry or the debug log either.
func TestStoreAuthRejectedUserWriteHidesPassword(t *testing.T) {
	var logs strings.Builder
	s, v := testkit.Management(t)
	ks := testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour})
	j := journal.New(50)
	r := chi.NewRouter()
	r.Use(j.Middleware)
	log := zerolog.New(&logs).Level(zerolog.DebugLevel)
	require.NoError(t, Mount(MountOpts{Router: r, Spec: s, Validator: v, Store: matches.NewStore(), Keys: ks, Log: log,
		Strict: true, RequireScopes: true, Mgmt: mgmtstore.NewEngine(s, v).NewStore(time.Now)}))
	narrow, err := ks.Mint(jwks.MintOpts{Subject: "a@clients", Audience: []string{"a"}, Scope: "read:other", TTL: time.Hour})
	require.NoError(t, err)

	for name, auth := range map[string]string{"no token": "", "wrong scope": "Bearer " + narrow} {
		req := httptest.NewRequest("POST", "/api/v2/users", strings.NewReader(`{"connection":"c","email":"a@x.io","password":"s3cret-pw"}`))
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Contains(t, []int{401, 403}, w.Code, name)
	}
	entries := j.List(journal.Filter{})
	require.Len(t, entries, 2)
	for _, e := range entries {
		assert.NotContains(t, string(e.Body), "s3cret-pw")
	}
	assert.NotContains(t, logs.String(), "s3cret-pw")
}

// A password sent to a user path the store does not serve (a trailing slash,
// another case, an encoded path, a method the path lacks) or in the query
// must not reach the journal while the store is on.
func TestStoreUnroutedUserWriteHidesPassword(t *testing.T) {
	e := newStoreEnv(t, true)
	body := `{"connection":"c","password":"s3cret-pw"}`
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v2/users/"},
		{"POST", "/api/v2/Users"},
		{"POST", "/api/v2/%75sers"},
		{"PUT", "/api/v2/users"},
		{"POST", "/api/v2/users?password=s3cret-pw"},
	} {
		e.do(c.method, c.path, body)
	}
	entries := e.j.List(journal.Filter{})
	require.Len(t, entries, 5)
	for _, en := range entries {
		assert.NotContains(t, string(en.Body), "s3cret-pw", en.Path)
		assert.NotContains(t, en.Query.Encode(), "s3cret-pw", en.Path)
	}
}
