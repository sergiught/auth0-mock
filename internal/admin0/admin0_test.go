package admin0

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/clock"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

func newRouter(d Deps) chi.Router {
	r := chi.NewRouter()
	Mount(r, d)
	return r
}

func newDeps() Deps {
	return Deps{
		Matches:       matches.NewStore(),
		Claims:        claims.NewStore(),
		ClaimMappings: claims.NewMappingStore(),
		Sessions:      session.NewStore(),
		Permissions:   permissions.NewStore(),
		MFA:           mfa.NewStore(),
		Clock:         clock.NewControlled(),
	}
}

func TestReset_WipesAllMatches(t *testing.T) {
	d := newDeps()
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/api/v2/users/{id}", Kind: matches.KindTemplate, Response: matches.ResponseDef{Status: 200}})
	d.Claims.Set(map[string]any{"role": "admin"})
	d.ClaimMappings.Set(map[string]string{"resource": "https://example.com/resource"})
	d.Sessions.RememberProfile("alice", map[string]any{"name": "Alice"}, 0)
	d.Sessions.RememberRefresh("rt", session.Grant{Subject: "alice"})
	d.Permissions.Set("api", []string{"read:users"})
	d.MFA.SetRequired(true)
	d.Clock.Freeze(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))

	r := newRouter(d)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset", nil))

	assert.Equal(t, 204, w.Code)
	assert.Empty(t, d.Matches.List())
	assert.Empty(t, d.Claims.Get())
	assert.Empty(t, d.ClaimMappings.Get())
	_, remembered := d.Sessions.Profile("alice")
	assert.False(t, remembered)
	_, refreshRemembered := d.Sessions.Refresh("rt")
	assert.False(t, refreshRemembered)
	assert.Empty(t, d.Permissions.All())
	assert.False(t, d.MFA.IsRequired())
	mode, _ := d.Clock.State()
	assert.Equal(t, clock.ModeReal, mode)
}

func TestResetKeepSeedInvalid(t *testing.T) {
	r := newRouter(newDeps())
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset?keep_seed=maybe", nil))

	assert.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "keep_seed must be true or false")
	assert.Contains(t, w.Body.String(), "invalid_query")
}

func TestResetNoSeedIgnoresKeepSeed(t *testing.T) {
	d := newDeps()
	d.Claims.Set(map[string]any{"role": "admin"})
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/x", Kind: matches.KindTemplate, Response: matches.ResponseDef{Status: 200}})

	r := newRouter(d)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset?keep_seed=false", nil))

	assert.Equal(t, 204, w.Code)
	assert.Empty(t, d.Matches.List())
	assert.Empty(t, d.Claims.Get())
}

// --- clock handler tests -----------------------------------------------------.

func TestClock_GetReturnsRealByDefault(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/clock", nil))
	require.Equal(t, 200, w.Code)

	var got struct {
		Mode string `json:"mode"`
		Now  string `json:"now"`
	}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&got))
	assert.Equal(t, "real", got.Mode)
	assert.NotEmpty(t, got.Now)
}

func TestClock_PutFreezeAndGet(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"now":"2030-01-01T00:00:00Z"}`)))
	require.Equal(t, 204, w.Code)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/clock", nil))
	require.Equal(t, 200, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, `"mode":"frozen"`)
	assert.Contains(t, body, `"now":"2030-01-01T00:00:00Z"`)
}

func TestClock_PutOffset_IncludesOffsetInGet(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"offset":"25h"}`)))
	require.Equal(t, 204, w.Code)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/clock", nil))
	require.Equal(t, 200, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, `"mode":"offset"`)
	assert.Contains(t, body, `"offset":"25h0m0s"`)
}

func TestClock_PostAdvance_Frozen(t *testing.T) {
	t.Parallel()
	d := newDeps()
	d.Clock.Freeze(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/clock/advance",
		strings.NewReader(`{"by":"25h"}`)))
	require.Equal(t, 204, w.Code)

	_, now := d.Clock.State()
	assert.True(t, now.Equal(time.Date(2030, 1, 2, 1, 0, 0, 0, time.UTC)))
}

func TestClock_PostAdvance_RealMode_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/clock/advance",
		strings.NewReader(`{"by":"1h"}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_state")
}

func TestClock_PostAdvance_BadDuration_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	d.Clock.Freeze(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/clock/advance",
		strings.NewReader(`{"by":"twenty-five hours"}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_duration")
}

func TestClock_Delete_RestoresReal(t *testing.T) {
	t.Parallel()
	d := newDeps()
	d.Clock.Freeze(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/clock", nil))
	require.Equal(t, 204, w.Code)
	mode, _ := d.Clock.State()
	assert.Equal(t, clock.ModeReal, mode)
}

func TestClock_PutBothNowAndOffset_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"now":"2030-01-01T00:00:00Z","offset":"1h"}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_request")
}

func TestClock_PutNeither_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_request")
}

func TestClock_PutBadRFC3339_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"now":"not-a-timestamp"}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_time")
}

// TestClock_Get_AtomicUnderConcurrentPut is the handler-level
// regression guard for the inconsistent-GET bug fixed by commit
// b26e17b. Spins a goroutine flipping the clock between frozen and
// offset modes while the test issues GET /admin0/clock requests in
// parallel, asserting no response ever surfaces an impossible
// (mode, offset) pair — e.g. mode=frozen with an offset field, or
// mode=offset without one.
//
// Without this test, a future refactor that reverted GetClockHandler
// to two separate Clock accessor calls would silently reintroduce
// the inconsistent-response bug (the unit-level
// TestControlled_Snapshot_NeverInconsistentUnderContention only
// covers the primitive, not the handler).
func TestClock_Get_AtomicUnderConcurrentPut(t *testing.T) {
	d := newDeps()
	d.Clock.Offset(time.Hour) // Prime offset mode so both flip directions exercise.
	r := newRouter(d)

	done := make(chan struct{})
	go func() {
		bodies := []string{
			`{"now":"2030-01-01T00:00:00Z"}`,
			`{"offset":"1h"}`,
		}
		i := 0
		for {
			select {
			case <-done:
				return
			default:
				req := httptest.NewRequest("PUT", "/admin0/clock",
					strings.NewReader(bodies[i%2]))
				r.ServeHTTP(httptest.NewRecorder(), req)
				i++
			}
		}
	}()
	defer close(done)

	for range 2000 {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/clock", nil))
		require.Equal(t, 200, w.Code)

		var got struct {
			Mode   string `json:"mode"`
			Now    string `json:"now"`
			Offset string `json:"offset"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&got))

		// The contract: offset field is present iff mode == "offset".
		// Any other combination is the bug.
		switch got.Mode {
		case "offset":
			assert.NotEmpty(t, got.Offset,
				"mode=offset must have an offset field; got %+v", got)
		case "frozen", "real":
			assert.Empty(t, got.Offset,
				"mode=%s must NOT have an offset field; got %+v", got.Mode, got)
		default:
			t.Fatalf("unexpected mode %q in response %+v", got.Mode, got)
		}
	}
}

func TestClock_PutBadDuration_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"offset":"twenty-five hours"}`)))
	require.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "invalid_clock_duration")
}

// TestClock_PutUnknownField_400 covers the typo-protection path: an
// unrecognised field like {"noow":"..."} would otherwise decode to a
// PUT body with both Now and Offset nil, masquerading as the
// "specify exactly one" error. DisallowUnknownFields turns this into
// a distinct invalid_clock_field error code that names the bad field.
func TestClock_PutUnknownField_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`{"noow":"2030-01-01T00:00:00Z"}`)))
	require.Equal(t, 400, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "invalid_clock_field")
	assert.NotContains(t, body, "invalid_clock_request",
		"unknown-field rejection should use its own error code, not the catch-all")
	assert.Contains(t, body, "noow") // Field name surfaces inside the decode error.
}

func TestClock_PostAdvance_UnknownField_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	d.Clock.Freeze(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/clock/advance",
		strings.NewReader(`{"bye":"1h"}`)))
	require.Equal(t, 400, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "invalid_clock_field")
	assert.NotContains(t, body, "invalid_clock_request",
		"unknown-field rejection should use its own error code, not the catch-all")
	assert.Contains(t, body, "bye") // Field name surfaces inside the decode error.
}

// TestClock_PutMalformedJSON_400 confirms that *non-unknown-field*
// decode failures still get the invalid_clock_request code — only
// unknown fields get the new invalid_clock_field code.
func TestClock_PutMalformedJSON_400(t *testing.T) {
	t.Parallel()
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/clock",
		strings.NewReader(`not json at all`)))
	require.Equal(t, 400, w.Code)
	body := w.Body.String()
	assert.Contains(t, body, "invalid_clock_request")
	assert.NotContains(t, body, "invalid_clock_field")
}

func TestMFARequired_PutGet(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	// PUT true.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/mfa-required", strings.NewReader(`{"required":true}`)))
	require.Equal(t, 204, w.Code)
	assert.True(t, d.MFA.IsRequired())

	// GET.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/mfa-required", nil))
	require.Equal(t, 200, w.Code)
	var body map[string]bool
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.True(t, body["required"])

	// PUT false.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/mfa-required", strings.NewReader(`{"required":false}`)))
	require.Equal(t, 204, w.Code)
	assert.False(t, d.MFA.IsRequired())
}

func TestClaims_PutGetDelete(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	// PUT.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims", strings.NewReader(`{"role":"admin","org_id":"o1"}`)))
	require.Equal(t, 204, w.Code)
	assert.Equal(t, "admin", d.Claims.Get()["role"])

	// GET.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/claims", nil))
	require.Equal(t, 200, w.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, "admin", got["role"])
	assert.Equal(t, "o1", got["org_id"])

	// DELETE.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/claims", nil))
	require.Equal(t, 204, w.Code)
	assert.Empty(t, d.Claims.Get())
}

func TestClaims_Put_InvalidJSON_400(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims", strings.NewReader(`not json`)))
	assert.Equal(t, 400, w.Code)
}

func TestClaimMappings_PutGetDelete(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	// PUT.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims/mappings", strings.NewReader(`{"resource":"https://example.com/resource"}`)))
	require.Equal(t, 204, w.Code)
	assert.Equal(t, "https://example.com/resource", d.ClaimMappings.Get()["resource"])

	// GET.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/claims/mappings", nil))
	require.Equal(t, 200, w.Code)
	var got map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	assert.Equal(t, map[string]string{"resource": "https://example.com/resource"}, got)

	// DELETE.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/claims/mappings", nil))
	require.Equal(t, 204, w.Code)
	assert.Empty(t, d.ClaimMappings.Get())
}

// TestClaimMappings_IndependentOfClaims pins the containment caveat the
// nested path invites: /admin0/claims and /admin0/claims/mappings are
// separate stores. Deleting one must leave the other intact; only
// /admin0/reset clears both (covered by TestReset_WipesAllMatches).
func TestClaimMappings_IndependentOfClaims(t *testing.T) {
	d := newDeps()
	d.Claims.Set(map[string]any{"role": "admin"})
	d.ClaimMappings.Set(map[string]string{"resource": "https://example.com/resource"})
	r := newRouter(d)

	// DELETE /admin0/claims → mappings survive.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/claims", nil))
	require.Equal(t, 204, w.Code)
	assert.Empty(t, d.Claims.Get())
	assert.Equal(t, "https://example.com/resource", d.ClaimMappings.Get()["resource"],
		"deleting the claims overlay must not clear the mappings underneath the path")

	// Re-seed claims; DELETE /admin0/claims/mappings → claims survive.
	d.Claims.Set(map[string]any{"role": "admin"})
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/claims/mappings", nil))
	require.Equal(t, 204, w.Code)
	assert.Empty(t, d.ClaimMappings.Get())
	assert.Equal(t, "admin", d.Claims.Get()["role"],
		"deleting the mappings must not clear the claims overlay")
}

func TestClaimMappings_Put_InvalidBody_400(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	// Not JSON at all.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims/mappings", strings.NewReader(`not json`)))
	assert.Equal(t, 400, w.Code)

	// Valid JSON but not string-to-string.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims/mappings", strings.NewReader(`{"resource":42}`)))
	assert.Equal(t, 400, w.Code)
}

// TestClaimMappings_MountWithoutStore_DefaultsEmpty pins Mount's
// off-by-default safety net: partial-Deps mounts (the norm in tests —
// see events_test.go, expectations_test.go) must serve the mapping
// routes as "feature off" instead of panicking on a nil store.
func TestClaimMappings_MountWithoutStore_DefaultsEmpty(t *testing.T) {
	r := newRouter(Deps{}) // No stores wired at all.

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/claims/mappings", nil))
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, `{}`, w.Body.String())

	// The defaulted store is fully functional, not just non-panicking.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/claims/mappings",
		strings.NewReader(`{"resource":"https://example.com/resource"}`)))
	require.Equal(t, 204, w.Code)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/claims/mappings", nil))
	require.Equal(t, 200, w.Code)
	assert.JSONEq(t, `{"resource":"https://example.com/resource"}`, w.Body.String())
}

func TestPermissions_PutGetDeletePerAudience(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	// PUT myapi.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("PUT", "/admin0/permissions/myapi", strings.NewReader(`["read:users","write:users"]`)))
	require.Equal(t, 204, w.Code)
	assert.ElementsMatch(t, []string{"read:users", "write:users"}, d.Permissions.Get("myapi"))

	// GET single audience.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/permissions/myapi", nil))
	require.Equal(t, 200, w.Code)
	var perms []string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &perms))
	assert.ElementsMatch(t, []string{"read:users", "write:users"}, perms)

	// GET unregistered audience → empty array.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/permissions/other", nil))
	require.Equal(t, 200, w.Code)
	var none []string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &none))
	assert.Empty(t, none)

	// DELETE single.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/permissions/myapi", nil))
	require.Equal(t, 204, w.Code)
	assert.Nil(t, d.Permissions.Get("myapi"))
}

// The Go client escapes the slashes of a URL audience; curl and the web UI
// send them as they are. Both must mean the same audience.
func TestPermissions_EscapedAudience(t *testing.T) {
	d := newDeps()
	r := newRouter(d)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}

	require.Equal(t, 204, do("PUT", "/admin0/permissions/https:%2F%2Fapi.example.com%2F", `["read:users"]`).Code)
	assert.Equal(t, map[string][]string{"https://api.example.com/": {"read:users"}}, d.Permissions.All())

	assert.JSONEq(t, `["read:users"]`, do("GET", "/admin0/permissions/https:%2F%2Fapi.example.com%2F", "").Body.String())
	assert.JSONEq(t, `["read:users"]`, do("GET", "/admin0/permissions/https://api.example.com/", "").Body.String())

	require.Equal(t, 204, do("DELETE", "/admin0/permissions/https:%2F%2Fapi.example.com%2F", "").Code)
	assert.Empty(t, d.Permissions.All())

	// The audience is unescaped only once.
	require.Equal(t, 204, do("PUT", "/admin0/permissions/a%2Fb%252Fc", `["x"]`).Code)
	assert.Equal(t, []string{"x"}, d.Permissions.Get("a/b%2Fc"))
}

func TestPermissions_MalformedEscapeIs400(t *testing.T) {
	router := newRouter(newDeps())
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		// NewRequest refuses a bad escape, so point the raw path at it afterwards.
		req := httptest.NewRequest(method, "/admin0/permissions/x", strings.NewReader(`["a"]`))
		req.URL.Path = "/admin0/permissions/%zz"
		req.URL.RawPath = "/admin0/permissions/%zz"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		assert.Equal(t, 400, w.Code, method)
		assert.Contains(t, w.Body.String(), "invalid audience: ", method)
	}
}

func TestPermissions_ListAndDeleteAll(t *testing.T) {
	d := newDeps()
	r := newRouter(d)

	d.Permissions.Set("a", []string{"x"})
	d.Permissions.Set("b", []string{"y"})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/admin0/permissions", nil))
	require.Equal(t, 200, w.Code)
	var all map[string][]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &all))
	assert.Len(t, all, 2)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("DELETE", "/admin0/permissions", nil))
	require.Equal(t, 204, w.Code)
	assert.Empty(t, d.Permissions.All())
}

func TestReset_SeedTemplate(t *testing.T) {
	_, v := testkit.Management(t)
	path := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("expectations:\n  - method: GET\n    path: /api/v2/users\n    response: {status: 429}\n"), 0o600))
	own := newDeps()
	mgr, err := seed.NewManager(path, v, seed.Stores{Matches: own.Matches, Claims: own.Claims,
		ClaimMappings: own.ClaimMappings, Permissions: own.Permissions, MFA: own.MFA}, zerolog.Nop())
	require.NoError(t, err)

	d := newDeps()
	d.SeedTemplate = mgr
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/x", Kind: matches.KindTemplate, Response: matches.ResponseDef{Status: 200}})
	r := newRouter(d)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset", nil))
	assert.Equal(t, 204, w.Code)
	list := d.Matches.List()
	require.Len(t, list, 1)
	assert.Equal(t, 429, list[0].Response.Status)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset?keep_seed=false", nil))
	assert.Equal(t, 204, w.Code)
	assert.Empty(t, d.Matches.List())
	assert.Len(t, own.Matches.List(), 1)
}

func TestExport_NoSeedManager(t *testing.T) {
	d := newDeps()
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/api/v2/users", Response: matches.ResponseDef{Status: 429}})
	w := httptest.NewRecorder()
	newRouter(d).ServeHTTP(w, httptest.NewRequest("GET", "/admin0/export", nil))
	assert.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), "/api/v2/users")
	assert.Contains(t, w.Body.String(), "429")
}

func TestResetClearsMgmt(t *testing.T) {
	s, v := testkit.Management(t)
	d := newDeps()
	d.Mgmt = mgmtstore.NewEngine(s, v).NewStore(time.Now)

	serve := func(method, path, body string) *httptest.ResponseRecorder {
		op, err := v.Resolve(method, path)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		d.Mgmt.Serve(w, httptest.NewRequest(method, path, strings.NewReader(body)), op, []byte(body))
		return w
	}
	w := serve("POST", "/api/v2/roles", `{"name":"r1"}`)
	require.Equal(t, 200, w.Code, w.Body.String())
	var role struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &role))
	require.Equal(t, 200, serve("GET", "/api/v2/roles/"+role.ID, "").Code)

	rec := httptest.NewRecorder()
	newRouter(d).ServeHTTP(rec, httptest.NewRequest("POST", "/admin0/reset", nil))
	require.Equal(t, 204, rec.Code)
	assert.Equal(t, 404, serve("GET", "/api/v2/roles/"+role.ID, "").Code)
}

func TestExportIncludesManagement(t *testing.T) {
	s, v := testkit.Management(t)
	d := newDeps()
	d.Mgmt = mgmtstore.NewEngine(s, v).NewStore(time.Now)
	require.NoError(t, d.Mgmt.Load(map[string]json.RawMessage{"roles": json.RawMessage(`[{"name":"admin"}]`)}))

	w := httptest.NewRecorder()
	newRouter(d).ServeHTTP(w, httptest.NewRequest("GET", "/admin0/export", nil))
	require.Equal(t, 200, w.Code)
	var got struct {
		Management map[string][]map[string]any `json:"management"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Len(t, got.Management["roles"], 1)
	assert.Equal(t, "admin", got.Management["roles"][0]["name"])

	d.Mgmt = nil
	w = httptest.NewRecorder()
	newRouter(d).ServeHTTP(w, httptest.NewRequest("GET", "/admin0/export", nil))
	assert.NotContains(t, w.Body.String(), "management")
}

// serve sends one request through a router built from d.
func serve(d Deps, method, target, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	newRouter(d).ServeHTTP(w, httptest.NewRequest(method, target, strings.NewReader(body)))
	return w
}

func TestStrictQuery_RejectsMalformedAndRepeated(t *testing.T) {
	tests := []struct {
		name, method, target, want string
	}{
		{"reset malformed", "POST", "/admin0/reset?keep_seed=%zz", "malformed query string"},
		{"reset repeated", "POST", "/admin0/reset?keep_seed=true&keep_seed=false", "keep_seed is given more than once"},
		{"export malformed", "GET", "/admin0/export?format=%zz", "malformed query string"},
		{"export repeated", "GET", "/admin0/export?detail=true&detail=false", "detail is given more than once"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newDeps()
			d.Claims.Set(map[string]any{"role": "admin"})
			w := serve(d, tc.method, tc.target, "")
			assert.Equal(t, 400, w.Code)
			assert.Contains(t, w.Body.String(), tc.want)
			assert.Contains(t, w.Body.String(), "invalid_query")
			assert.NotEmpty(t, d.Claims.Get(), "a rejected request must not wipe anything")
		})
	}
}

func TestPutBodies_RejectInvalidJSON(t *testing.T) {
	d := newDeps()
	d.Permissions.Set("api", []string{"read:users"})
	d.MFA.SetRequired(true)

	w := serve(d, "PUT", "/admin0/mfa-required", "{not json")
	assert.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "decode body: ")
	assert.Contains(t, w.Body.String(), "invalid_body")
	assert.True(t, d.MFA.IsRequired(), "a bad body must leave the setting alone")

	w = serve(d, "PUT", "/admin0/permissions/api", `{"not":"a list"}`)
	assert.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "decode body: ")
	assert.Contains(t, w.Body.String(), "invalid_body")
	assert.Equal(t, []string{"read:users"}, d.Permissions.All()["api"])
}

func TestExport_FormatsAndFlags(t *testing.T) {
	d := newDeps()
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/api/v2/users", Response: matches.ResponseDef{Status: 429}})

	w := serve(d, "GET", "/admin0/export?format=yaml", "")
	require.Equal(t, 200, w.Code)
	assert.Equal(t, "application/yaml", w.Header().Get("Content-Type"))
	assert.Contains(t, w.Body.String(), "path: /api/v2/users")

	plain := serve(d, "GET", "/admin0/export", "")
	detailed := serve(d, "GET", "/admin0/export?detail=true", "")
	require.Equal(t, 200, detailed.Code)
	assert.Equal(t, "application/json", detailed.Header().Get("Content-Type"))
	assert.NotContains(t, plain.Body.String(), `"id"`)
	assert.Contains(t, detailed.Body.String(), `"id"`, "detail adds each expectation's id")

	w = serve(d, "GET", "/admin0/export?format=xml", "")
	assert.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "format must be json or yaml")

	w = serve(d, "GET", "/admin0/export?detail=maybe", "")
	assert.Equal(t, 400, w.Code)
	assert.Contains(t, w.Body.String(), "detail must be true or false")
}

func TestReset_WithSeedManager(t *testing.T) {
	_, v := testkit.Management(t)
	path := filepath.Join(t.TempDir(), "seed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("expectations:\n  - method: GET\n    path: /api/v2/users\n    response: {status: 429}\n"), 0o600))

	d := newDeps()
	mgr, err := seed.NewManager(path, v, seed.Stores{Matches: d.Matches, Claims: d.Claims,
		ClaimMappings: d.ClaimMappings, Permissions: d.Permissions, MFA: d.MFA}, zerolog.Nop())
	require.NoError(t, err)
	d.Seed = mgr
	r := newRouter(d)

	d.Claims.Set(map[string]any{"role": "admin"})
	d.Matches.Put(matches.Expectation{Method: "GET", Path: "/x", Kind: matches.KindTemplate, Response: matches.ResponseDef{Status: 200}})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset", nil))
	assert.Equal(t, 204, w.Code)
	assert.Empty(t, d.Claims.Get())
	list := d.Matches.List()
	require.Len(t, list, 1, "the seed is re-applied")
	assert.Equal(t, 429, list[0].Response.Status)

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/admin0/reset?keep_seed=false", nil))
	assert.Equal(t, 204, w.Code)
	assert.Empty(t, d.Matches.List())

	exported := serve(d, "GET", "/admin0/export", "")
	assert.Equal(t, 200, exported.Code, "export reads through the seed manager")
}
