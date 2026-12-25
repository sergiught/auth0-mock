package seed_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/matches"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/seed"
	"github.com/sergiught/auth0-mock/internal/spec"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

func newValidator(t *testing.T) *spec.Validator {
	t.Helper()
	_, v := testkit.Management(t)
	return v
}

const full = `
expectations:
  - method: GET
    path: /api/v2/users
    response: {status: 429}
  - method: GET
    path: /api/v2/users
    request:
      query: {q: a}
    response: {status: 429}
  - method: GET
    path: /api/v2/users/{id}
    response:
      status: 200
      body: {user_id: "auth0|1", email: a@b.co}
  - method: POST
    path: /api/v2/users
    response: {status: 429}
claims:
  tier: gold
  plan: pro
claim_mappings:
  org: org_id
permissions:
  "https://api/": [read:x]
mfa_required: true
`

func parse(t *testing.T, src string) *seed.Seed {
	t.Helper()
	s, err := seed.Parse([]byte(src), newValidator(t))
	require.NoError(t, err)
	return s
}

func parseErr(t *testing.T, src string) string {
	t.Helper()
	_, err := seed.Parse([]byte(src), newValidator(t))
	require.Error(t, err)
	return err.Error()
}

func TestParseAllSections(t *testing.T) {
	s := parse(t, full)
	require.Len(t, s.Expectations, 4)
	require.Equal(t, "gold", s.Claims["tier"])
	require.Equal(t, "org_id", s.ClaimMappings["org"])
	require.Equal(t, []string{"read:x"}, s.Permissions["https://api/"])
	require.True(t, s.MFARequired)
}

func TestParseJSON(t *testing.T) {
	y := parse(t, full)
	var anyv any
	require.NoError(t, json.Unmarshal(mustJSON(t), &anyv))
	j, err := json.Marshal(anyv)
	require.NoError(t, err)
	js, err := seed.Parse(j, newValidator(t))
	require.NoError(t, err)
	require.True(t, reflect.DeepEqual(y, js))
}

func mustJSON(t *testing.T) []byte {
	t.Helper()
	// Round trip through the parser's own conversion is private; build JSON by hand.
	return []byte(`{"expectations":[
{"method":"GET","path":"/api/v2/users","response":{"status":429}},
{"method":"GET","path":"/api/v2/users","request":{"query":{"q":"a"}},"response":{"status":429}},
{"method":"GET","path":"/api/v2/users/{id}","response":{"status":200,"body":{"user_id":"auth0|1","email":"a@b.co"}}},
{"method":"POST","path":"/api/v2/users","response":{"status":429}}],
"claims":{"tier":"gold","plan":"pro"},"claim_mappings":{"org":"org_id"},
"permissions":{"https://api/":["read:x"]},"mfa_required":true}`)
}

func TestParseEmpty(t *testing.T) {
	for _, src := range []string{"", "# only a comment\n"} {
		s := parse(t, src)
		require.Equal(t, &seed.Seed{}, s)
	}
}

func TestParseDocumentMarkers(t *testing.T) {
	require.Equal(t, &seed.Seed{}, parse(t, "---\n"))
	parse(t, "---\nmfa_required: true\n")
	require.Equal(t, "seed file must contain a single YAML document",
		parseErr(t, "mfa_required: true\n---\nmfa_required: false\n"))
}

func TestParseUnknownTopKey(t *testing.T) {
	require.Equal(t, `unknown key "expectation"`, parseErr(t, "expectation: []\n"))
}

func TestParseUnknownItemKey(t *testing.T) {
	src := `
expectations:
  - {method: GET, path: /api/v2/users, response: {status: 429}}
  - {methd: GET, path: /api/v2/users, response: {status: 429}}
`
	require.Equal(t, `expectations[1]: unknown key "methd"`, parseErr(t, src))
}

func TestParseIgnoresIDAndHits(t *testing.T) {
	src := `
expectations:
  - {id: abc, hits: 3, method: GET, path: /api/v2/users, response: {status: 429}}
`
	require.Len(t, parse(t, src).Expectations, 1)
}

func TestParseBadExpectationNamesIndex(t *testing.T) {
	src := `
expectations:
  - {method: GET, path: /api/v2/users, response: {status: 429}}
  - {method: POST, path: /api/v2/users, response: {status: 429}}
  - method: GET
    path: /api/v2/users/{id}
    response: {status: 200, body: {user_id: 5}}
`
	require.True(t, strings.HasPrefix(parseErr(t, src),
		"expectations[2]: registered response violates schema for status 200: "))
}

func TestParseDuplicate(t *testing.T) {
	src := `
expectations:
  - {method: GET, path: /api/v2/users, response: {status: 429}}
  - {method: POST, path: /api/v2/users, response: {status: 429}}
  - {method: get, path: /api/v2/users, response: {status: 429}}
`
	require.Equal(t, "expectations[0] and expectations[2] have the same method, path and request matcher", parseErr(t, src))
}

func TestParseBadPermissionsType(t *testing.T) {
	require.Contains(t, parseErr(t, `permissions: {aud: "read:x"}`), "permissions")
}

func TestParseNotAMapping(t *testing.T) {
	require.Equal(t, "the seed file must be a mapping", parseErr(t, "- a\n- b\n"))
}

func firstBody(t *testing.T, src string) string {
	t.Helper()
	return string(parse(t, src).Expectations[0].Response.Body)
}

func TestParseYAMLTimestampStaysString(t *testing.T) {
	for _, ts := range []string{"2024-01-01", "2024-01-01 10:00:00", "2024-01-01T10:00:00.500+02:00"} {
		t.Run(ts, func(t *testing.T) {
			src := `
expectations:
  - method: GET
    path: /api/v2/users/{id}
    response: {status: 200, body: {user_id: "auth0|1", user_metadata: {created_at: ` + ts + `}}}
`
			require.Contains(t, firstBody(t, src), `"created_at":"`+ts+`"`)
		})
	}
}

func TestParseLargeIntExact(t *testing.T) {
	src := `
expectations:
  - method: GET
    path: /api/v2/users/{id}
    response: {status: 200, body: {user_id: "auth0|1", user_metadata: {n: 9007199254740993}}}
`
	require.Contains(t, firstBody(t, src), "9007199254740993")
}

func TestParseNumericMapKeys(t *testing.T) {
	src := `
expectations:
  - method: GET
    path: /api/v2/users/{id}
    response: {status: 200, body: {user_id: "auth0|1", user_metadata: {200: ok, true: x}}}
`
	require.Contains(t, firstBody(t, src), `"user_metadata":{"200":"ok","true":"x"}`)
}

type allStores struct {
	seed.Stores
}

func newStores() allStores {
	return allStores{seed.Stores{
		Matches:       matches.NewStore(),
		Claims:        claims.NewStore(),
		ClaimMappings: claims.NewMappingStore(),
		Permissions:   permissions.NewStore(),
		MFA:           mfa.NewStore(),
	}}
}

func (a allStores) reset() {
	a.Matches.ResetAll()
	a.Claims.Clear()
	a.ClaimMappings.Clear()
	a.Permissions.Clear()
	a.MFA.Reset()
}

func TestApply(t *testing.T) {
	s := parse(t, full)
	st := newStores()
	s.Apply(st.Stores)

	list := st.Matches.List()
	require.Len(t, list, 4)
	var users []matches.Expectation
	for _, e := range list {
		if e.Method == "GET" && e.Path == "/api/v2/users" {
			users = append(users, e)
		}
	}
	require.Len(t, users, 2)
	require.Nil(t, users[0].Request)
	require.NotNil(t, users[1].Request)
	require.Equal(t, "gold", st.Claims.Get()["tier"])
	require.Equal(t, "org_id", st.ClaimMappings.Get()["org"])
	require.Equal(t, []string{"read:x"}, st.Permissions.Get("https://api/"))
	require.True(t, st.MFA.IsRequired())

	oldIDs := map[string]bool{}
	for _, e := range list {
		oldIDs[e.ID] = true
	}
	st.reset()
	s.Apply(st.Stores)
	for _, e := range st.Matches.List() {
		require.False(t, oldIDs[e.ID], "ids must be fresh")
	}
}

func TestSummary(t *testing.T) {
	require.Equal(t, "4 expectations, 2 claims, 1 claim mapping, 1 permission audience, mfa required", parse(t, full).Summary())
	require.Equal(t, "empty", (&seed.Seed{}).Summary())
}

func TestParseDuplicateEmptyQueryIsOmittedQuery(t *testing.T) {
	src := `
expectations:
  - {method: GET, path: /api/v2/users, request: {query: {}, headers: {X-A: "1"}}, response: {status: 429}}
  - {method: GET, path: /api/v2/users, request: {headers: {X-A: "1"}}, response: {status: 429}}
`
	require.Equal(t, "expectations[0] and expectations[1] have the same method, path and request matcher", parseErr(t, src))
}

func TestParseRejectsKeysThatCollideAsText(t *testing.T) {
	require.Contains(t, parseErr(t, "claims: {0xC8: first, \"200\": second}\n"),
		`duplicate key "200" after conversion to text`)
}

func TestParseRejectsKeysThatDifferOnlyInCase(t *testing.T) {
	require.Equal(t, `unknown key "Expectations" (keys are case-sensitive)`, parseErr(t, `
expectations:
  - {method: GET, path: /api/v2/users, response: {status: 429}}
Expectations:
  - {method: GET, path: /api/v2/roles, response: {status: 429}}
`))
	require.Equal(t, `expectations[0]: unknown key "Method" (keys are case-sensitive)`, parseErr(t, `
expectations:
  - {Method: GET, path: /api/v2/users, response: {status: 429}}
`))
	require.Equal(t, `expectations[0]: unknown key "Status" (keys are case-sensitive)`, parseErr(t, `
expectations:
  - {method: GET, path: /api/v2/users, response: {Status: 429}}
`))
}

func TestParseKeepsCaseOfFreeFormKeys(t *testing.T) {
	s := parse(t, `
claims: {Tier: gold}
expectations:
  - method: GET
    path: /api/v2/users
    request: {headers: {X-Trace: "1"}}
    response: {status: 429}
`)
	require.Equal(t, "gold", s.Claims["Tier"])
	require.Len(t, s.Expectations, 1)
}

func TestParseAnchoredNumberReusedAsKey(t *testing.T) {
	s := parse(t, "claims:\n  level: &n 42\n  *n : answer\n")
	require.Equal(t, map[string]any{"level": float64(42), "42": "answer"}, s.Claims)
	require.Equal(t, `duplicate key "42" after conversion to text`,
		parseErr(t, "claims:\n  level: &n 42\n  \"42\": a\n  *n : b\n"))
}

func TestParseKeysKeepTheirWrittenText(t *testing.T) {
	s := parse(t, "claims:\n  1.10: a\n  123456789012345678901234567890: b\n  ~: c\n  &n 0.10000000000000000555: d\n  v: *n\n")
	require.Equal(t, map[string]any{
		"1.10": "a", "123456789012345678901234567890": "b", "null": "c",
		"0.10000000000000000555": "d", "v": float64(0.1),
	}, s.Claims)
	src := `
expectations:
  - method: GET
    path: /api/v2/users/{id}
    response: {status: 200, body: {user_id: "auth0|1", user_metadata: {&n 0.10000000000000000555: k, v: *n}}}
`
	require.Contains(t, firstBody(t, src), `"user_metadata":{"0.10000000000000000555":"k","v":0.10000000000000000555}`)
}

func TestParseRejectsKeysThatResolveToTheSameValue(t *testing.T) {
	for key, src := range map[string]string{
		`"31"`:   "claims:\n  0x1F: a\n  0o37: b\n",
		`"null"`: "claims:\n  ~: a\n  null: b\n",
		`"true"`: "claims:\n  true: a\n  True: b\n",
		`"1"`:    "expectations:\n  - method: GET\n    path: /api/v2/users/{id}\n    response: {status: 200, body: {user_id: x, user_metadata: {+1: a, 0x1: b}}}\n",
	} {
		require.Contains(t, parseErr(t, src), "duplicate key "+key)
	}
}

func TestParseRejectsMergedKeysThatCollideAsText(t *testing.T) {
	for _, src := range []string{
		// The 0x20 key makes the decoder use a map[any]any, where the merged
		// 0x1F is the number 31 and collides with 31 only as text.
		"claims:\n  0x20: c\n  <<: {0x1F: a}\n  31: b\n",
		"claims:\n  0x20: c\n  <<: [{0x1F: a}, {31: b}]\n",
	} {
		require.Equal(t, `duplicate key "31" after conversion to text`, parseErr(t, src), src)
	}
}

var (
	engineOnce sync.Once
	engine     *mgmtstore.Engine
)

// newMgmtStore returns an empty store backed by an engine built once per test binary.
func newMgmtStore(t *testing.T) *mgmtstore.Store {
	t.Helper()
	s, v := testkit.Management(t)
	engineOnce.Do(func() { engine = mgmtstore.NewEngine(s, v) })
	return engine.NewStore(time.Now)
}

const mgmtSeed = `
management:
  roles:
    - id: rol_admin
      name: admin
  organizations:
    - id: org_1
      name: acme
  tenants/settings:
    friendly_name: Mock
`

func TestParseManagementKey(t *testing.T) {
	s := parse(t, mgmtSeed)
	require.Len(t, s.Management, 3)
	require.JSONEq(t, `[{"id":"rol_admin","name":"admin"}]`, string(s.Management["roles"]))
	require.Equal(t, "3 management objects", strings.Join(strings.Split(s.Summary(), ", ")[0:1], ""))

	_, err := seed.Parse([]byte("Management:\n  roles: []\n"), newValidator(t))
	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown key")
}

func TestApplyManagement(t *testing.T) {
	st := newStores()
	st.Mgmt = newMgmtStore(t)
	require.NoError(t, parse(t, mgmtSeed).ApplyChecked(st.Stores))
	f := seed.Export(st.Stores, false)
	require.Len(t, f.Management, 3)
	js, err := f.JSON()
	require.NoError(t, err)
	require.Contains(t, string(js), `"management"`)

	off := seed.Export(newStores().Stores, false)
	require.Empty(t, off.Management)
	js, err = off.JSON()
	require.NoError(t, err)
	require.NotContains(t, string(js), "management")
}

const customClaimsSrc = `
id_token_claims:
  "https://app/roles": [admin]
user_claims:
  Jane@Example.com:
    id_token: {Tier: gold}
    access_token: {Scope_Name: all}
`

func TestApplyIDTokenAndUserClaims(t *testing.T) {
	st := applied(t, customClaimsSrc)
	require.Equal(t, map[string]any{"https://app/roles": []any{"admin"}}, st.Claims.IDToken())
	require.Equal(t, map[string]claims.UserClaims{"Jane@Example.com": {
		IDToken:     map[string]any{"Tier": "gold"},
		AccessToken: map[string]any{"Scope_Name": "all"},
	}}, st.Claims.Users())
	require.Empty(t, st.Claims.Get())
}

func TestParseUserClaimsInvalid(t *testing.T) {
	require.Equal(t, `unknown key "idtoken"`,
		parseErr(t, "user_claims: {jane@example.com: {idtoken: {}}}\n"))
	require.Equal(t, `unknown key "Id_token" (keys are case-sensitive)`,
		parseErr(t, "user_claims: {jane@example.com: {Id_token: {}}}\n"))
	require.Equal(t, `user_claims[""]: user must not be empty`,
		parseErr(t, "user_claims: {\"\": {id_token: {}}}\n"))
}

func TestSummaryIDTokenAndUserClaims(t *testing.T) {
	require.Equal(t, "1 claim, 1 id token claim, 1 user with claims, 1 claim mapping",
		parse(t, "claim_mappings: {a: b}\nuser_claims: {jane: {}}\nid_token_claims: {a: 1}\nclaims: {a: 1}\n").Summary())
	require.Equal(t, "2 id token claims, 2 users with claims",
		parse(t, "id_token_claims: {a: 1, b: 2}\nuser_claims: {jane: {}, bob: {}}\n").Summary())
}
