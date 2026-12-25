package authapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
	"github.com/sergiught/auth0-mock/internal/testkit"
)

// storeOffGolden holds the responses of TestStoreOff_MatchesBase as recorded
// on the PR base (feat/mgmt-store), before stored users existed. Rewrite it
// with STORE_OFF_GOLDEN_UPDATE=1 only from that base.
var storeOffGolden = filepath.Join("testdata", "store_off_golden.json")

var storeOffUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// storeOffSnapshot is a response with its random parts made stable: JWTs are
// replaced by their decoded claims, opaque access tokens by "<opaque>" and
// every uuid by "<uuid>". A "su_" prefix on any of them stays visible.
func storeOffSnapshot(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	snap := map[string]any{
		"status":           w.Code,
		"content_type":     w.Header().Get("Content-Type"),
		"www_authenticate": w.Header().Get("WWW-Authenticate"),
		"location":         w.Header().Get("Location"),
	}
	var body map[string]any
	if json.Unmarshal(w.Body.Bytes(), &body) == nil {
		for _, k := range []string{"access_token", "id_token"} {
			if s, ok := body[k].(string); ok {
				body[k] = storeOffClaims(t, s)
			}
		}
		snap["body"] = body
	} else {
		snap["body"] = w.Body.String()
	}
	out, err := json.Marshal(snap)
	require.NoError(t, err)
	return storeOffUUID.ReplaceAllString(string(out), "<uuid>")
}

func storeOffClaims(t *testing.T, tok string) any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		if strings.HasPrefix(tok, "su_") {
			return "su_<opaque>"
		}
		return "<opaque>"
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(raw, &claims))
	return claims
}

// With MGMT_STORE off there is no user generation hook, and every token path
// must answer exactly as the PR base does: unknown refresh tokens, codes and
// opaque access tokens (also ones that look like the stored-user marker), and
// the normal password, refresh, code and /userinfo flows, in strict and
// lenient mode, with JWT and opaque access tokens.
func TestStoreOff_MatchesBase(t *testing.T) {
	got := map[string]string{}
	for _, mode := range []struct {
		strict bool
		aud    string // "" makes access tokens opaque.
	}{{false, "https://mock/api/v2/"}, {true, "https://mock/api/v2/"}, {false, ""}, {true, ""}} {
		strict := mode.strict
		// Strict mode gives profile claims only for their scopes. The golden
		// predates that, so record puts its scope back.
		scope, mfaScope := "openid offline_access", "openid"
		if strict {
			scope, mfaScope = "openid email profile offline_access", "openid email profile"
		}
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		clock := func() time.Time { return now }
		ks := testkit.KeySet(t, jwks.Config{Issuer: "https://mock/", AccessTokenTTL: time.Hour, IDTokenTTL: time.Hour, Now: clock})
		r := chi.NewRouter()
		ms := mfa.NewStore(mfa.WithNow(clock))
		Mount(Deps{
			Router: r, Keys: ks, Issuer: "https://mock/", DefaultAudience: mode.aud,
			Log: zerolog.Nop(), Sessions: session.NewStore(), PKCE: pkce.NewStore(pkce.WithNow(clock)),
			MFA: ms, TokenEndpointStrict: strict,
		})
		serve := func(req *http.Request) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			return w
		}
		token := func(form url.Values) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return serve(req)
		}
		userinfo := func(tok string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			return serve(req)
		}
		refresh := func(rt string) *httptest.ResponseRecorder {
			return token(url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}})
		}
		exchange := func(code string) *httptest.ResponseRecorder {
			return token(url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"https://app/cb"}})
		}
		field := func(w *httptest.ResponseRecorder, key string) string {
			var m map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &m), w.Body.String())
			v, _ := m[key].(string)
			require.NotEmpty(t, v, w.Body.String())
			return v
		}
		record := func(name string, w *httptest.ResponseRecorder) {
			got["strict="+strconv.FormatBool(strict)+",aud="+mode.aud+"/"+name] = strings.NewReplacer(`"`+scope+`"`, `"openid offline_access"`, `"`+mfaScope+`"`, `"openid"`).Replace(storeOffSnapshot(t, w))
		}

		pw := token(url.Values{"grant_type": {"password"}, "client_id": {"app"}, "username": {"auth0|u1"}, "password": {"pw"}, "scope": {scope}})
		record("password", pw)
		record("password/userinfo", userinfo(field(pw, "access_token")))
		record("password/refresh", refresh(field(pw, "refresh_token")))

		auth := serve(httptest.NewRequest(http.MethodGet, "/authorize?client_id=app&redirect_uri=https%3A%2F%2Fapp%2Fcb&response_type=code&scope="+url.QueryEscape(scope)+"&state=s&login_hint=auth0%7Cu1", nil))
		record("authorize", auth)
		loc, err := url.Parse(auth.Header().Get("Location"))
		require.NoError(t, err)
		code := exchange(loc.Query().Get("code"))
		record("code", code)
		record("code/refresh", refresh(field(code, "refresh_token")))

		record("unknown-refresh", refresh("unknown-refresh-token"))
		record("unknown-refresh-su", refresh("su_unknown-refresh-token"))
		record("unknown-code", exchange("unknown-code"))
		record("unknown-code-su", exchange("su_unknown-code"))
		record("unknown-opaque", userinfo("unknown-opaque-token"))
		record("unknown-opaque-su", userinfo("su_unknown-opaque-token"))

		// The organization parameter is ignored by the device flow and, with
		// MFA, by the password grant behind the mfa_token.
		devReq := httptest.NewRequest(http.MethodPost, "/oauth/device/code", strings.NewReader(url.Values{
			"client_id": {"app"}, "scope": {scope}, "organization": {"acme"},
		}.Encode()))
		devReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		dev := serve(devReq)
		record("device-org", token(url.Values{
			"grant_type": {grantDeviceCode}, "client_id": {"app"}, "device_code": {field(dev, "device_code")},
		}))
		ms.SetRequired(true)
		ch := token(url.Values{"grant_type": {"password"}, "client_id": {"app"}, "username": {"auth0|u1"}, "password": {"pw"}, "scope": {mfaScope}, "organization": {"acme"}})
		require.Equal(t, http.StatusForbidden, ch.Code, ch.Body.String())
		record("mfa-org", token(url.Values{
			"grant_type": {grantMFAOTP}, "client_id": {"app"}, "mfa_token": {field(ch, "mfa_token")}, "otp": {mfa.AcceptedOTP},
		}))

		// A token-exchange subject JWT carrying profile claims, among them
		// updated_at: the id token, /userinfo and the refresh keep what base kept.
		ms.SetRequired(false)
		subj := fakeJWT(t, map[string]any{"sub": "auth0|u2", "email": "u2@example.com", "name": "U Two", "updated_at": "2020-01-01T00:00:00.000Z", "exp": now.Add(time.Hour).Unix()})
		tx := token(url.Values{
			"grant_type": {grantTokenExchange}, "client_id": {"app"}, "subject_token": {subj},
			"subject_token_type": {"urn:acme:legacy"}, "scope": {scope},
		})
		record("exchange-profile", tx)
		record("exchange-profile/userinfo", userinfo(field(tx, "access_token")))
		record("exchange-profile/refresh", refresh(field(tx, "refresh_token")))
	}

	if os.Getenv("STORE_OFF_GOLDEN_UPDATE") == "1" {
		out, err := json.MarshalIndent(got, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Dir(storeOffGolden), 0o755))
		require.NoError(t, os.WriteFile(storeOffGolden, append(out, '\n'), 0o600))
		return
	}
	raw, err := os.ReadFile(storeOffGolden)
	require.NoError(t, err)
	var want map[string]string
	require.NoError(t, json.Unmarshal(raw, &want))
	require.Len(t, got, len(want))
	for name, w := range want {
		assert.Equal(t, w, got[name], name)
	}
}
