package authapi

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/render"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/internal/basicauth"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

// grantPasswordlessOTP is Auth0's passwordless OTP grant type.
const grantPasswordlessOTP = "http://auth0.com/oauth/grant-type/passwordless/otp" //nolint:gosec // grant-type URI, not a credential

// TokenHandler handles OAuth token requests.
type TokenHandler struct {
	Keys            *jwks.KeySet
	Issuer          string
	DefaultAudience string
	Log             zerolog.Logger
	Claims          *claims.Store
	// ClaimMappings may be nil. When a request-parameter → claim-name
	// mapping is registered (via /admin0/claims/mappings), the value of that
	// body parameter is projected into every minted access token, taking
	// precedence over the global claims store. Empty store = feature off.
	ClaimMappings *claims.MappingStore
	Permissions   *permissions.Store
	// ManagementScopes is the default scope of a client_credentials token for
	// the Management API audience (see clientCredentialsScope).
	ManagementScopes []string
	// PKCE may be nil. When set and the authorization_code grant supplies a
	// code that was stashed at /authorize with a code_challenge, the matching
	// code_verifier is required and verified.
	PKCE *pkce.Store
	// MFA may be nil. When set and Needed reports true for the login, the password
	// and password-realm grants return 403 mfa_required + mfa_token instead
	// of minting; the three Auth0 mfa-* grants then trade the mfa_token plus
	// a fixed canned challenge for an access_token.
	MFA *mfa.Store
	// Sessions may be nil. When set, the profile of every id_token minted
	// is remembered per subject so /userinfo can return it, and each refresh
	// token's grant is remembered so refreshes keep the same user.
	Sessions *session.Store
	// Mgmt may be nil (store off). When set, logins that name a stored user
	// of the Management API store use that user (see storedLogin).
	Mgmt *mgmtstore.Store
	// UserGeneration may be nil. When set it returns the generation of the
	// Management API user stored under a subject, reporting false when there
	// is none. A credential issued for a stored user records it and is
	// refused once that user is deleted or created again.
	UserGeneration func(subject string) (uint64, bool)
	// Devices holds the device authorization entries of /oauth/device/code.
	Devices *session.Store
	// Strict makes the authorization_code grant fail with 403 invalid_grant
	// when the code is unknown, used or expired, or when redirect_uri or
	// client_id differ from the /authorize request. It also omits
	// refresh_token when the scope lacks offline_access, rotates refresh
	// tokens on every use, and fails a reused, revoked or unknown refresh
	// token, or a different client_id, with 403 invalid_grant. The ID token's
	// claims follow the scope, a password login with only openid or no scope is
	// widened, and a refresh does not change the stored scope. Needs PKCE to be
	// set.
	Strict bool
	// RefreshTokenTTL ends a refresh token, and the ones refreshed from it,
	// that long after the first was issued; zero means never.
	RefreshTokenTTL time.Duration
}

// errInvalidAuthCode is the error_description of a strict-mode code failure.
const errInvalidAuthCode = "Invalid authorization code"

// errInvalidDeviceCode is the error_description of an unknown device code.
const errInvalidDeviceCode = "Invalid or expired device code."

// errUnknownRefreshToken is the error_description of a refresh failure for a
// token that expired or, in strict mode, is unknown, already used or revoked.
const errUnknownRefreshToken = "Unknown or invalid refresh token."

// refreshClientMismatch is the error_description when a refresh token is
// presented by a client other than the one it was issued to.
func refreshClientMismatch(issued, requested string) string {
	return "The client associated with this refresh token (" + issued +
		") is different than the one sent in the request (" + requested + ")."
}

// strictCodeError reports whether strict mode must reject the code exchange.
func strictCodeError(entry pkce.Entry, found bool, req *tokenRequest) bool {
	if !found {
		return true
	}
	if entry.Redirect != "" && req.RedirectURI != entry.Redirect {
		return true
	}
	// Compare clients exactly: a code issued without a client_id (allowed for
	// response_type=code) must not be redeemable by any client.
	return req.ClientID != entry.ClientID
}

// rememberProfile records the profile claims of an id_token's extra for
// /userinfo, for subject resolved at generation gen. Call it only after the
// id_token minted successfully.
func (h *TokenHandler) rememberProfile(subject string, gen uint64, extra map[string]any) {
	// A stored user deleted or created again since the login is not remembered.
	if h.Sessions != nil && h.current(subject, gen) {
		h.Sessions.RememberProfile(subject, profileOf(extra), gen)
	}
}

// issueRefreshToken returns a new refresh token. When Sessions is set it also
// remembers the grant so the refresh_token grant can return the same user. Call
// it only after the mints succeeded.
func (h *TokenHandler) issueRefreshToken(g session.Grant, idExtra map[string]any) string {
	if h.RefreshTokenTTL > 0 && g.ExpiresAt.IsZero() {
		g.ExpiresAt = h.Keys.Cfg().Now().Add(h.RefreshTokenTTL)
	}
	token, g := newRefreshGrant(g, idExtra)
	if h.Sessions != nil {
		h.Sessions.RememberRefresh(token, g)
	}
	return token
}

// refuseExpired answers 403 invalid_grant and reports true when a refresh
// token that ends at expires (zero: never) has expired.
func (h *TokenHandler) refuseExpired(w http.ResponseWriter, expires time.Time) bool {
	if expires.IsZero() || h.Keys.Cfg().Now().Before(expires) {
		return false
	}
	httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errUnknownRefreshToken)
	return true
}

// newRefreshGrant returns a fresh refresh token and g with the profile of
// the id_token claims idExtra.
func newRefreshGrant(g session.Grant, idExtra map[string]any) (string, session.Grant) {
	g.Profile = profileOf(idExtra)
	token := newToken(g.Gen != 0)
	if !g.ExpiresAt.IsZero() {
		token += fmt.Sprintf("%s%d.%d", expiryMark, g.ExpiresAt.Unix(), g.ExpiresAt.Nanosecond())
	}
	return token, g
}

// expiryMark comes before the expiry at the end of a refresh token, so that the
// default mode refuses an expired one even when it is no longer stored.
const expiryMark = ".expires."

// expiryOf returns the expiry in a refresh token, or zero when it has none.
func expiryOf(token string) time.Time {
	_, after, _ := strings.Cut(token, expiryMark)
	var sec, nsec int64
	if _, err := fmt.Sscanf(after, "%d.%d", &sec, &nsec); err != nil {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// storedUserMark starts every refresh token and authorization code the mock
// stores for a Management API user. Once such a value is no longer stored
// (its user was deleted, or it was evicted) the lenient token endpoint
// refuses it instead of treating it as a value the mock never issued.
const storedUserMark = "su_"

// storedMarked reports whether v carries storedUserMark while the Management
// API store is on. With the store off no value is marked, so one a client
// sends gets the same fallback as any other unknown value.
func (h *TokenHandler) storedMarked(v string) bool {
	return h != nil && h.UserGeneration != nil && strings.HasPrefix(v, storedUserMark)
}

// newToken returns a random refresh token or authorization code, marked with
// storedUserMark when stored is set.
func newToken(stored bool) string {
	if stored {
		return storedUserMark + uuid.NewString()
	}
	return uuid.NewString()
}

// offlineRefreshToken is issueRefreshToken for the non-refresh grants. In
// strict mode it returns "" (and remembers nothing) unless the grant's scope
// includes offline_access.
func (h *TokenHandler) offlineRefreshToken(g session.Grant, idExtra map[string]any) string {
	if h.Strict && !slices.Contains(strings.Fields(g.Scope), "offline_access") {
		return ""
	}
	return h.issueRefreshToken(g, idExtra)
}

// writeTokens is where every token response that carries a user's subject is
// written. The user was resolved at generation gen and any credential saved
// by now, so a user deleted or created again meanwhile is caught here
// whatever the grant, mode or scope: the request is refused with 403
// invalid_grant carrying desc, the text that grant already used for a user it
// does not know. The saved credentials carry gen, so they fail later too. It
// reports whether the tokens were written.
func (h *TokenHandler) writeTokens(w http.ResponseWriter, r *http.Request, subject string, gen uint64, desc string, resp tokenResponse) bool {
	if !h.current(subject, gen) {
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", desc)
		return false
	}
	render.JSON(w, r, resp)
	return true
}

// errWrongCredentials is what Auth0 answers when the user does not exist.
const errWrongCredentials = "Wrong email or password." //nolint:gosec // Auth0 error text, not a credential.

// generation returns the generation of subject's stored Management API user,
// or 0 when subject is not a stored user.
func (h *TokenHandler) generation(subject string) uint64 {
	if h == nil || h.UserGeneration == nil {
		return 0
	}
	gen, _ := h.UserGeneration(subject)
	return gen
}

// current reports whether a credential issued for subject at generation gen
// is still valid.
func (h *TokenHandler) current(subject string, gen uint64) bool {
	var lookup func(string) (uint64, bool)
	if h != nil {
		lookup = h.UserGeneration
	}
	return userCurrent(lookup, subject, gen)
}

// userCurrent reports whether a credential issued for subject at generation
// gen is still valid. Gen 0 is a subject never stored, which stays valid.
// Otherwise the user must still be stored, with the same generation: one
// deleted, or deleted and created again, no longer matches.
func userCurrent(lookup func(string) (uint64, bool), subject string, gen uint64) bool {
	if gen == 0 {
		return true
	}
	if lookup == nil {
		return false
	}
	now, ok := lookup(subject)
	return ok && now == gen
}

// mfaChallengeResponse is the body returned alongside the 403 mfa_required.
type mfaChallengeResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	MFAToken         string `json:"mfa_token"`
}

// requireMFA returns true (and writes the 403 challenge) if the MFA store
// reports MFA enforcement is on. Caller must abort token minting when true.
func (h *TokenHandler) requireMFA(w http.ResponseWriter, r *http.Request, ctx mfa.Context) bool {
	if h.MFA == nil || !h.MFA.Needed(ctx) {
		return false
	}
	tok := h.MFA.Issue(ctx)
	if !h.current(ctx.Subject, ctx.Gen) {
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errWrongCredentials)
		return true
	}
	render.Status(r, http.StatusForbidden)
	render.JSON(w, r, mfaChallengeResponse{
		Error:            "mfa_required",
		ErrorDescription: "Multifactor authentication required",
		MFAToken:         tok,
	})
	return true
}

// augmentExtra layers per-audience permissions, per-process custom claims,
// and mapped request parameters onto the Extra map passed to jwks.Mint.
// Custom claims overwrite anything the grant set (gty, azp, even
// permissions); mapped request parameters take final precedence, so a
// single token request can carry a differently-scoped claim than the
// global claims store holds — without racing /admin0/claims between mints.
func (h *TokenHandler) augmentExtra(extra map[string]any, audience string, params map[string]any) map[string]any {
	return h.augmentExtraFor("", claims.User{}, extra, audience, params)
}

// augmentExtraFor is augmentExtra for a login whose subject is the stored
// user userID ("" for any other). Under the same permissions switch, a stored
// user's permissions claim is what their roles grant (plus the organization's
// roles when extra carries org_id) instead of the per-audience list. The custom
// claims set for user apply too.
func (h *TokenHandler) augmentExtraFor(userID string, user claims.User, extra map[string]any, audience string, params map[string]any) map[string]any {
	if extra == nil {
		extra = make(map[string]any)
	}
	if h.Permissions != nil {
		perms := h.Permissions.Get(audience)
		if userID != "" {
			orgID, _ := extra["org_id"].(string)
			perms = h.Mgmt.EffectivePermissions(userID, audience, orgID)
		}
		if len(perms) > 0 {
			extra["permissions"] = perms
		}
	}
	if h.Claims != nil {
		h.Claims.MergeAccessToken(extra, user)
	}
	if h.ClaimMappings != nil {
		h.ClaimMappings.Project(params, extra)
	}
	return extra
}

// writeUnauthorizedClient answers a client that failed authentication.
func writeUnauthorizedClient(w http.ResponseWriter) {
	httperr.WriteAuth(w, http.StatusUnauthorized, "access_denied", "Unauthorized")
}

// boundClientOK reports whether req may redeem an artifact bound to the client
// bound. The main check authenticated req.ClientID only, so when the artifact
// belongs to another client (or req names none) that one is authenticated
// with req.ClientSecret too. An artifact bound to no client passes.
func (h *TokenHandler) boundClientOK(bound string, req *tokenRequest) bool {
	return bound == "" || bound == req.ClientID || h.Mgmt.ClientSecretOK(bound, req.ClientSecret)
}

func (h *TokenHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, err := parseTokenRequest(r)
	if err != nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.GrantType == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "missing grant_type")
		return
	}

	if !h.Mgmt.ClientSecretOK(req.ClientID, req.ClientSecret) {
		writeUnauthorizedClient(w)
		return
	}

	aud := h.resolveAudience(req.Audience)

	switch req.GrantType {
	case "client_credentials":
		h.respondClientCredentials(w, r, req, aud)
	case "password":
		h.respondPassword(w, r, req, aud)
	case "http://auth0.com/oauth/grant-type/password-realm":
		h.respondPasswordRealm(w, r, req, aud)
	case grantPasswordlessOTP:
		h.respondPasswordless(w, r, req, aud)
	case grantTokenExchange:
		h.respondTokenExchange(w, r, req, aud)
	case "refresh_token":
		h.respondRefreshToken(w, r, req, aud)
	case "authorization_code":
		h.respondAuthorizationCode(w, r, req, aud)
	case grantDeviceCode:
		h.respondDeviceCode(w, r, req)
	case "http://auth0.com/oauth/grant-type/mfa-otp":
		h.respondMFAOTP(w, r, req)
	case "http://auth0.com/oauth/grant-type/mfa-oob":
		h.respondMFAOOB(w, r, req)
	case "http://auth0.com/oauth/grant-type/mfa-recovery-code":
		h.respondMFARecoveryCode(w, r, req)
	default:
		httperr.WriteAuth(w, http.StatusBadRequest, "unsupported_grant_type",
			"grant_type "+req.GrantType+" is not supported")
	}
}

// respondPasswordRealm handles Auth0's password-realm grant, which is the
// password grant plus a `realm` parameter selecting which connection to
// authenticate against (e.g. "Username-Password-Authentication" vs an
// enterprise connection). Used by Auth0 Native SDKs.
func (h *TokenHandler) respondPasswordRealm(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	if req.Realm == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "missing realm")
		return
	}
	subject, stored, ok := h.passwordSubject(w, req, req.Realm)
	if !ok {
		return
	}
	gen := h.loginGen(subject, stored)
	req.Scope = h.passwordScope(req.Scope)
	if h.requireMFA(w, r, mfa.Context{
		ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Subject: subject, Realm: req.Realm, Login: req.Username, Logins: storedLogins(stored), Stored: stored != nil, Gen: gen,
	}) {
		return
	}
	authTime := h.Keys.Cfg().Now()
	idExtra := fillProfile(withStoredProfile(map[string]any{
		"email":          subject,
		"email_verified": true,
		"name":           subject,
		"connection":     req.Realm,
		"azp":            req.ClientID,
		"auth_time":      authTime.Unix(),
	}, stored), subject)
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  subject,
		Audience: []string{aud},
		Scope:    req.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra: h.augmentExtraFor(storedID(stored), claimUser(subject, idExtra), map[string]any{
			"gty":                     "password-realm",
			"azp":                     req.ClientID,
			"connection":              req.Realm,
			"https://auth0.com/realm": req.Realm,
		}, aud, req.Params),
	}, req.ClientID, gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := h.mintID(r, subject, req.ClientID, req.Scope, gen, idExtra)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	rt := h.offlineRefreshToken(session.Grant{Subject: subject, ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Realm: req.Realm, Stored: stored != nil, AuthTime: authTime, Gen: gen}, idExtra)
	if h.writeTokens(w, r, subject, gen, errWrongCredentials, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        req.Scope,
	}) {
		h.recordStoredLogin(r, subject, stored != nil, gen)
	}
}

// respondPasswordless handles Auth0's passwordless OTP grant: the user proves
// an email address or phone number with the fixed mock OTP and gets tokens for
// a stable user derived from that identifier.
func (h *TokenHandler) respondPasswordless(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	for _, p := range []struct{ name, value string }{
		{"client_id", req.ClientID}, {"username", strings.TrimSpace(req.Username)}, {"otp", req.OTP}, {"realm", req.Realm},
	} {
		if p.value == "" {
			httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "Missing required parameter: "+p.name)
			return
		}
	}
	if req.Realm != "email" && req.Realm != "sms" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", `realm must be "email" or "sms"`)
		return
	}
	if req.OTP != acceptedPasswordlessOTP {
		desc := "Wrong email or verification code."
		if req.Realm == "sms" {
			desc = "Wrong phone number or verification code."
		}
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", desc)
		return
	}
	subject, profile := passwordlessUser(req.Realm, req.Username)
	gen := h.generation(subject)
	if h.requireMFA(w, r, mfa.Context{
		ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Subject: subject, Realm: req.Realm, Profile: profile, Login: strings.TrimSpace(req.Username), Gen: gen,
	}) {
		return
	}
	authTime := h.Keys.Cfg().Now()
	idExtra := maps.Clone(profile)
	idExtra["azp"] = req.ClientID
	idExtra["auth_time"] = authTime.Unix()
	idExtra["connection"] = req.Realm
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  subject,
		Audience: []string{aud},
		Scope:    req.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra: h.augmentExtraFor("", claimUser(subject, idExtra), map[string]any{
			"gty":        "passwordless",
			"azp":        req.ClientID,
			"connection": req.Realm,
		}, aud, req.Params),
	}, req.ClientID, gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := h.mintID(r, subject, req.ClientID, req.Scope, gen, idExtra)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	rt := h.offlineRefreshToken(session.Grant{Subject: subject, ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Realm: req.Realm, AuthTime: authTime, Gen: gen}, idExtra)
	h.writeTokens(w, r, subject, gen, errWrongCredentials, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        req.Scope,
	})
}

// parseTokenRequest accepts either application/json or
// application/x-www-form-urlencoded. Client credentials may also arrive via
// HTTP Basic (client_secret_basic); body values win over the header.
func parseTokenRequest(r *http.Request) (*tokenRequest, error) {
	req, err := parseTokenBody(r)
	if err != nil {
		return nil, err
	}
	applyBasicAuth(r, req)
	return req, nil
}

// applyBasicAuth fills an empty ClientID/ClientSecret (and their Params
// entries, as a body-sent value would have) from a well-formed
// `Authorization: Basic` header. A malformed header is ignored.
func applyBasicAuth(r *http.Request, req *tokenRequest) {
	id, secret, ok := basicauth.Parse(r)
	if !ok {
		return
	}
	fill := func(field *string, key, v string) {
		if *field != "" || v == "" {
			return
		}
		*field = v
		if req.Params == nil {
			req.Params = map[string]any{}
		}
		if cur, present := req.Params[key]; !present || cur == "" || cur == nil {
			req.Params[key] = v
		}
	}
	fill(&req.ClientID, "client_id", id)
	fill(&req.ClientSecret, "client_secret", secret)
}

// parseTokenBody reads the token request from the JSON or form body.
func parseTokenBody(r *http.Request) (*tokenRequest, error) {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		var req tokenRequest
		if len(body) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
			// Second decode captures every raw key (including ones outside
			// the fixed field set) so claim mappings can project them.
			if err := json.Unmarshal(body, &req.Params); err != nil {
				return nil, err
			}
		}
		return &req, nil
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	if r.PostForm == nil {
		return nil, errors.New("no form body")
	}
	params := make(map[string]any, len(r.PostForm))
	for k, vs := range r.PostForm {
		// RFC 6749 §3.2: parameters sent without a value MUST be treated
		// as if they were omitted, so `&resource=` must not project (or
		// clobber a global claim default). JSON bodies differ on purpose:
		// an explicit "" or null there is a present value and projects.
		if len(vs) > 0 && vs[0] != "" {
			params[k] = vs[0]
		}
	}
	return &tokenRequest{
		Params:           params,
		GrantType:        r.PostForm.Get("grant_type"),
		ClientID:         r.PostForm.Get("client_id"),
		ClientSecret:     r.PostForm.Get("client_secret"),
		Audience:         r.PostForm.Get("audience"),
		Scope:            r.PostForm.Get("scope"),
		Username:         r.PostForm.Get("username"),
		Password:         r.PostForm.Get("password"),
		RefreshToken:     r.PostForm.Get("refresh_token"),
		Code:             r.PostForm.Get("code"),
		RedirectURI:      r.PostForm.Get("redirect_uri"),
		CodeVerifier:     r.PostForm.Get("code_verifier"),
		Realm:            r.PostForm.Get("realm"),
		Organization:     r.PostForm.Get("organization"),
		SubjectToken:     r.PostForm.Get("subject_token"),
		SubjectTokenType: r.PostForm.Get("subject_token_type"),
		MFAToken:         r.PostForm.Get("mfa_token"),
		OTP:              r.PostForm.Get("otp"),
		OOBCode:          r.PostForm.Get("oob_code"),
		BindingCode:      r.PostForm.Get("binding_code"),
		RecoveryCode:     r.PostForm.Get("recovery_code"),
		DeviceCode:       r.PostForm.Get("device_code"),
	}, nil
}

// resolveAudience falls back to the default audience when the requested one is
// blank, and normalises a still-blank result to "".
func (h *TokenHandler) resolveAudience(requested string) string {
	aud := requested
	if strings.TrimSpace(aud) == "" {
		aud = h.DefaultAudience
	}
	if strings.TrimSpace(aud) == "" {
		return ""
	}
	return aud
}

// mintAccess mints an access token. With no audience it returns an opaque
// token, as an Auth0 tenant without a default audience does: 32 random bytes,
// remembered in the session store so only /userinfo accepts it. Otherwise it
// returns a signed JWT.
func (h *TokenHandler) mintAccess(opts jwks.MintOpts, clientID string, gen uint64) (string, error) {
	if len(opts.Audience) > 0 && strings.TrimSpace(opts.Audience[0]) != "" {
		return h.Keys.Mint(opts)
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	if h.Sessions != nil {
		h.Sessions.RememberAccess(token, session.Access{
			Subject: opts.Subject, ClientID: clientID, Scope: opts.Scope,
			Issuer:    opts.Issuer,
			ExpiresAt: h.Keys.Cfg().Now().Add(opts.TTL),
			Gen:       gen,
		})
	}
	return token, nil
}

func (h *TokenHandler) respondClientCredentials(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	if aud == "" {
		httperr.WriteAuth(w, http.StatusForbidden, "access_denied", "No audience parameter was provided, and no default audience has been configured")
		return
	}
	scope := h.clientCredentialsScope(aud, req.Scope)
	accessBase := map[string]any{"gty": "client-credentials", "azp": req.ClientID}
	h.orgFor(req.Organization).addClaims(accessBase)
	access, err := h.Keys.Mint(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  req.ClientID + "@clients",
		Audience: []string{aud},
		Scope:    scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtra(accessBase, aud, req.Params),
	})
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	render.JSON(w, r, tokenResponse{
		AccessToken: access,
		TokenType:   "Bearer",
		ExpiresIn:   int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:       scope,
	})
}

// clientCredentialsScope returns the scope for a client_credentials token: the
// requested scope when it is non-blank, otherwise the audience's registered
// permissions joined by spaces (what Auth0 reports as the client's granted
// scopes). For the Management API audience with nothing registered it is
// every Management scope, so a default token can call any endpoint; an empty
// registration grants none. Empty otherwise, which omits the claim.
func (h *TokenHandler) clientCredentialsScope(audience, requested string) string {
	if strings.TrimSpace(requested) != "" {
		return requested
	}
	if h.Permissions != nil {
		if perms, ok := h.Permissions.Lookup(audience); ok {
			return strings.Join(perms, " ")
		}
	}
	if isManagementAudience(audience) {
		return strings.Join(h.ManagementScopes, " ")
	}
	return ""
}

// isManagementAudience reports whether audience is a Management API audience:
// an absolute URL whose path is /api/v2/ (or /api/v2), on any scheme, host or
// port. Auth0's is always https://<domain>/api/v2/; the mock's host varies.
func isManagementAudience(audience string) bool {
	u, err := url.Parse(audience)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	return u.Path == "/api/v2/" || u.Path == "/api/v2"
}

func (h *TokenHandler) respondPassword(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	subject, stored, ok := h.passwordSubject(w, req, passwordConnection)
	if !ok {
		return
	}
	gen := h.loginGen(subject, stored)
	req.Scope = h.passwordScope(req.Scope)
	if h.requireMFA(w, r, mfa.Context{
		ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Subject: subject, Login: req.Username, Logins: storedLogins(stored), Stored: stored != nil, Gen: gen,
	}) {
		return
	}
	authTime := h.Keys.Cfg().Now()
	idExtra := fillProfile(withStoredProfile(map[string]any{
		"email":          subject,
		"email_verified": true,
		"name":           subject,
		"azp":            req.ClientID,
		"auth_time":      authTime.Unix(),
	}, stored), subject)
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  subject,
		Audience: []string{aud},
		Scope:    req.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtraFor(storedID(stored), claimUser(subject, idExtra), map[string]any{"gty": "password", "azp": req.ClientID}, aud, req.Params),
	}, req.ClientID, gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := h.mintID(r, subject, req.ClientID, req.Scope, gen, idExtra)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	rt := h.offlineRefreshToken(session.Grant{Subject: subject, ClientID: req.ClientID, Audience: aud, Scope: req.Scope, Stored: stored != nil, AuthTime: authTime, Gen: gen}, idExtra)
	if h.writeTokens(w, r, subject, gen, errWrongCredentials, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        req.Scope,
	}) {
		h.recordStoredLogin(r, subject, stored != nil, gen)
	}
}

func (h *TokenHandler) respondRefreshToken(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	if h.Strict {
		h.respondStrictRefreshToken(w, r, req, aud)
		return
	}
	var grant session.Grant
	var known bool
	if h.Sessions != nil {
		grant, known = h.Sessions.Refresh(req.RefreshToken)
	}
	if !known {
		// A marked token no longer stored was issued for a stored user.
		if h.storedMarked(req.RefreshToken) {
			httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errUnknownRefreshToken)
			return
		}
		if h.RefreshTokenTTL > 0 && h.refuseExpired(w, expiryOf(req.RefreshToken)) {
			return
		}
		h.respondUnknownRefreshToken(w, r, req, aud)
		return
	}
	if !h.boundClientOK(grant.ClientID, req) {
		writeUnauthorizedClient(w)
		return
	}
	if h.refuseExpired(w, grant.ExpiresAt) || h.refuseRetained(w, grant.Subject, grant.Gen, grant.OrgID, errUnknownRefreshToken) {
		return
	}
	h.mintRefreshGrant(w, r, req, aud, grant, h.issueRefreshToken)
}

// respondStrictRefreshToken redeems the refresh token once, answers 403
// invalid_grant for unknown, reused or other-client tokens, and rotates the
// token within its chain.
func (h *TokenHandler) respondStrictRefreshToken(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	if req.RefreshToken == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "Missing required parameter: refresh_token")
		return
	}
	var grant session.Grant
	result := session.RedeemUnknown
	if h.Sessions != nil {
		// The bound client is authenticated first, through a lookup that
		// changes nothing, because the checks below can revoke the chain of a
		// reused token and an unauthenticated request must not do that.
		if known, ok := h.Sessions.Refresh(req.RefreshToken); ok && !h.boundClientOK(known.ClientID, req) {
			writeUnauthorizedClient(w)
			return
		}
		// The token's own checks (client binding, reuse and its chain
		// revocation) run next, so a refused user learns nothing they skip.
		// Only then is a refused user refused, before the token is redeemed,
		// so the refusal does not burn it.
		grant, result = h.Sessions.CheckRefresh(req.RefreshToken, req.ClientID)
		if result == session.RedeemOK {
			if h.refuseExpired(w, grant.ExpiresAt) || h.refuseRetained(w, grant.Subject, grant.Gen, grant.OrgID, errUnknownRefreshToken) {
				return
			}
			grant, result = h.Sessions.RedeemRefresh(req.RefreshToken, req.ClientID)
		}
	}
	switch result {
	case session.RedeemOK:
	case session.RedeemClientMismatch:
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", refreshClientMismatch(grant.ClientID, req.ClientID))
		return
	default:
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errUnknownRefreshToken)
		return
	}
	h.mintRefreshGrant(w, r, req, aud, grant, func(g session.Grant, idExtra map[string]any) string {
		token, g := newRefreshGrant(g, idExtra)
		h.Sessions.RotateRefresh(req.RefreshToken, token, g)
		return token
	})
}

// mintRefreshGrant mints the refresh_token grant response for a stored grant
// the caller already checked with refuseRetained. Issue returns the refresh
// token to hand back, called only after the mints succeeded.
func (h *TokenHandler) mintRefreshGrant(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string, grant session.Grant, issue func(session.Grant, map[string]any) string) {
	storedUser := ""
	if grant.Stored {
		storedUser = grant.Subject
	}
	// Request values win; an omitted audience/scope falls back to the stored
	// one when non-empty (not the defaulted aud, which would always shadow it);
	// otherwise the already-defaulted aud stands.
	if strings.TrimSpace(req.Audience) != "" {
		aud = req.Audience
	} else if grant.Audience != "" {
		aud = grant.Audience
	}
	scope := h.refreshScope(req.Scope, grant.Scope, aud == grant.Audience)
	clientID := req.ClientID
	if clientID == "" {
		clientID = grant.ClientID
	}
	org := organization{ID: grant.OrgID, Name: grant.OrgName}
	idExtra := maps.Clone(grant.Profile)
	if idExtra == nil {
		idExtra = deriveProfile(grant.Subject)
	}
	idExtra["azp"] = clientID
	org.addClaims(idExtra)
	idExtra["auth_time"] = grant.AuthTime.Unix()
	if grant.Realm != "" {
		idExtra["connection"] = grant.Realm
	}
	accessBase := map[string]any{"gty": "refresh-token", "azp": clientID}
	org.addClaims(accessBase)
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  grant.Subject,
		Audience: []string{aud},
		Scope:    scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtraFor(storedUser, claimUser(grant.Subject, idExtra), accessBase, aud, req.Params),
	}, clientID, grant.Gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := h.mintID(r, grant.Subject, clientID, scope, grant.Gen, idExtra)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	grant.ClientID = clientID
	// Strict mode keeps the login's audience and scope, so the values of one
	// refresh do not last (RFC 6749 section 6).
	if !h.Strict {
		grant.Audience, grant.Scope = aud, scope
	}
	rt := issue(grant, idExtra)
	h.writeTokens(w, r, grant.Subject, grant.Gen, errUnknownRefreshToken, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        scope,
	})
}

// respondUnknownRefreshToken keeps the lenient behaviour for refresh tokens
// the mock did not issue: an access_token for "<client_id>@refresh", carrying
// the requested scope (there is no stored grant to fall back to).
func (h *TokenHandler) respondUnknownRefreshToken(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  req.ClientID + "@refresh",
		Audience: []string{aud},
		Scope:    req.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtra(map[string]any{"gty": "refresh-token", "azp": req.ClientID}, aud, req.Params),
	}, req.ClientID, 0)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	render.JSON(w, r, tokenResponse{
		AccessToken: access,
		TokenType:   "Bearer",
		ExpiresIn:   int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:       req.Scope,
	})
}

// pkceFailure applies the PKCE matrix documented in respondAuthorizationCode
// and returns the error_description of a failure, or "" when the exchange may
// proceed.
func pkceFailure(entry pkce.Entry, hasEntry bool, verifier string) string {
	hasChallenge := hasEntry && entry.Challenge != ""
	if !hasChallenge && verifier == "" {
		return ""
	}
	if !hasChallenge {
		return "PKCE verification failed: no stored challenge for this authorization_code (expired or never issued)"
	}
	if err := entry.Verify(verifier); err != nil {
		return "PKCE verification failed: " + err.Error()
	}
	return ""
}

func (h *TokenHandler) respondAuthorizationCode(w http.ResponseWriter, r *http.Request, req *tokenRequest, aud string) {
	// PKCE verification. The matrix ("stored" means an entry with a challenge):
	//   - challenge stored + verifier supplied → must match (existing-correct path)
	//   - challenge stored + no verifier       → entry.Verify("") returns
	//     "missing code_verifier" → 400
	//   - no challenge stored + verifier supplied → client thinks PKCE is in
	//     play but the server has no challenge (expired, swept, never sent at
	//     /authorize, or the code was issued without PKCE). Failing closed
	//     here closes a real bypass: a stolen `code` from a non-PKCE flow
	//     would otherwise be redeemable.
	//   - no challenge stored + no verifier       → legitimate non-PKCE flow → pass.
	if h.Strict && req.Code == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "Missing required parameter: code")
		return
	}
	entry, hasEntry, ok := h.redeemCode(w, req)
	if !ok {
		return
	}
	subject, gen := entryOrDefaultSubject(entry), entry.Gen
	if !hasEntry || entry.LoginHint == "" {
		gen = h.generation(subject)
	}
	aud, scope := codeAudienceScope(entry, aud, req.Scope, h.Strict && hasEntry)
	authTime := h.Keys.Cfg().Now()
	if hasEntry {
		authTime = entry.AuthTime
	}
	// A zero entry (no stored code) has no organization or nonce.
	h.issueLoginTokens(w, r, req, loginTokens{
		Subject: subject, Stored: hasEntry && entry.Stored, Audience: aud, Scope: scope, Nonce: entry.Nonce, GTY: "authorization-code",
		Org:      organization{ID: entry.OrgID, Name: entry.OrgName},
		AuthTime: authTime, Gen: gen, MFA: entry.MFA, Email: entry.Email,
	})
}

// redeemCode checks and redeems the authorization code of req, writing the
// refusal and reporting ok false when it must not be honoured. The code's
// client is authenticated first, leaving the code unspent. Check, refuse,
// consume: every check of the code runs first (a failed one still spends the
// code), then a refused user is refused with the code left unspent, and only
// then is the code redeemed.
func (h *TokenHandler) redeemCode(w http.ResponseWriter, req *tokenRequest) (entry pkce.Entry, hasEntry, ok bool) {
	if h.PKCE == nil || req.Code == "" {
		return entry, false, true
	}
	entry, hasEntry = h.PKCE.Peek(req.Code)
	if !hasEntry && h.storedMarked(req.Code) {
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errInvalidAuthCode)
		return entry, false, false
	}
	// Authenticate the code's client before any check that spends the code.
	if hasEntry && !h.boundClientOK(entry.ClientID, req) {
		writeUnauthorizedClient(w)
		return entry, false, false
	}
	if h.Strict && strictCodeError(entry, hasEntry, req) {
		h.PKCE.Consume(req.Code)
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errInvalidAuthCode)
		return entry, false, false
	}
	if msg := pkceFailure(entry, hasEntry, req.CodeVerifier); msg != "" {
		h.PKCE.Consume(req.Code)
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_grant", msg)
		return entry, false, false
	}
	if h.refuseRetained(w, entryOrDefaultSubject(entry), entry.Gen, entry.OrgID, errWrongCredentials) {
		return entry, false, false
	}
	if hasEntry {
		if _, won := h.PKCE.Consume(req.Code); !won {
			httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errInvalidAuthCode)
			return entry, false, false
		}
	}
	return entry, hasEntry, true
}

// entryOrDefaultSubject is the user a stored code logs in.
func entryOrDefaultSubject(e pkce.Entry) string {
	if e.LoginHint != "" {
		return e.LoginHint
	}
	return DefaultSubject
}

// loginTokens is what a grant that logs a user in hands to issueLoginTokens.
type loginTokens struct {
	Subject, Audience, Scope, Nonce, GTY string
	Org                                  organization
	Stored                               bool // Subject passed a stored-user login.
	AuthTime                             time.Time
	Gen                                  uint64 // See session.Grant.Gen.
	MFA                                  bool   // The user passed an MFA page.
	Email                                string // The typed email of an external login, or empty.
}

// issueLoginTokens mints the access and ID tokens and the offline refresh
// token for a completed login and writes the token response. GTY is set as the
// gty claim only when non-empty.
func (h *TokenHandler) issueLoginTokens(w http.ResponseWriter, r *http.Request, req *tokenRequest, t loginTokens) {
	accessBase := map[string]any{"azp": req.ClientID}
	if t.GTY != "" {
		accessBase["gty"] = t.GTY
	}
	t.Org.addClaims(accessBase)
	stored := h.storedBySubject(t.Subject, t.Stored)
	idExtra := loginProfile(t.Subject, t.Email, stored)
	idExtra["azp"] = req.ClientID
	t.Org.addClaims(idExtra)
	if t.Nonce != "" {
		idExtra["nonce"] = t.Nonce
	}
	idExtra["auth_time"] = t.AuthTime.Unix()
	if t.MFA {
		addMFAClaims(idExtra)
	}
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  t.Subject,
		Audience: []string{t.Audience},
		Scope:    t.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtraFor(storedID(stored), claimUser(t.Subject, idExtra), accessBase, t.Audience, req.Params),
	}, req.ClientID, t.Gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := h.mintID(r, t.Subject, req.ClientID, t.Scope, t.Gen, idExtra)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	rt := h.offlineRefreshToken(session.Grant{Subject: t.Subject, ClientID: req.ClientID, Audience: t.Audience, Scope: t.Scope, OrgID: t.Org.ID, OrgName: t.Org.Name, Stored: t.Stored, AuthTime: t.AuthTime, Gen: t.Gen}, idExtra)
	h.writeTokens(w, r, t.Subject, t.Gen, errWrongCredentials, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        t.Scope,
	})
}

// respondDeviceCode answers a poll of the RFC 8628 device_code grant.
func (h *TokenHandler) respondDeviceCode(w http.ResponseWriter, r *http.Request, req *tokenRequest) {
	if req.DeviceCode == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "Missing required parameter: device_code")
		return
	}
	if h.Devices == nil {
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errInvalidDeviceCode)
		return
	}
	now := h.Keys.Cfg().Now()
	d, res := h.Devices.CheckDevice(req.DeviceCode, req.ClientID, now)
	if res == session.PollApproved {
		// Refuse before redeeming, so the refusal leaves the device code.
		if h.refuseRetained(w, d.Subject, d.Gen, d.OrgID, errWrongCredentials) {
			return
		}
		d, res = h.Devices.PollDevice(req.DeviceCode, req.ClientID, now)
	}
	switch res {
	case session.PollApproved:
		h.issueLoginTokens(w, r, req, loginTokens{
			Subject: d.Subject, Stored: d.Stored, Audience: d.Audience, Scope: d.Scope, AuthTime: d.AuthTime, Gen: d.Gen, Email: d.Email,
			Org: organization{ID: d.OrgID, Name: d.OrgName}, MFA: d.MFA,
		})
	case session.PollExpired:
		httperr.WriteAuth(w, http.StatusForbidden, "expired_token", "The device code has expired.")
	case session.PollDenied:
		httperr.WriteAuth(w, http.StatusForbidden, "access_denied", "User cancelled the confirmation prompt.")
	case session.PollPending:
		httperr.WriteAuth(w, http.StatusForbidden, "authorization_pending", "User has yet to authorize device code.")
	default:
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", errInvalidDeviceCode)
	}
}

// codeAudienceScope returns the audience and scope for a code exchange. The
// code carries the /authorize audience and scope, which win over the token
// request's, as on Auth0. A zero entry (no stored code) keeps the request's.
// With storedScope set (strict mode) the scope is the stored one even when
// empty, and the request's scope is ignored.
func codeAudienceScope(entry pkce.Entry, aud, scope string, storedScope bool) (string, string) {
	if entry.Audience != "" {
		aud = entry.Audience
	}
	if entry.Scope != "" || storedScope {
		scope = entry.Scope
	}
	return aud, scope
}
