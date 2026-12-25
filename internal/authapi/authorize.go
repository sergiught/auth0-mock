package authapi

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

// AuthorizeHandler handles OIDC authorization requests.
type AuthorizeHandler struct {
	// PKCE may be nil; when set, /authorize will stash any code_challenge it
	// receives so the matching /oauth/token exchange can verify the
	// code_verifier.
	PKCE *pkce.Store
	// AllowedRedirectURIs is the allow-list of absolute redirect_uri values
	// that /authorize will 302 to. Mirrors Auth0's per-application
	// "Allowed Callback URLs" tenant setting. Same threat model as
	// LogoutHandler.AllowedReturnURLs but on the higher-value endpoint:
	// /authorize carries `code` / `access_token` in the URL, so an
	// unvalidated redirect_uri leaks them to attacker-controlled hosts.
	// Relative URIs are always permitted. Empty list = no enforcement
	// (test-friendly default).
	AllowedRedirectURIs []string
	// Errors holds the failure rules; nil means no rules.
	Errors *authorizeerr.Store
	// Token mints the access and id tokens for response types other than code; required for those types.
	Token *TokenHandler
	// Sessions holds the login sessions behind the auth0 cookie; nil means no
	// sessions, so prompt=none always answers login_required.
	Sessions *session.Store

	// LoginPage sends logged-out requests to /u/login or /u/signup instead of
	// approving them on the spot. Needs Sessions to hold the pending login, and
	// Token.MFA for the MFA pages.
	LoginPage bool

	// SessionTTL ends a login session that long after its login; zero means
	// never.
	SessionTTL time.Duration

	// A login holds it for reading from the check of the password or of the
	// pending login until the login is saved, and a password reset for writing:
	// a login is either ended by the reset or starts after it. /authorize needs
	// none: a step-up of an ended session goes back to the password.
	resetting sync.RWMutex
}

// responseTypes is the parsed response_type set.
type responseTypes struct {
	code, token, idToken bool
}

// parseResponseTypes splits a space-separated response_type into a set.
// Order and duplicates are irrelevant; an empty value means "code". The second
// result is false when the value holds an unknown word.
func parseResponseTypes(raw string) (responseTypes, bool) {
	var rt responseTypes
	words := strings.Fields(raw)
	if len(words) == 0 {
		return responseTypes{code: true}, true
	}
	for _, w := range words {
		switch w {
		case "code":
			rt.code = true
		case "token":
			rt.token = true
		case "id_token":
			rt.idToken = true
		default:
			return responseTypes{}, false
		}
	}
	return rt, true
}

func (h *AuthorizeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect := q.Get("redirect_uri")
	if redirect == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "missing redirect_uri")
		return
	}
	state := q.Get("state")
	responseType := q.Get("response_type")
	u, mode, rt, validType, ok := h.target(w, q)
	if !ok {
		return
	}

	// Reject unservable requests before anything is minted or recorded.
	if code, desc := validateResponseType(q, responseType, rt, validType); code != "" {
		deliver(w, u, mode, errorParams(code, desc, state))
		return
	}

	// A registered failure rule wins over a normal login. It runs after the
	// redirect_uri checks so an error is never sent to an unvetted URI, and
	// before any code is minted so a failed request leaves no PKCE state.
	if h.Errors != nil {
		if rule := h.Errors.Find(q); rule != nil {
			deliver(w, u, mode, errorParams(rule.Error, rule.ErrorDescription, state))
			return
		}
	}

	// Looked up once: a session ending between two lookups would let a request
	// that skipped the password go on as someone else.
	sid, login, live := h.loginFor(r, q)
	// Decided once too: the clock can move between two readings.
	old := live && tooOld(q, login.AuthTime, h.now())
	silent := slices.Contains(strings.Fields(q.Get("prompt")), "none")
	if h.needsLoginPage(login, live && !old, q) {
		h.showLoginPage(w, q)
		return
	}

	who, reuse, ok := h.resolveAged(login, live, old, silent, q)
	if !ok {
		deliver(w, u, mode, errorParams("login_required", "Login required", state))
		return
	}

	mfa := false
	if asksForMFA(q) {
		// A refused user hears so at once, not after a code.
		if status, code, text := h.Token.userRefusal(who.Subject, q.Get("organization")); status != 0 {
			deliver(w, u, mode, errorParams(code, text, state))
			return
		}
		if silent {
			deliver(w, u, mode, errorParams("login_required", "Multifactor authentication required", state))
			return
		}
		// With the login page on, getting here means a live session is reused.
		if h.LoginPage && h.Sessions != nil {
			h.stepUp(w, q, sid, login)
			return
		}
		// Without the MFA pages the request is approved as if MFA was passed now.
		who.AuthTime, reuse, mfa = h.now(), false, true
	}

	h.finish(w, r, u, mode, q, rt, state, who, reuse, mfa)
}

// target builds the redirect URL, delivery mode and response types for a
// request's query. It writes the 400 itself when the redirect_uri is unusable.
// ServeHTTP and the login page POST both use it so they cannot drift.
func (h *AuthorizeHandler) target(w http.ResponseWriter, q url.Values) (u *url.URL, mode string, rt responseTypes, validType, ok bool) {
	rt, validType = parseResponseTypes(q.Get("response_type"))
	// Anything other than exactly {code} defaults to fragment delivery.
	fragmentDefault := rt.token || rt.idToken

	u, ok = h.vetRedirect(w, q.Get("redirect_uri"))
	if !ok {
		return nil, "", rt, validType, false
	}
	mode = resolveMode(q.Get("response_mode"), fragmentDefault)
	if !modeCanDeliver(mode, u) {
		mode = resolveMode("", fragmentDefault)
	}
	return u, mode, rt, validType, true
}

// needsLoginPage reports whether the request must go through the login page:
// the page is on, the request is not prompt=none, and there is no live
// session that can be reused (a live session is reused unless prompt=login or
// a login_hint names someone else). The caller passes live as false for a
// session older than max_age.
func (h *AuthorizeHandler) needsLoginPage(login session.Login, live bool, q url.Values) bool {
	if !h.LoginPage || h.Sessions == nil {
		return false
	}
	prompts := strings.Fields(q.Get("prompt"))
	if slices.Contains(prompts, "none") {
		return false
	}
	if !live || slices.Contains(prompts, "login") {
		return true
	}
	hint := q.Get("login_hint")
	return hint != "" && hint != login.Subject
}

// externalConnection is mgmtstore's ExternalConnection on the store, if any.
// There is none with the login page off, which ignores the connection.
func (h *AuthorizeHandler) externalConnection(name string) (strategy string, ok bool) {
	if !h.LoginPage || name == "" {
		return "", false // The lookup copies every stored connection.
	}
	var store *mgmtstore.Store
	if h.Token != nil {
		store = h.Token.Mgmt
	}
	return store.ExternalConnection(name)
}

// loginFor is liveLogin for the request q. With the login page on, a social or
// enterprise connection takes only its own sessions: any other is not live.
func (h *AuthorizeHandler) loginFor(r *http.Request, q url.Values) (string, session.Login, bool) {
	id, login, live := h.liveLogin(r)
	name := q.Get("connection")
	if _, external := h.externalConnection(name); external && login.Connection != name {
		live = false
	}
	return id, login, live
}

// showLoginPage keeps q as a pending login and sends the browser to the login
// page, to the sign-up page when q has screen_hint=signup, or to the stand-in
// page when q names a social or enterprise connection.
func (h *AuthorizeHandler) showLoginPage(w http.ResponseWriter, q url.Values) {
	id := h.Sessions.StartPending(q, h.now().Add(pendingLoginTTL))
	page := loginPagePath
	if q.Get("screen_hint") == "signup" {
		page = signupPagePath
	}
	writeRedirect(w, h.startLocation(page, socialPagePath, id, q))
}

// startLocation is where the pending login id of the query q starts: the
// stand-in page at social when q names a social or enterprise connection, else
// page.
func (h *AuthorizeHandler) startLocation(page, social, id string, q url.Values) string {
	state := "?state=" + url.QueryEscape(id)
	connection := q.Get("connection")
	if _, ok := h.externalConnection(connection); ok {
		return social + state + "&connection=" + url.QueryEscape(connection)
	}
	return page + state
}

// tooOld reports whether a login at authTime is older than the request's
// max_age allows. A max_age that is not a whole number of 0 or more is ignored.
func tooOld(q url.Values, authTime, now time.Time) bool {
	maxAge, err := strconv.ParseInt(q.Get("max_age"), 10, 64)
	if err != nil || maxAge < 0 {
		return false
	}
	return maxAge == 0 || now.Unix()-authTime.Unix() > maxAge
}

// finish issues the response for who, resolved at generation who.Gen, starts
// a session unless the live one is reused, and delivers. Auto-approve and the
// login page both end here so they cannot drift. Set mfa when the login asked
// for or passed MFA and its refusal was already checked.
func (h *AuthorizeHandler) finish(w http.ResponseWriter, r *http.Request, u *url.URL, mode string, q url.Values, rt responseTypes, state string, who session.Login, reuse, mfa bool) {
	// A login with mfa was checked already, and a step-up has ended its old
	// session by now: a refusal here would leave the user without one.
	if !mfa {
		if status, code, text := h.Token.userRefusal(who.Subject, q.Get("organization")); status != 0 {
			deliver(w, u, mode, errorParams(code, text, state))
			return
		}
	}
	params, ok := h.issue(w, r, u, mode, q, rt, state, who, mfa)
	if !ok {
		return
	}
	if !reuse && h.Sessions != nil {
		h.startSession(w, r, who)
	}
	// The code and the session are saved with who.Gen: a user deleted or created
	// again meanwhile gets neither, and they fail when used.
	if !h.Token.current(who.Subject, who.Gen) {
		deliver(w, u, mode, errorParams("access_denied", errWrongCredentials, state))
		return
	}
	// Only a login that passed every check is counted, not a reused session.
	if !reuse {
		h.Token.recordStoredLogin(r, who.Subject, who.Stored, who.Gen)
	}

	deliver(w, u, mode, params)
}

// issue builds the success parameters: the code, any tokens, and state. It
// delivers the error itself and returns false when minting fails.
func (h *AuthorizeHandler) issue(w http.ResponseWriter, r *http.Request, u *url.URL, mode string, q url.Values, rt responseTypes, state string, who session.Login, mfa bool) (url.Values, bool) {
	params := url.Values{}
	var issuedCode string
	if rt.code {
		issuedCode = newToken(who.Gen != 0 && h.PKCE != nil)
		params.Set("code", issuedCode)
	}
	if rt.token || rt.idToken {
		if !h.mintTokens(w, r, u, mode, q, rt, issuedCode, state, who, mfa, params) {
			return nil, false
		}
	}
	h.recordCode(q, issuedCode, who, mfa)
	if state != "" {
		params.Set("state", state)
	}
	return params, true
}

// now is the mock clock: the key set's when tokens are minted, else wall time.
func (h *AuthorizeHandler) now() time.Time {
	if h.Token != nil {
		return h.Token.Keys.Cfg().Now()
	}
	return time.Now()
}

// resolveLogin decides who is logging in and when they authenticated. Reuse
// reports that the request's live session stays as is. Ok is false when
// prompt=none finds no live session, which is a login_required error.
func (h *AuthorizeHandler) resolveLogin(login session.Login, live bool, q url.Values) (who session.Login, reuse, ok bool) {
	prompts := strings.Fields(q.Get("prompt"))
	if slices.Contains(prompts, "none") {
		return login, true, live
	}
	if hint := q.Get("login_hint"); hint != "" {
		if live && hint == login.Subject && !slices.Contains(prompts, "login") {
			return login, true, true
		}
		return session.Login{Subject: hint, AuthTime: h.now(), Gen: h.Token.generation(hint)}, false, true
	}
	if live && !slices.Contains(prompts, "login") {
		return login, true, true
	}
	return session.Login{Subject: DefaultSubject, AuthTime: h.now(), Gen: h.Token.generation(DefaultSubject)}, false, true
}

// resolveAged is resolveLogin, except that a session which is too old is not
// reused: the same user logs in again, which a silent request cannot do.
func (h *AuthorizeHandler) resolveAged(login session.Login, live, old, silent bool, q url.Values) (who session.Login, reuse, ok bool) {
	who, reuse, ok = h.resolveLogin(login, live, q)
	if reuse && old {
		who.AuthTime = h.now()
		return who, false, !silent
	}
	return who, reuse, ok
}

// liveLogin is currentLogin, except that a session older than SessionTTL, or
// whose user was deleted, or deleted and created again, since it started is not
// live.
func (h *AuthorizeHandler) liveLogin(r *http.Request) (string, session.Login, bool) {
	id, login, live := currentLogin(r, h.Sessions)
	expired := h.SessionTTL > 0 && !h.now().Before(login.AuthTime.Add(h.SessionTTL))
	if live && (expired || !h.Token.current(login.Subject, login.Gen)) {
		return id, session.Login{}, false
	}
	return id, login, live
}

// startSession replaces the request's login session, if any, with a new one
// holding l, and sets its cookie.
func (h *AuthorizeHandler) startSession(w http.ResponseWriter, r *http.Request, l session.Login) {
	if old, _, live := currentLogin(r, h.Sessions); live {
		h.Sessions.EndLogin(old)
	}
	setLoginCookie(w, r, h.Sessions.StartLoginFor(l))
}

// vetRedirect parses redirect and applies the allow-list, writing the 400
// itself when the URI is unusable.
func (h *AuthorizeHandler) vetRedirect(w http.ResponseWriter, redirect string) (*url.URL, bool) {
	u, err := url.Parse(redirect)
	if err != nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "invalid redirect_uri")
		return nil, false
	}
	if !h.isRedirectAllowed(redirect) {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request",
			"redirect_uri is not in the configured allow-list (AUTHORIZE_ALLOWED_CALLBACKS); add it there to permit this redirect")
		return nil, false
	}
	return u, true
}

// validateResponseType returns the OAuth error code and description for a
// request that cannot be served, or empty strings: an unknown response_type,
// a code_challenge outside the RFC 7636 length range, or missing parameters
// for a token-issuing one. RFC 7636 section 4.1 requires the code_verifier
// (and therefore the plain code_challenge, or the pre-hash for S256) to be
// 43..128 characters. Rejecting out-of-range values at /authorize gives the
// client a real error instead of a code that silently fails to exchange
// later. It runs even when the PKCE store isn't wired so client-side bugs
// surface either way.
func validateResponseType(q url.Values, raw string, rt responseTypes, valid bool) (code, description string) {
	if !valid {
		return "unsupported_response_type", "Unsupported response type: " + raw
	}
	if challenge := q.Get("code_challenge"); challenge != "" {
		if n := len(challenge); n < 43 || n > 128 {
			return "invalid_request", fmt.Sprintf("code_challenge must be 43..128 characters (RFC 7636 section 4.1), got %d", n)
		}
	}
	if !rt.token && !rt.idToken {
		return "", ""
	}
	if q.Get("client_id") == "" {
		return "invalid_request", "Missing required parameter: client_id"
	}
	if rt.idToken && q.Get("nonce") == "" {
		return "invalid_request", "nonce is required when response_type includes id_token"
	}
	return "", ""
}

// mintTokens adds the access_token / id_token parameters for the requested
// response types to params. It delivers a server_error and returns false when
// minting fails.
func (h *AuthorizeHandler) mintTokens(w http.ResponseWriter, r *http.Request, u *url.URL, mode string, q url.Values, rt responseTypes, issuedCode, state string, who session.Login, mfa bool, params url.Values) bool {
	fail := func(desc string) bool {
		deliver(w, u, mode, errorParams("server_error", desc, state))
		return false
	}
	if h.Token == nil {
		return fail("token minting is not configured")
	}
	clientID := q.Get("client_id")
	cfg := h.Token.Keys.Cfg()

	var access string
	if rt.token {
		var err error
		access, err = h.accessToken(r, q, who, clientID)
		if err != nil {
			return fail(err.Error())
		}
		params.Set("access_token", access)
		params.Set("token_type", "Bearer")
		params.Set("expires_in", strconv.FormatInt(int64(cfg.AccessTokenTTL.Seconds()), 10))
		if scope := q.Get("scope"); scope != "" {
			params.Set("scope", scope)
		}
	}
	if rt.idToken {
		idExtra := loginProfile(who.Subject, who.Email(), h.Token.storedBySubject(who.Subject, who.Stored))
		idExtra["azp"] = clientID
		h.Token.orgFor(q.Get("organization")).addClaims(idExtra)
		idExtra["nonce"] = q.Get("nonce")
		idExtra["auth_time"] = who.AuthTime.Unix()
		if mfa {
			addMFAClaims(idExtra)
		}
		if access != "" {
			idExtra["at_hash"] = tokenHash(access)
		}
		if issuedCode != "" {
			idExtra["c_hash"] = tokenHash(issuedCode)
		}
		// Asking for an id_token here asks for openid.
		id, err := h.Token.mintID(r, who.Subject, clientID, q.Get("scope")+" openid", who.Gen, idExtra)
		if err != nil {
			return fail(err.Error())
		}
		params.Set("id_token", id)
	} else {
		// Token-only clients read the profile from /userinfo.
		h.Token.rememberProfile(who.Subject, who.Gen, loginProfile(who.Subject, who.Email(), h.Token.storedBySubject(who.Subject, who.Stored)))
	}
	return true
}

// accessToken mints the access token for a response type that includes token.
func (h *AuthorizeHandler) accessToken(r *http.Request, q url.Values, who session.Login, clientID string) (string, error) {
	aud := h.Token.resolveAudience(q.Get("audience"))
	params := make(map[string]any, len(q))
	for k := range q {
		params[k] = q.Get(k)
	}
	stored := h.Token.storedBySubject(who.Subject, who.Stored)
	user := claimUser(who.Subject, loginProfile(who.Subject, who.Email(), stored))
	base := map[string]any{"azp": clientID}
	h.Token.orgFor(q.Get("organization")).addClaims(base)
	return h.Token.mintAccess(jwks.MintOpts{
		Issuer:   h.Token.Keys.IssuerFor(r),
		Subject:  who.Subject,
		Audience: []string{aud},
		Scope:    q.Get("scope"),
		TTL:      h.Token.Keys.Cfg().AccessTokenTTL,
		Extra:    h.Token.augmentExtraFor(storedID(stored), user, base, aud, params),
	}, clientID, who.Gen)
}

// recordCode stores the per-code authorization state for /oauth/token: the
// nonce, the resolved subject, its email and auth_time and, when sent, the
// validated PKCE challenge. Only meaningful for the "code" response type.
func (h *AuthorizeHandler) recordCode(q url.Values, issuedCode string, who session.Login, mfa bool) {
	if h.PKCE == nil || issuedCode == "" {
		return
	}
	org := h.Token.orgFor(q.Get("organization"))
	entry := pkce.Entry{
		ClientID:  q.Get("client_id"),
		Redirect:  q.Get("redirect_uri"),
		Nonce:     q.Get("nonce"),
		LoginHint: who.Subject,
		Email:     who.Email(),
		AuthTime:  who.AuthTime,
		Audience:  strings.TrimSpace(q.Get("audience")),
		Scope:     q.Get("scope"),
		OrgID:     org.ID,
		OrgName:   org.Name,
		Gen:       who.Gen,
		Stored:    who.Stored,
		MFA:       mfa,
	}
	if challenge := q.Get("code_challenge"); challenge != "" {
		entry.Challenge = challenge
		entry.Method = pkce.Method(q.Get("code_challenge_method"))
		if entry.Method == "" {
			entry.Method = pkce.MethodPlain // RFC 7636 default when method omitted.
		}
	}
	h.PKCE.Put(issuedCode, entry)
}

// errorParams builds the OAuth error response parameters, leaving out the
// description and state when empty.
func errorParams(code, description, state string) url.Values {
	p := url.Values{"error": {code}}
	if description != "" {
		p.Set("error_description", description)
	}
	if state != "" {
		p.Set("state", state)
	}
	return p
}

// isRedirectAllowed shares the opt-in allow-list logic with
// LogoutHandler.isAllowed via isSafeRedirect: empty allow-list = no
// enforcement (the documented test-friendly default — clients can
// register any callback); populated = full Auth0-style allow-list
// with the scheme + backslash + multiple-slash + leading-whitespace
// bypass guards.
func (h *AuthorizeHandler) isRedirectAllowed(raw string) bool {
	if len(h.AllowedRedirectURIs) == 0 {
		return true
	}
	return isSafeRedirect(raw, h.AllowedRedirectURIs)
}
