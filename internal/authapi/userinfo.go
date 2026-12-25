package authapi

import (
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"

	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/bearer"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/session"
)

// UserInfoHandler returns claims for the authenticated user.
type UserInfoHandler struct {
	Keys *jwks.KeySet
	// Sessions may be nil. When set, the profile remembered for the token's
	// subject is added beneath the token's own claims.
	Sessions *session.Store
	// Claims may be nil. When set, the id_token claims a test set are added
	// last, except those about the token itself.
	Claims *claims.Store
	// UserGeneration may be nil (see TokenHandler.UserGeneration). An opaque
	// access token of a user deleted or created again since is refused.
	UserGeneration func(subject string) (uint64, bool)
	// Strict answers {} for an access token without the openid scope, and adds
	// only the remembered profile claims its scope gives.
	Strict bool
}

// bodyForm parses a form-encoded request body, ignoring the URL query.
// Other content types yield no values.
func bodyForm(r *http.Request) (url.Values, error) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		return nil, nil
	}
	body, err := io.ReadAll(r.Body) // Capped by the global MAX_REQUEST_BODY_BYTES middleware.
	if err != nil {
		return nil, err
	}
	return url.ParseQuery(string(body))
}

// userinfoToken returns the access token from the Authorization header or,
// on POST, from an access_token field in a form-encoded body (RFC 6750 2.2).
// Only the body is parsed, so a bad query string cannot fail the request (GET
// ignores it too). A non-empty problem is the description for a 400
// invalid_request.
func userinfoToken(r *http.Request) (token string, ok bool, problem string) {
	token, ok = bearer.Token(r.Header.Get("Authorization"))
	if r.Method != http.MethodPost {
		return token, ok, ""
	}
	form, err := bodyForm(r)
	if err != nil {
		return "", false, "malformed request body"
	}
	// RFC 6750 3.1: a repeated parameter is invalid_request.
	if len(form["access_token"]) > 1 {
		return "", false, "access_token must be sent only once"
	}
	if formToken := form.Get("access_token"); formToken != "" {
		if ok {
			return "", false, "access token must be sent using only one method"
		}
		return formToken, true, ""
	}
	return token, ok, ""
}

func (h *UserInfoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, ok, problem := userinfoToken(r)
	if problem != "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", problem)
		return
	}
	if !ok {
		httperr.WriteAuth(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	// /userinfo accepts any audience (it's about who the user is, not
	// what API they're authorised to call), so no RequireAudience here.
	// Matches real Auth0's /userinfo behaviour.
	verified, err := h.Keys.Verify(token, jwks.VerifyOpts{Issuer: h.Keys.IssuerFor(r)})
	if err != nil {
		if out, found := h.opaqueClaims(r, token); found {
			render.JSON(w, r, out)
			return
		}
		httperr.WriteAuth(w, http.StatusUnauthorized, "invalid_token", err.Error())
		return
	}
	if h.Strict && !hasScope(verified.Scope, "openid") {
		render.JSON(w, r, map[string]any{})
		return
	}
	out := make(map[string]any, len(verified.Extra)+1)
	out["sub"] = verified.Subject
	// Machine tokens have no user, even when "<client_id>@clients" happens
	// to match a remembered subject.
	machine := verified.Extra["gty"] == "client-credentials"
	if h.Sessions != nil && !machine {
		if profile, ok := h.Sessions.Profile(verified.Subject); ok {
			h.addProfile(out, profile, verified.Scope)
		}
	}
	maps.Copy(out, verified.Extra)
	if !machine {
		h.addIDTokenClaims(out, verified.Subject)
	}
	render.JSON(w, r, out)
}

// opaqueClaims returns the /userinfo answer for an opaque access token, and
// false when the token is not a live one.
func (h *UserInfoHandler) opaqueClaims(r *http.Request, token string) (map[string]any, bool) {
	if h.Sessions == nil {
		return nil, false
	}
	a, found := h.Sessions.Access(token)
	if !found || a.Issuer != h.Keys.IssuerFor(r) || !h.Keys.Cfg().Now().Before(a.ExpiresAt) || !userCurrent(h.UserGeneration, a.Subject, a.Gen) {
		return nil, false
	}
	out := map[string]any{}
	if h.Strict && !hasScope(a.Scope, "openid") {
		return out, true
	}
	if profile, ok := h.Sessions.Profile(a.Subject); ok {
		h.addProfile(out, profile, a.Scope)
	}
	out["sub"] = a.Subject
	h.addIDTokenClaims(out, a.Subject)
	return out, true
}

// addProfile writes the remembered profile into the /userinfo answer out. In
// strict mode only the claims scope gives go in.
func (h *UserInfoHandler) addProfile(out, profile map[string]any, scope string) {
	if h.Strict {
		profile = scopedClaims(profile, scope)
	}
	maps.Copy(out, profile)
}
