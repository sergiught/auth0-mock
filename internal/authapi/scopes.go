package authapi

import (
	"maps"
	"slices"
	"strings"
)

// standardScopes are the scopes about the user, in the order Auth0 lists them.
const standardScopes = "openid profile email address phone"

// profileClaimScopes is the scope that gives each profile claim in strict mode.
// Its keys are all the profile claims.
var profileClaimScopes = map[string]string{
	"email":                 "email",
	"email_verified":        "email",
	"name":                  "profile",
	"nickname":              "profile",
	"picture":               "profile",
	"updated_at":            "profile",
	"phone_number":          "phone",
	"phone_number_verified": "phone",
}

// hasScope reports whether the space-separated scope holds want.
func hasScope(scope, want string) bool {
	return slices.Contains(strings.Fields(scope), want)
}

// scopedClaims is claims without the profile claims that scope does not give.
// It returns a new map.
func scopedClaims(claims map[string]any, scope string) map[string]any {
	out := maps.Clone(claims)
	for claim, needed := range profileClaimScopes {
		if !hasScope(scope, needed) {
			delete(out, claim)
		}
	}
	return out
}

// passwordScope is the scope a password login is granted. In strict mode no
// scope, or openid alone, gets every standard scope, as at Auth0.
func (h *TokenHandler) passwordScope(scope string) string {
	if fields := strings.Fields(scope); h.Strict && (len(fields) == 0 || slices.Equal(fields, []string{"openid"})) {
		return standardScopes
	}
	return scope
}

// refreshScope is the requested scope of a refresh, or the login's when none is
// requested. In strict mode a refresh adds no scope to the login's. For another
// audience the API scopes are the requested ones only: Auth0 takes them from
// the app's refresh token policies, which the mock does not have.
func (h *TokenHandler) refreshScope(requested, granted string, sameAudience bool) string {
	scope := requested
	if scope == "" {
		scope = granted
	}
	if !h.Strict {
		return scope
	}
	login := strings.Fields(granted)
	return strings.Join(slices.DeleteFunc(strings.Fields(scope), func(s string) bool {
		if !sameAudience && !hasScope(standardScopes+" offline_access", s) {
			return requested == ""
		}
		return !slices.Contains(login, s)
	}), " ")
}
