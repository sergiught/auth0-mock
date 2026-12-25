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
// requested. In strict mode it leaves out the standard scopes the login was not
// granted. API scopes stay, as the refresh may name another audience.
func (h *TokenHandler) refreshScope(requested, granted string) string {
	if requested == "" {
		return granted
	}
	if !h.Strict {
		return requested
	}
	return strings.Join(slices.DeleteFunc(strings.Fields(requested), func(s string) bool {
		return hasScope(standardScopes, s) && !hasScope(granted, s)
	}), " ")
}
