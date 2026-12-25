package authapi

import (
	"maps"
	"slices"
	"strings"
)

// profileClaimScopes is the scope that gives each profile claim in strict mode.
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
		return "openid profile email address phone"
	}
	return scope
}
