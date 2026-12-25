package authapi

import (
	"maps"
	"net/http"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/jwks"
)

// tokenFields are the ID token claims about the token itself, which /userinfo
// leaves out.
var tokenFields = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp", "auth_time", "acr", "amr", "at_hash", "c_hash", "sid"}

// claimUser names the user with this subject and id_token profile, to find
// the claims set for them.
func claimUser(subject string, profile map[string]any) claims.User {
	u := claims.User{Subject: subject}
	for _, k := range []string{"email", "phone_number"} {
		if login, ok := profile[k].(string); ok {
			u.Logins = append(u.Logins, login)
		}
	}
	return u
}

// mintID mints subject's id_token for clientID and remembers the profile in
// extra for /userinfo. The claims a test set win over extra in the token
// only: extra and the remembered profile keep the mock's own values. In strict
// mode the token holds only the profile claims scope gives, besides the set
// ones, and without openid there is no token: mintID returns "".
func (h *TokenHandler) mintID(r *http.Request, subject, clientID, scope string, gen uint64, extra map[string]any) (string, error) {
	if h.Strict && !hasScope(scope, "openid") {
		h.rememberProfile(subject, gen, extra)
		return "", nil
	}
	out := maps.Clone(extra)
	if h.Strict {
		out = scopedClaims(extra, scope)
	}
	if h.Claims != nil {
		h.Claims.MergeIDToken(out, claimUser(subject, extra))
	}
	id, err := h.Keys.Mint(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  subject,
		Audience: []string{clientID},
		TTL:      h.Keys.Cfg().IDTokenTTL,
		Extra:    out,
	})
	if err != nil {
		return "", err
	}
	h.rememberProfile(subject, gen, extra)
	return id, nil
}

// addIDTokenClaims writes the id_token claims a test set for subject into the
// /userinfo answer out, without tokenFields.
func (h *UserInfoHandler) addIDTokenClaims(out map[string]any, subject string) {
	if h.Claims == nil {
		return
	}
	var profile map[string]any
	if h.Sessions != nil {
		profile, _ = h.Sessions.Profile(subject)
	}
	set := map[string]any{}
	h.Claims.MergeIDToken(set, claimUser(subject, profile))
	for _, k := range tokenFields {
		delete(set, k)
	}
	maps.Copy(out, set)
}
