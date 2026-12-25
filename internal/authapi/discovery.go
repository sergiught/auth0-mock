package authapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/sergiught/auth0-mock/internal/jwks"
)

// DiscoveryHandler serves the OIDC discovery document. The document depends
// only on the issuer (fixed at Mount time), so it is marshaled once in
// NewDiscoveryHandler and every request just writes the cached bytes —
// mirroring jwks.KeySet's precomputed JWKSJSON.
//
// In auto mode (issuer == jwks.AutoIssuer) the document is built per request
// from the address the request was sent to.
type DiscoveryHandler struct {
	issuer string
	doc    []byte // Nil in auto mode.
	auto   bool
	strict bool
}

// NewDiscoveryHandler builds the OIDC discovery document for issuer once. In
// strict mode it also lists the phone scope, which the phone claims then need.
func NewDiscoveryHandler(issuer string, strict bool) *DiscoveryHandler {
	if issuer == jwks.AutoIssuer {
		return &DiscoveryHandler{issuer: issuer, auto: true, strict: strict}
	}
	return &DiscoveryHandler{issuer: issuer, doc: discoveryDoc(issuer, strict), strict: strict}
}

// discoveryDoc marshals the discovery document for issuer.
func discoveryDoc(issuer string, strict bool) []byte {
	base := strings.TrimSuffix(issuer, "/")
	scopes := []string{"openid", "profile", "email", "offline_access"}
	if strict {
		scopes = append(scopes, "phone")
	}
	doc := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"userinfo_endpoint":                     base + "/userinfo",
		"jwks_uri":                              base + "/.well-known/jwks.json",
		"end_session_endpoint":                  base + "/oidc/logout",
		"revocation_endpoint":                   base + "/oauth/revoke",
		"device_authorization_endpoint":         base + "/oauth/device/code",
		"response_types_supported":              []string{"code", "token", "id_token", "code token", "code id_token", "token id_token", "code token id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      scopes,
		"grant_types_supported": []string{
			"client_credentials", "authorization_code", "refresh_token", "password", "implicit",
			"http://auth0.com/oauth/grant-type/password-realm",
			"http://auth0.com/oauth/grant-type/passwordless/otp",
			"http://auth0.com/oauth/grant-type/mfa-oob",
			"http://auth0.com/oauth/grant-type/mfa-otp",
			"http://auth0.com/oauth/grant-type/mfa-recovery-code",
			grantTokenExchange,
			grantDeviceCode,
		},
		"code_challenge_methods_supported": []string{"S256", "plain"},
		"response_modes_supported":         []string{"query", "fragment", "form_post"},
		"claims_supported":                 []string{"aud", "auth_time", "azp", "email", "email_verified", "exp", "iat", "iss", "name", "nickname", "nonce", "phone_number", "phone_number_verified", "picture", "sub"},
	}
	// Match render.JSON's encoding (HTML-escaped, trailing newline) so the wire
	// output is byte-identical to the previous per-request render. A map of
	// strings and string slices cannot fail to marshal.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(doc)
	return buf.Bytes()
}

func (h *DiscoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	doc := h.doc
	if resolved := jwks.ResolveIssuer(h.issuer, r); h.auto || resolved != h.issuer {
		doc = discoveryDoc(resolved, h.strict)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(doc)
}
