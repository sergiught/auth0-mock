package jwks

import (
	"fmt"
	"maps"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MintOpts controls a single token mint.
type MintOpts struct {
	// Issuer overrides the configured issuer. Empty means the configured one;
	// it is an error when that is AutoIssuer.
	Issuer   string
	Subject  string
	Audience []string
	Scope    string
	TTL      time.Duration
	Extra    map[string]any // Additional claims (e.g. gty, azp, name).
}

// Mint issues a signed RS256 JWT.
func (k *KeySet) Mint(opts MintOpts) (string, error) {
	iss, err := k.issuer(opts.Issuer)
	if err != nil {
		return "", err
	}
	now := k.cfg.Now()
	claims := jwt.MapClaims{
		"iss": iss,
		"sub": opts.Subject,
		"aud": opts.Audience,
		"iat": now.Unix(),
		"exp": now.Add(opts.TTL).Unix(),
	}
	if opts.Scope != "" {
		claims["scope"] = opts.Scope
	}
	maps.Copy(claims, opts.Extra)
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	// Key and id are taken together, so a rotation cannot split them.
	key := k.current().keys[0]
	tok.Header["kid"] = key.id
	signed, err := tok.SignedString(key.priv)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return signed, nil
}
