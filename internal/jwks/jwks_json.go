package jwks

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

// JWKSJSON returns the JWKS document for /.well-known/jwks.json. A document is
// never changed after it is built (a rotation builds a new one), so callers must
// treat the result as read-only.
func (k *KeySet) JWKSJSON() []byte { return k.current().jwksJSON }

// buildJWKSJSON marshals the JWKS document for keys, in their order.
func buildJWKSJSON(keys []signingKey) []byte {
	doc := jwks{Keys: make([]jwk, 0, len(keys))}
	for _, key := range keys {
		doc.Keys = append(doc.Keys, publicJWK(key))
	}
	out, _ := json.Marshal(doc)
	return out
}

func publicJWK(key signingKey) jwk {
	pub := &key.priv.PublicKey
	// RSA public exponents are tiny positive ints (typically 65537) — Go's
	// crypto/rsa generates only odd primes with E in {3, 17, 65537}, so the
	// int → uint32 conversion is always safe; the explicit clamp is
	// defence-in-depth.
	e := pub.E
	if e < 0 || e > 0xFFFFFFFF {
		e = 65537
	}
	eBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(eBytes, uint32(e)) //nolint:gosec // G115: e is clamped to [0, 0xFFFFFFFF] on the preceding lines so the conversion is bounded
	// Trim leading zero bytes.
	for len(eBytes) > 1 && eBytes[0] == 0 {
		eBytes = eBytes[1:]
	}
	return jwk{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: key.id,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}
