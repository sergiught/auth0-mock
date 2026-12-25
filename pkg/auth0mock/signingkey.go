package auth0mock

import (
	"context"
	"net/http"
)

// SigningKeyClient is the typed entry point for
// /admin0/signing-key/rotate, which rotates the key the mock signs tokens
// with. Reach it via Client.SigningKey.
//
// A namespaced client rotates only its namespace's key. Client.Reset
// restores the first key.
type SigningKeyClient struct{ c *Client }

// Rotate makes a new key sign tokens and returns its kid. The earlier
// keys stay in the JWKS, so tokens signed with them are still accepted.
func (s *SigningKeyClient) Rotate(ctx context.Context) (string, error) {
	return s.rotate(ctx, nil)
}

// RotateAndRevoke makes a new key sign tokens, removes every earlier key
// from the JWKS and returns the new kid. Tokens signed with an earlier key
// are refused.
func (s *SigningKeyClient) RotateAndRevoke(ctx context.Context) (string, error) {
	return s.rotate(ctx, map[string]bool{"revokePrevious": true})
}

func (s *SigningKeyClient) rotate(ctx context.Context, body any) (string, error) {
	var out struct {
		Kid string `json:"kid"`
	}
	if err := s.c.do(ctx, http.MethodPost, "/admin0/signing-key/rotate", body, &out); err != nil {
		return "", err
	}
	return out.Kid, nil
}
