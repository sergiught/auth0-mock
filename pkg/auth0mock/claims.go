package auth0mock

import (
	"context"
	"net/http"
	"net/url"
)

// ClaimsClient owns the /admin0/claims surface. Get, Set and Clear manage
// the custom JWT claims merged into every minted access token; ID tokens
// never carry these. Use IDToken for claims in every ID token, and SetUser,
// GetUser, DeleteUser and ListUsers for one user's claims in either token.
// Reach it via Client.Claims.
//
// For test isolation, call Client.Reset from t.Cleanup.
type ClaimsClient struct {
	c *Client

	// IDToken is the typed entry point for /admin0/claims/id-token, the
	// claims of every ID token.
	IDToken *IDTokenClaimsClient

	// Mappings is the typed entry point for /admin0/claims/mappings —
	// the request-parameter → claim-name map /oauth/token projects into
	// minted tokens, per request, with precedence over the global claim
	// map and a user's access token claims. Mappings are a separate store:
	// Clear (or DELETE /admin0/claims) leaves them in place; Client.Reset
	// wipes both.
	Mappings *ClaimMappingsClient
}

// Get returns the current custom-claim map. An empty map (not nil) is
// returned when no claims are registered, matching the server's
// render.JSON behaviour on an empty store.
func (cl *ClaimsClient) Get(ctx context.Context) (map[string]any, error) {
	var resp map[string]any
	if err := cl.c.do(ctx, http.MethodGet, "/admin0/claims", nil, &resp); err != nil {
		return nil, err
	}
	if resp == nil {
		resp = map[string]any{}
	}
	return resp, nil
}

// Set replaces the entire claim map. Pass an empty map to clear
// without using Clear (semantically identical, one fewer round-trip
// if you already have the map).
func (cl *ClaimsClient) Set(ctx context.Context, claims map[string]any) error {
	if claims == nil {
		claims = map[string]any{}
	}
	return cl.c.do(ctx, http.MethodPut, "/admin0/claims", claims, nil)
}

// Clear removes the claims of every access token. ID token claims, user
// claims and mappings stay. Idempotent.
func (cl *ClaimsClient) Clear(ctx context.Context) error {
	return cl.c.do(ctx, http.MethodDelete, "/admin0/claims", nil, nil)
}

// IDTokenClaimsClient owns /admin0/claims/id-token, the custom claims of
// every ID token. /userinfo returns them too. Reach it via
// Client.Claims.IDToken.
type IDTokenClaimsClient struct {
	c *Client
}

// Get returns the claims of every ID token, as an empty map (not nil) when
// there are none.
func (cl *IDTokenClaimsClient) Get(ctx context.Context) (map[string]any, error) {
	var resp map[string]any
	if err := cl.c.do(ctx, http.MethodGet, "/admin0/claims/id-token", nil, &resp); err != nil {
		return nil, err
	}
	if resp == nil {
		resp = map[string]any{}
	}
	return resp, nil
}

// Set replaces the claims of every ID token. A claim replaces the mock's own
// claim of the same name, also nonce, aud, sub or exp.
func (cl *IDTokenClaimsClient) Set(ctx context.Context, claims map[string]any) error {
	if claims == nil {
		claims = map[string]any{}
	}
	return cl.c.do(ctx, http.MethodPut, "/admin0/claims/id-token", claims, nil)
}

// Clear removes the claims of every ID token. Idempotent.
func (cl *IDTokenClaimsClient) Clear(ctx context.Context) error {
	return cl.c.do(ctx, http.MethodDelete, "/admin0/claims/id-token", nil, nil)
}

// UserClaims are the claims of one user. User is filled in by the server on
// responses and ignored on requests.
type UserClaims struct {
	User        string         `json:"user,omitempty"`
	IDToken     map[string]any `json:"id_token,omitempty"`
	AccessToken map[string]any `json:"access_token,omitempty"`
}

func claimsUserPath(user string) string {
	return "/admin0/claims/users/" + url.PathEscape(user)
}

// SetUser replaces the claims of user: the user ID (sub), or the email or
// phone_number the mock gives that user.
func (cl *ClaimsClient) SetUser(ctx context.Context, user string, u UserClaims) error {
	u.User = ""
	return cl.c.do(ctx, http.MethodPut, claimsUserPath(user), u, nil)
}

// GetUser returns the claims stored for user, or an *APIError with status
// 404 when none are.
func (cl *ClaimsClient) GetUser(ctx context.Context, user string) (UserClaims, error) {
	var out UserClaims
	if err := cl.c.do(ctx, http.MethodGet, claimsUserPath(user), nil, &out); err != nil {
		return UserClaims{}, err
	}
	return out, nil
}

// DeleteUser removes the claims of user, or returns an *APIError with status
// 404 when none are stored.
func (cl *ClaimsClient) DeleteUser(ctx context.Context, user string) error {
	return cl.c.do(ctx, http.MethodDelete, claimsUserPath(user), nil, nil)
}

// ListUsers returns every user's claims, sorted by user.
func (cl *ClaimsClient) ListUsers(ctx context.Context) ([]UserClaims, error) {
	var out []UserClaims
	if err := cl.c.do(ctx, http.MethodGet, "/admin0/claims/users", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
