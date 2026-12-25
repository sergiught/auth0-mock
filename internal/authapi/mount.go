// Package authapi mounts hand-coded Auth0 Authentication API endpoints onto
// chi. Unlike the Mgmt API, these endpoints are functional — they mint
// real RS256 JWTs and respond with valid OIDC discovery / JWKS payloads.
package authapi

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/sergiught/auth0-mock/internal/authorizeerr"
	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/permissions"
	"github.com/sergiught/auth0-mock/internal/pkce"
	"github.com/sergiught/auth0-mock/internal/session"
)

// Deps is the parameter object for Mount.
type Deps struct {
	Router          chi.Router
	Keys            *jwks.KeySet
	Issuer          string
	DefaultAudience string
	// ManagementScopes is every scope the Management API spec lists. A
	// client_credentials token for the Management API audience gets all of
	// them when no narrower scope is requested or registered.
	ManagementScopes []string
	Log              zerolog.Logger
	Claims           *claims.Store
	ClaimMappings    *claims.MappingStore
	Permissions      *permissions.Store
	// PKCE holds what each authorization code stands for. Mount creates one
	// when it is nil.
	PKCE *pkce.Store
	MFA  *mfa.Store
	// Sessions may be nil (no remembered profiles). With
	// TokenEndpointStrict, Mount creates one when it is nil.
	Sessions *session.Store
	// Mgmt may be nil (store off). It is the namespace's Management API
	// store, whose users the logins use.
	Mgmt *mgmtstore.Store
	// UserGeneration may be nil (see TokenHandler.UserGeneration).
	UserGeneration               func(subject string) (uint64, bool)
	LogoutAllowedURLs            []string
	AuthorizeAllowedRedirectURIs []string
	// AuthorizeErrors may be nil (no /authorize failure rules).
	AuthorizeErrors *authorizeerr.Store
	// TokenEndpointStrict turns on the authorization-code checks at
	// /oauth/token, drops refresh_token without offline_access, rotates
	// refresh tokens, makes /oauth/revoke end the chain, and makes the ID token
	// and /userinfo follow the scope (see TokenHandler.Strict).
	TokenEndpointStrict bool

	// LoginPage sends logged-out /authorize requests to /u/login, /u/signup or
	// /u/social, and mounts the password reset pages.
	// Like TokenEndpointStrict it makes Mount create Sessions when nil.
	LoginPage bool

	// SessionTTL ends a login session that long after its login, and
	// RefreshTokenTTL a refresh token and the ones refreshed from it that long
	// after the first was issued. Zero means never. Like TokenEndpointStrict
	// they make Mount create Sessions when nil.
	SessionTTL, RefreshTokenTTL time.Duration
}

// Mount registers all Auth API endpoints on d.Router.
func Mount(d Deps) {
	if (d.TokenEndpointStrict || d.LoginPage || d.SessionTTL > 0 || d.RefreshTokenTTL > 0) && d.Sessions == nil {
		// Strict refresh tokens are only valid once stored, so strict mode
		// needs a session store to issue usable ones.
		d.Sessions = session.NewStore()
	}
	if d.LoginPage && d.MFA == nil {
		// A step-up on the login page needs the MFA pages' settings.
		d.MFA = mfa.NewStore(mfa.WithNow(func() time.Time { return d.Keys.Cfg().Now() }))
	}
	if d.PKCE == nil {
		// A code must keep its login for the exchange: who, and whether MFA was
		// passed.
		d.PKCE = pkce.NewStore(pkce.WithNow(func() time.Time { return d.Keys.Cfg().Now() }))
	}
	// Device entries live in the shared store when there is one; otherwise in a
	// store only the device endpoints see.
	devices := d.Sessions
	if devices == nil {
		devices = session.NewStore()
	}
	if d.Mgmt != nil {
		// Given the store, Mount alone gives full deletion semantics: the
		// generation guard, and forgetting what a deleted user left behind.
		if d.UserGeneration == nil {
			d.UserGeneration = d.Mgmt.UserGeneration
		}
		d.Mgmt.OnUserDelete(devices.ForgetSubject)
		d.Mgmt.OnUserDelete(d.PKCE.ForgetSubject)
		if d.MFA != nil {
			d.Mgmt.OnUserDelete(d.MFA.ForgetSubject)
		}
	}
	tok := &TokenHandler{
		Keys:             d.Keys,
		Issuer:           d.Issuer,
		DefaultAudience:  d.DefaultAudience,
		ManagementScopes: d.ManagementScopes,
		Log:              d.Log,
		Claims:           d.Claims,
		ClaimMappings:    d.ClaimMappings,
		Permissions:      d.Permissions,
		PKCE:             d.PKCE,
		MFA:              d.MFA,
		Sessions:         d.Sessions,
		Mgmt:             d.Mgmt,
		UserGeneration:   d.UserGeneration,
		Devices:          devices,
		Strict:           d.TokenEndpointStrict,
		RefreshTokenTTL:  d.RefreshTokenTTL,
	}
	d.Router.Method(http.MethodPost, "/oauth/token", tok)
	d.Router.Method(http.MethodPost, "/oauth/device/code", &DeviceCodeHandler{Token: tok, Devices: devices, LoginPage: d.LoginPage})
	d.Router.Method(http.MethodPost, "/mfa/challenge", &MFAChallengeHandler{MFA: d.MFA, Token: tok})
	d.Router.Method(http.MethodPost, "/mfa/associate", &MFAAssociateHandler{MFA: d.MFA, Token: tok})
	authenticators := &MFAAuthenticatorsHandler{MFA: d.MFA, Keys: d.Keys, Token: tok}
	d.Router.Get("/mfa/authenticators", authenticators.List)
	d.Router.Delete("/mfa/authenticators/{id}", authenticators.Delete)
	authorizeHandler := &AuthorizeHandler{
		PKCE:                d.PKCE,
		AllowedRedirectURIs: d.AuthorizeAllowedRedirectURIs,
		Errors:              d.AuthorizeErrors,
		Token:               tok,
		Sessions:            d.Sessions,
		LoginPage:           d.LoginPage,
		SessionTTL:          d.SessionTTL,
	}
	d.Router.Method(http.MethodGet, "/authorize", authorizeHandler)
	if d.LoginPage {
		loginPage := &LoginPageHandler{Authorize: authorizeHandler}
		d.Router.Method(http.MethodGet, "/u/login", loginPage)
		d.Router.Method(http.MethodPost, "/u/login", loginPage)
		signupPage := &SignupPageHandler{Login: loginPage}
		d.Router.Method(http.MethodGet, "/u/signup", signupPage)
		d.Router.Method(http.MethodPost, "/u/signup", signupPage)
		socialPage := &SocialPageHandler{Login: loginPage}
		d.Router.Method(http.MethodGet, "/u/social", socialPage)
		d.Router.Method(http.MethodPost, "/u/social", socialPage)
		resetRequest := &ResetRequestHandler{Login: loginPage}
		d.Router.Method(http.MethodGet, "/u/reset-password/request", resetRequest)
		d.Router.Method(http.MethodPost, "/u/reset-password/request", resetRequest)
		resetVerify := &ResetVerifyHandler{Login: loginPage}
		d.Router.Method(http.MethodGet, "/"+resetVerifyPath, resetVerify)
		d.Router.Method(http.MethodPost, "/"+resetVerifyPath, resetVerify)
		activate := &ActivateHandler{Authorize: authorizeHandler, Devices: devices}
		mfaPages := &LoginMFAHandler{Authorize: authorizeHandler, Activate: activate}
		for _, name := range loginMFAPages {
			d.Router.Method(http.MethodGet, "/u/"+name, mfaPages.page(name))
			d.Router.Method(http.MethodPost, "/u/"+name, mfaPages.page(name))
		}
		d.Router.Method(http.MethodGet, "/activate", activate)
		d.Router.Method(http.MethodPost, "/activate", activate)
	}
	userInfo := &UserInfoHandler{Keys: d.Keys, Sessions: d.Sessions, Claims: d.Claims, UserGeneration: d.UserGeneration, Strict: d.TokenEndpointStrict}
	d.Router.Method(http.MethodGet, "/userinfo", userInfo)
	d.Router.Method(http.MethodPost, "/userinfo", userInfo)
	d.Router.Method(http.MethodGet, "/.well-known/openid-configuration", NewDiscoveryHandler(d.Issuer, d.TokenEndpointStrict))
	d.Router.Method(http.MethodGet, "/v2/logout", &LogoutHandler{AllowedReturnURLs: d.LogoutAllowedURLs, Sessions: d.Sessions})
	oidcLogout := &OIDCLogoutHandler{Keys: d.Keys, AllowedReturnURLs: d.LogoutAllowedURLs, Sessions: d.Sessions}
	d.Router.Method(http.MethodGet, "/oidc/logout", oidcLogout)
	d.Router.Method(http.MethodPost, "/oidc/logout", oidcLogout)
	d.Router.Method(http.MethodPost, "/oauth/revoke", &RevokeHandler{Strict: d.TokenEndpointStrict, Sessions: d.Sessions})
	d.Router.Method(http.MethodPost, "/dbconnections/signup", &DBConnectionsSignupHandler{Mgmt: d.Mgmt})
	d.Router.Method(http.MethodPost, "/dbconnections/change_password", &DBConnectionsChangePasswordHandler{})
	d.Router.Method(http.MethodPost, "/passwordless/start", &PasswordlessStartHandler{})
	d.Router.Method(http.MethodPost, "/passwordless/verify", &PasswordlessVerifyHandler{Token: tok})
}
