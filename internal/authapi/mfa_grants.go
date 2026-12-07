package authapi

import (
	"maps"
	"net/http"
	"slices"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mfa"
	"github.com/sergiught/auth0-mock/internal/session"
)

// mfaRejection is the 4xx a request with a wrong or missing MFA code gets
// once its mfa_token has been found valid.
type mfaRejection struct {
	status int
	code   string
	desc   string
}

// activeAuthenticator reports whether cfg has an active authenticator accepted
// by match.
func activeAuthenticator(cfg mfa.UserConfig, match func(mfa.AuthenticatorConfig) bool) bool {
	return slices.ContainsFunc(cfg.Authenticators, func(a mfa.AuthenticatorConfig) bool {
		return a.Active != nil && *a.Active && match(a)
	})
}

// respondMFAOTP handles grant_type=http://auth0.com/oauth/grant-type/mfa-otp.
// Trades a previously-issued mfa_token + TOTP/HOTP code for an access_token.
func (h *TokenHandler) respondMFAOTP(w http.ResponseWriter, r *http.Request, req *tokenRequest) {
	var key, pendingID string
	ctx, ok := h.redeemMFAToken(w, req, func(c mfa.Context) *mfaRejection {
		if req.OTP != mfa.AcceptedOTP {
			return &mfaRejection{http.StatusForbidden, "invalid_grant", "Wrong otp"}
		}
		k, cfg, ok := h.MFA.Lookup(c)
		if !ok {
			return nil
		}
		isOTP := func(a mfa.AuthenticatorConfig) bool { return a.Type == mfa.TypeOTP }
		if activeAuthenticator(cfg, isOTP) {
			return nil
		}
		// No otp is active here, so every otp found is pending; confirm the last.
		for i := len(cfg.Authenticators) - 1; i >= 0; i-- {
			if isOTP(cfg.Authenticators[i]) {
				key, pendingID = k, cfg.Authenticators[i].ID
				return nil
			}
		}
		return &mfaRejection{http.StatusForbidden, "invalid_grant", "User does not have an active otp authenticator"}
	})
	if !ok {
		return
	}
	if pendingID != "" {
		h.MFA.Activate(key, pendingID)
	}
	h.mintFromMFA(w, r, ctx, "mfa-otp", req.Params)
}

// respondMFAOOB handles grant_type=http://auth0.com/oauth/grant-type/mfa-oob
// (out-of-band challenge — push notification or SMS confirmation).
func (h *TokenHandler) respondMFAOOB(w http.ResponseWriter, r *http.Request, req *tokenRequest) {
	var key, pendingID string
	ctx, ok := h.redeemMFAToken(w, req, func(c mfa.Context) *mfaRejection {
		if req.OOBCode == "" {
			return &mfaRejection{http.StatusBadRequest, "invalid_request", "missing oob_code"}
		}
		// Binding_code is required when the user is asked to type a number they
		// see on a second device (e.g. SMS code); push needs none in strict mode.
		bindingRequired := true
		var pendingKey, pending string
		if k, cfg, ok := h.MFA.Lookup(c); ok {
			invalid := &mfaRejection{http.StatusForbidden, "invalid_grant", "Invalid oob_code"}
			issued, found := h.MFA.OOB(req.OOBCode)
			if !found || issued.MFAToken != req.MFAToken {
				return invalid
			}
			idx := slices.IndexFunc(cfg.Authenticators, func(a mfa.AuthenticatorConfig) bool {
				return a.ID == issued.AuthenticatorID && a.Type == mfa.TypeOOB
			})
			if idx < 0 {
				return invalid
			}
			bindingRequired = cfg.Authenticators[idx].OOBChannel != mfa.ChannelPush
			if a := cfg.Authenticators[idx]; a.Active == nil || !*a.Active {
				pendingKey, pending = k, a.ID
			}
		}
		if bindingRequired && req.BindingCode != mfa.AcceptedBindingCode {
			return &mfaRejection{http.StatusForbidden, "invalid_grant", "Wrong binding code"}
		}
		key, pendingID = pendingKey, pending
		return nil
	})
	if !ok {
		return
	}
	if pendingID != "" {
		h.MFA.Activate(key, pendingID)
	}
	h.mintFromMFA(w, r, ctx, "mfa-oob", req.Params)
}

// respondMFARecoveryCode handles
// grant_type=http://auth0.com/oauth/grant-type/mfa-recovery-code.
func (h *TokenHandler) respondMFARecoveryCode(w http.ResponseWriter, r *http.Request, req *tokenRequest) {
	ctx, ok := h.redeemMFAToken(w, req, func(c mfa.Context) *mfaRejection {
		if req.RecoveryCode != mfa.AcceptedRecoveryCode {
			return &mfaRejection{http.StatusForbidden, "invalid_grant", "Wrong recovery code"}
		}
		if _, cfg, ok := h.MFA.Lookup(c); ok && !activeAuthenticator(cfg, func(a mfa.AuthenticatorConfig) bool {
			return a.Type == mfa.TypeRecoveryCode
		}) {
			return &mfaRejection{http.StatusForbidden, "invalid_grant", "User does not have an active recovery code"}
		}
		return nil
	})
	if !ok {
		return
	}
	h.mintFromMFA(w, r, ctx, "mfa-recovery-code", req.Params)
}

// peekMFAToken looks up an mfa_token without consuming it and answers an
// unknown one with status and code. A stored user who is refused (blocked,
// deleted) is refused here too, before the caller changes any MFA state, so
// the challenge stays usable. On failure it writes the response and returns
// ok=false. Every MFA endpoint starts here.
func (h *TokenHandler) peekMFAToken(w http.ResponseWriter, m *mfa.Store, token string, status int, code string) (mfa.Context, bool) {
	ctx, ok := m.Peek(token)
	if !ok {
		httperr.WriteAuth(w, status, code, "Malformed or expired mfa_token")
		return mfa.Context{}, false
	}
	if h.refuseRetained(w, ctx.Subject, ctx.Gen, ctx.OrgID, errWrongCredentials) {
		return mfa.Context{}, false
	}
	return ctx, true
}

// redeemMFAToken validates an mfa_token, runs check against its context and,
// when check accepts (returns nil), consumes the token. A rejected request
// only peeks at the token, so it can be retried, and gets the rejection as
// its response once the token is known valid. Consume is atomic, so of
// several concurrent correct submissions only one wins; the others get the
// same error as a reused token. On failure, writes the 4xx response and
// returns ok=false.
func (h *TokenHandler) redeemMFAToken(w http.ResponseWriter, req *tokenRequest, check func(mfa.Context) *mfaRejection) (mfa.Context, bool) {
	if h.MFA == nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "mfa not configured on this server")
		return mfa.Context{}, false
	}
	token := req.MFAToken
	if token == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "missing mfa_token")
		return mfa.Context{}, false
	}
	ctx, ok := h.peekMFAToken(w, h.MFA, token, http.StatusForbidden, "invalid_grant")
	if !ok {
		return mfa.Context{}, false
	}
	if !h.boundClientOK(ctx.ClientID, req) {
		writeUnauthorizedClient(w)
		return mfa.Context{}, false
	}
	if reject := check(ctx); reject != nil {
		httperr.WriteAuth(w, reject.status, reject.code, reject.desc)
		return mfa.Context{}, false
	}
	ctx, ok = h.MFA.Consume(token)
	if !ok {
		httperr.WriteAuth(w, http.StatusForbidden, "invalid_grant", "Malformed or expired mfa_token")
		return mfa.Context{}, false
	}
	return ctx, true
}

// mintFromMFA issues the access_token + id_token + refresh_token after a
// successful MFA step-up. The gty claim reflects the specific MFA grant
// (mfa-otp / mfa-oob / mfa-recovery-code) so downstream services can tell
// MFA-stepped-up tokens apart from regular ones.
func (h *TokenHandler) mintFromMFA(w http.ResponseWriter, r *http.Request, ctx mfa.Context, gty string, params map[string]any) {
	// Every caller got ctx from peekMFAToken, which refused a user who is
	// blocked or gone, so only the recheck in writeTokens is left.
	org := organization{ID: ctx.OrgID, Name: ctx.OrgName}
	extra := org.claims(map[string]any{"gty": gty, "azp": ctx.ClientID})
	if ctx.Realm != "" {
		extra["connection"] = ctx.Realm
	}
	access, err := h.mintAccess(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  ctx.Subject,
		Audience: []string{ctx.Audience},
		Scope:    ctx.Scope,
		TTL:      h.Keys.Cfg().AccessTokenTTL,
		Extra:    h.augmentExtraFor(storedID(h.storedBySubject(ctx.Subject, ctx.Stored)), extra, ctx.Audience, params),
	}, ctx.ClientID, ctx.Gen)
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	authTime := h.Keys.Cfg().Now()
	var idExtra map[string]any
	if ctx.Profile != nil {
		idExtra = maps.Clone(ctx.Profile)
		idExtra["azp"] = ctx.ClientID
		idExtra["auth_time"] = authTime.Unix()
	} else {
		idExtra = withStoredProfile(fillProfile(map[string]any{
			"email":          ctx.Subject,
			"email_verified": true,
			"name":           ctx.Subject,
			"azp":            ctx.ClientID,
			"auth_time":      authTime.Unix(),
		}, ctx.Subject), h.storedBySubject(ctx.Subject, ctx.Stored))
	}
	if ctx.Realm != "" {
		idExtra["connection"] = ctx.Realm
	}
	org.addClaims(idExtra)
	id, err := h.Keys.Mint(jwks.MintOpts{
		Issuer:   h.Keys.IssuerFor(r),
		Subject:  ctx.Subject,
		Audience: []string{ctx.ClientID},
		TTL:      h.Keys.Cfg().IDTokenTTL,
		Extra:    idExtra,
	})
	if err != nil {
		httperr.WriteAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	h.rememberProfile(ctx.Subject, ctx.Gen, idExtra)
	rt := h.offlineRefreshToken(session.Grant{Subject: ctx.Subject, ClientID: ctx.ClientID, Audience: ctx.Audience, Scope: ctx.Scope, Realm: ctx.Realm, Stored: ctx.Stored, OrgID: ctx.OrgID, OrgName: ctx.OrgName, AuthTime: authTime, Gen: ctx.Gen}, idExtra)
	if h.writeTokens(w, r, ctx.Subject, ctx.Gen, errWrongCredentials, tokenResponse{
		AccessToken:  access,
		IDToken:      id,
		RefreshToken: rt,
		TokenType:    "Bearer",
		ExpiresIn:    int64(h.Keys.Cfg().AccessTokenTTL.Seconds()),
		Scope:        ctx.Scope,
	}) {
		h.recordStoredLogin(r, ctx.Subject, ctx.Stored, ctx.Gen)
	}
}
