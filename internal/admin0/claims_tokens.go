package admin0

import (
	"net/http"
	"sort"

	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/claims"
	"github.com/sergiught/auth0-mock/internal/httperr"
)

// claimsUserBody is the wire shape of one user's claims.
type claimsUserBody struct {
	User string `json:"user"`
	claims.UserClaims
}

func writeClaimsUserNotFound(w http.ResponseWriter, user string) {
	httperr.WriteMgmt(w, http.StatusNotFound, "Not Found", "no claims for user "+user, "unknown_user")
}

// GetIDTokenClaimsHandler returns the claims of every ID token.
type GetIDTokenClaimsHandler struct {
	Store *claims.Store
}

func (h *GetIDTokenClaimsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, h.Store.IDToken())
}

// PutIDTokenClaimsHandler replaces the claims of every ID token with the JSON
// object in the request body.
type PutIDTokenClaimsHandler struct {
	Store *claims.Store
}

func (h *PutIDTokenClaimsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeStrict(r, &body); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.SetIDToken(body)
	w.WriteHeader(http.StatusNoContent)
}

// DeleteIDTokenClaimsHandler clears the claims of every ID token.
type DeleteIDTokenClaimsHandler struct {
	Store *claims.Store
}

func (h *DeleteIDTokenClaimsHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.Store.ClearIDToken()
	w.WriteHeader(http.StatusNoContent)
}

// ListClaimsUsersHandler returns every user's claims, sorted by user.
type ListClaimsUsersHandler struct {
	Store *claims.Store
}

func (h *ListClaimsUsersHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	users := h.Store.Users()
	out := make([]claimsUserBody, 0, len(users))
	for user, c := range users {
		out = append(out, claimsUserBody{User: user, UserClaims: c})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].User < out[j].User })
	render.JSON(w, r, out)
}

// GetClaimsUserHandler returns one user's claims.
type GetClaimsUserHandler struct {
	Store *claims.Store
}

func (h *GetClaimsUserHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, ok := userParam(w, r)
	if !ok {
		return
	}
	c, found := h.Store.GetUser(user)
	if !found {
		writeClaimsUserNotFound(w, user)
		return
	}
	render.JSON(w, r, claimsUserBody{User: user, UserClaims: c})
}

// PutClaimsUserHandler replaces one user's claims.
type PutClaimsUserHandler struct {
	Store *claims.Store
}

func (h *PutClaimsUserHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, ok := userParam(w, r)
	if !ok {
		return
	}
	var body claims.UserClaims
	if err := decodeStrict(r, &body); err != nil {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	h.Store.SetUser(user, body)
	w.WriteHeader(http.StatusNoContent)
}

// DeleteClaimsUserHandler removes one user's claims.
type DeleteClaimsUserHandler struct {
	Store *claims.Store
}

func (h *DeleteClaimsUserHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, ok := userParam(w, r)
	if !ok {
		return
	}
	if !h.Store.DeleteUser(user) {
		writeClaimsUserNotFound(w, user)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
