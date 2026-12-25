package admin0

import (
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/render"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
)

// RotateSigningKeyHandler makes a new key sign tokens. The body is optional:
// {"revokePrevious": true} also stops publishing the earlier keys.
type RotateSigningKeyHandler struct {
	Keys *jwks.KeySet
}

func (h *RotateSigningKeyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RevokePrevious bool `json:"revokePrevious"`
	}
	// An empty body counts as {}.
	if err := decodeStrict(r, &body); err != nil && !errors.Is(err, io.EOF) {
		httperr.WriteMgmt(w, http.StatusBadRequest, "Bad Request", "decode body: "+err.Error(), "invalid_body")
		return
	}
	published, err := h.Keys.Rotate(body.RevokePrevious)
	if err != nil {
		httperr.WriteMgmt(w, http.StatusInternalServerError, "Internal Server Error", err.Error(), "internal_error")
		return
	}
	render.JSON(w, r, struct {
		Kid       string   `json:"kid"`
		Published []string `json:"published"`
	}{Kid: published[0], Published: published})
}
