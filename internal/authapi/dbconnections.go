package authapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/render"
	"github.com/google/uuid"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
)

type signupRequest struct {
	ClientID   string `json:"client_id"`
	Email      string `json:"email"`
	Password   string `json:"password"`
	Connection string `json:"connection"`
	Username   string `json:"username,omitempty"`
}

// signupPassthrough lists the optional signup fields a stored user keeps.
var signupPassthrough = []string{"username", "given_name", "family_name", "name", "nickname", "picture", "user_metadata"}

type signupResponse struct {
	ID            string `json:"_id"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

type changePasswordRequest struct {
	ClientID   string `json:"client_id"`
	Email      string `json:"email"`
	Connection string `json:"connection"`
}

// DBConnectionsSignupHandler handles user signup via database connections.
// With a store, a signup on a connection it owns creates a stored user.
type DBConnectionsSignupHandler struct {
	Mgmt *mgmtstore.Store
}

func (h *DBConnectionsSignupHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	var req signupRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Email == "" || req.Connection == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "email and connection are required")
		return
	}
	if h.Mgmt != nil && (req.Connection == passwordConnection || h.Mgmt.OwnsConnection(req.Connection)) {
		h.signupStored(w, r, body, req)
		return
	}
	render.Status(r, http.StatusCreated)
	render.JSON(w, r, signupResponse{
		ID:            uuid.NewString(),
		Email:         req.Email,
		EmailVerified: false,
	})
}

// signupStored creates the stored user. Auth0 answers a signup with 200 and the
// created profile, and a duplicate with a generic invalid_signup 400 so that
// signup cannot be used to find out which emails exist.
func (h *DBConnectionsSignupHandler) signupStored(w http.ResponseWriter, r *http.Request, body []byte, req signupRequest) {
	var raw map[string]any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	_ = d.Decode(&raw)
	fields := map[string]any{"connection": req.Connection, "email": req.Email, "password": req.Password}
	for _, k := range signupPassthrough {
		if v, ok := raw[k]; ok {
			fields[k] = v
		}
	}
	id, err := h.Mgmt.SignupUser(fields)
	if err != nil {
		description := "Invalid sign up"
		if !errors.Is(err, mgmtstore.ErrUserExists) {
			description = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "BadRequestError", "code": "invalid_signup", "description": description, "statusCode": http.StatusBadRequest,
		})
		return
	}
	_, stored, _ := strings.Cut(id, "|")
	resp := map[string]any{"_id": stored, "email": req.Email, "email_verified": false}
	for _, k := range signupPassthrough {
		if v, ok := raw[k]; ok && k != "user_metadata" {
			resp[k] = v
		}
	}
	render.Status(r, http.StatusOK)
	render.JSON(w, r, resp)
}

// DBConnectionsChangePasswordHandler handles password change requests.
type DBConnectionsChangePasswordHandler struct{}

func (h *DBConnectionsChangePasswordHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Email == "" || req.Connection == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "email and connection are required")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("We've just sent you an email to reset your password."))
}
