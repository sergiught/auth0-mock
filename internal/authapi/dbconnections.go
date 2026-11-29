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
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		// A field of the wrong type leaves the connection decoded, so a
		// signup that targets a stored connection gets the generic
		// invalid_signup. A syntax error or empty body does not say which
		// connection was meant, so with a store it gets it too; with no
		// store the legacy answer stays.
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			if h.storesConnection(req.Connection) {
				writeInvalidSignup(w)
				return
			}
		} else if h.Mgmt != nil {
			writeInvalidSignup(w)
			return
		}
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Email == "" && h.storesConnection(req.Connection) {
		writeInvalidSignup(w)
		return
	}
	if req.Email == "" || req.Connection == "" {
		httperr.WriteAuth(w, http.StatusBadRequest, "invalid_request", "email and connection are required")
		return
	}
	if h.storesConnection(req.Connection) {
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

// storesConnection reports whether a signup on connection creates a stored
// user: the store is on and holds the connection, or it is the default one.
func (h *DBConnectionsSignupHandler) storesConnection(connection string) bool {
	return h.Mgmt != nil && connection != "" && (connection == passwordConnection || h.Mgmt.OwnsConnection(connection))
}

// signupStored creates the stored user. Auth0 answers a signup with 200 and the
// created profile, and a duplicate with a generic invalid_signup 400 so that
// signup cannot be used to find out which emails exist.
func (h *DBConnectionsSignupHandler) signupStored(w http.ResponseWriter, r *http.Request, body []byte, req signupRequest) {
	if req.Password == "" {
		writeInvalidSignup(w)
		return
	}
	var raw map[string]any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	_ = d.Decode(&raw)
	// The body must be exactly one JSON value.
	if err := d.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeInvalidSignup(w)
		return
	}
	fields := map[string]any{"connection": req.Connection, "email": req.Email, "password": req.Password}
	for _, k := range signupPassthrough {
		if v, ok := raw[k]; ok {
			fields[k] = v
		}
	}
	id, err := h.Mgmt.SignupUser(fields)
	if err != nil {
		if mgmtstore.IsLimit(err) {
			writeSignupLimit(w)
			return
		}
		writeInvalidSignup(w)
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

// writeInvalidSignup answers a refused signup with Auth0's generic
// invalid_signup 400, whatever the cause, so no internal text leaks.
func writeInvalidSignup(w http.ResponseWriter) {
	writeSignupError(w, http.StatusBadRequest, "BadRequestError", "invalid_signup", "Invalid sign up")
}

// writeSignupLimit answers a signup the full store cannot take.
func writeSignupLimit(w http.ResponseWriter) {
	writeSignupError(w, http.StatusTooManyRequests, "TooManyRequestsError", "too_many_requests", "Too many users in the mock store")
}

// writeSignupError writes the Auth0 error shape every refusal of a stored
// signup shares, with statusCode equal to the HTTP status.
func writeSignupError(w http.ResponseWriter, status int, name, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"name": name, "code": code, "description": description, "statusCode": status,
	})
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
