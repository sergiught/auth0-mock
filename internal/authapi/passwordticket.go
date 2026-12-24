package authapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sergiught/auth0-mock/internal/httperr"
	"github.com/sergiught/auth0-mock/internal/jwks"
	"github.com/sergiught/auth0-mock/internal/mgmtstore"
	"github.com/sergiught/auth0-mock/internal/session"
)

// PasswordTicketHandler answers POST /api/v2/tickets/password-change with a
// reset link for a stored user. The caller checks the bearer token and the
// spec first.
type PasswordTicketHandler struct {
	Keys     *jwks.KeySet
	Sessions *session.Store
	Mgmt     *mgmtstore.Store
}

// passwordTicketRequest holds the fields the mock reads; the others the spec
// allows are ignored.
type passwordTicketRequest struct {
	UserID       string  `json:"user_id"`
	ConnectionID string  `json:"connection_id"`
	Email        string  `json:"email"`
	TTLSec       float64 `json:"ttl_sec"`
	VerifyEmail  bool    `json:"mark_email_as_verified"`
}

// ticketRefusal is why no link is made, as the Management API says it.
type ticketRefusal struct {
	status        int
	message, code string
}

var (
	errTicketUnreadable  = &ticketRefusal{http.StatusBadRequest, "Payload validation error: the body cannot be read.", "invalid_body"}
	errTicketCombined    = &ticketRefusal{http.StatusBadRequest, "Payload validation error: 'user_id' cannot be combined with 'connection_id' or 'email'.", "invalid_body"}
	errTicketRequired    = &ticketRefusal{http.StatusBadRequest, "Payload validation error: 'user_id', or 'connection_id' and 'email', is required.", "invalid_body"}
	errTicketUnsupported = &ticketRefusal{http.StatusBadRequest, "The user's main connection does not support this operation.", "invalid_body"}
	errTicketNoUser      = &ticketRefusal{http.StatusNotFound, "User not found.", "inexistent_user"}
	errTicketNoEmail     = &ticketRefusal{http.StatusBadRequest, "The user does not have an email address.", "invalid_body"}
)

// ServeHTTP makes the link.
func (h *PasswordTicketHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, ok := readPasswordTicket(r)
	if !ok {
		writeTicketRefusal(w, errTicketUnreadable)
		return
	}
	user, refusal := h.user(req)
	if refusal != nil {
		writeTicketRefusal(w, refusal)
		return
	}
	ttl := passwordResetTTL
	if req.TTLSec > 0 {
		// The cap keeps the duration from overflowing.
		ttl = time.Duration(min(req.TTLSec, 1<<32)) * time.Second
	}
	email, _ := user.Profile["email"].(string)
	id := h.Sessions.StartPasswordReset(session.PasswordReset{
		Email: email, UserID: user.UserID, Gen: user.Gen,
		VerifyEmail: req.VerifyEmail, ExpiresAt: h.Keys.Cfg().Now().Add(ttl),
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	// The status line is already sent, so a failed write to the client cannot be reported.
	_ = json.NewEncoder(w).Encode(map[string]string{
		"ticket": h.Keys.IssuerFor(r) + resetVerifyPath + "?ticket=" + url.QueryEscape(id),
	})
}

// user is the stored user req asks a link for.
func (h *PasswordTicketHandler) user(req passwordTicketRequest) (mgmtstore.LoginUser, *ticketRefusal) {
	var (
		user  mgmtstore.LoginUser
		found bool
	)
	switch {
	case req.UserID != "":
		if req.ConnectionID != "" || req.Email != "" {
			return user, errTicketCombined
		}
		user, found = h.Mgmt.LoginUserByID(req.UserID)
		if found && !strings.HasPrefix(user.UserID, "auth0|") {
			return user, errTicketUnsupported
		}
	case req.ConnectionID == "" || req.Email == "":
		return user, errTicketRequired
	default:
		name, strategy, ok := h.Mgmt.ConnectionByID(req.ConnectionID)
		if !ok {
			return user, &ticketRefusal{http.StatusBadRequest, "The connection with id " + req.ConnectionID + " does not exist.", "invalid_body"}
		}
		if strategy != "auth0" {
			return user, errTicketUnsupported
		}
		user, found = h.Mgmt.FindLoginUser(name, req.Email)
		// FindLoginUser also matches a username, which is not the email asked for.
		email, _ := user.Profile["email"].(string)
		found = found && strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(req.Email))
	}
	switch email, _ := user.Profile["email"].(string); {
	case !found:
		return user, errTicketNoUser
	case strings.TrimSpace(email) == "":
		return user, errTicketNoEmail
	}
	return user, nil
}

// readPasswordTicket reads the body in either of the two types the spec takes.
func readPasswordTicket(r *http.Request) (req passwordTicketRequest, ok bool) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return req, json.NewDecoder(r.Body).Decode(&req) == nil
	}
	if err := r.ParseForm(); err != nil {
		return req, false
	}
	f := r.PostForm
	req = passwordTicketRequest{UserID: f.Get("user_id"), ConnectionID: f.Get("connection_id"), Email: f.Get("email")}
	// An absent value leaves the zero one; the spec check refused a malformed one.
	req.TTLSec, _ = strconv.ParseFloat(f.Get("ttl_sec"), 64)
	req.VerifyEmail, _ = strconv.ParseBool(f.Get("mark_email_as_verified"))
	return req, true
}

func writeTicketRefusal(w http.ResponseWriter, e *ticketRefusal) {
	httperr.WriteMgmt(w, e.status, http.StatusText(e.status), e.message, e.code)
}
