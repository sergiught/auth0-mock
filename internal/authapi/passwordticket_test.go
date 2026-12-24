package authapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sergiught/auth0-mock/internal/spec"
)

const ticketPath = "/api/v2/tickets/password-change"

// ticketFixture is a store fixture holding alice, with a way to ask for a ticket.
type ticketFixture struct {
	*storeFixture
	clk *steppedClock
	h   *PasswordTicketHandler
}

func newTicketFixture(t *testing.T) *ticketFixture {
	t.Helper()
	f, clk := newMaxAgeStore(t, true)
	return &ticketFixture{storeFixture: f, clk: clk, h: &PasswordTicketHandler{
		Keys: f.keys.WithNow(clk.Now), Sessions: f.sessions, Mgmt: f.store,
	}}
}

func (f *ticketFixture) ask(contentType, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, ticketPath, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, req)
	return w
}

// link asks for a ticket with body and returns the path of its link.
func (f *ticketFixture) link(t *testing.T, body string) string {
	t.Helper()
	return ticketLink(t, f.ask("application/json", body))
}

// ticketLink checks a ticket answer against the spec and returns the path of its link.
func ticketLink(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	_, v := sharedSpec(t)
	op, err := v.Resolve(http.MethodPost, ticketPath)
	require.NoError(t, err)
	require.Equal(t, spec.PasswordTicketOperationID, op.Op.OperationID)
	require.NoError(t, v.ValidateResponse(op, w.Code, nil, w.Body.Bytes()))
	var out struct{ Ticket string }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	require.True(t, strings.HasPrefix(out.Ticket, "https://mock/u/reset-verify?ticket="), out.Ticket)
	return strings.TrimPrefix(out.Ticket, "https://mock")
}

// stored creates an object and returns its field.
func (f *ticketFixture) stored(t *testing.T, path, body, field string) string {
	t.Helper()
	w := f.serve(http.MethodPost, path, body)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	id, _ := out[field].(string)
	require.NotEmpty(t, id, w.Body.String())
	return id
}

func (f *ticketFixture) database(t *testing.T) string {
	t.Helper()
	return f.stored(t, "/api/v2/connections", `{"name":"`+storeConn+`","strategy":"auth0"}`, "id")
}

func TestPasswordTicket(t *testing.T) {
	t.Run("user_id", func(t *testing.T) {
		f := newTicketFixture(t)
		link := f.link(t, `{"user_id":"auth0|alice","mark_email_as_verified":true,"client_id":"abc","result_url":"https://app/cb","includeEmailInRedirect":true}`)
		w := postReset(f.r, link, "n3w-pw", "n3w-pw")
		assertChanged(t, w)
		assert.NotContains(t, w.Body.String(), "<a ")
		assert.Equal(t, http.StatusOK, f.grant("password", "alice@example.com", "n3w-pw", "").Code)
		user := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
		assert.Contains(t, user.Body.String(), `"email_verified":true`)
	})

	t.Run("connection_id and email", func(t *testing.T) {
		f := newTicketFixture(t)
		link := f.link(t, `{"connection_id":"`+f.database(t)+`","email":"ALICE@example.com"}`)
		assertChanged(t, postReset(f.r, link, "n3w-pw", "n3w-pw"))
		assert.Equal(t, http.StatusOK, f.grant("password", "alice@example.com", "n3w-pw", "").Code)
		user := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
		assert.NotContains(t, user.Body.String(), `"email_verified":true`)
	})

	t.Run("form body", func(t *testing.T) {
		f := newTicketFixture(t)
		form := url.Values{"user_id": {"auth0|alice"}, "mark_email_as_verified": {"true"}, "ttl_sec": {"60"}}
		link := ticketLink(t, f.ask("application/x-www-form-urlencoded", form.Encode()))
		f.clk.Advance(59 * time.Second)
		assertChanged(t, postReset(f.r, link, "n3w-pw", "n3w-pw"))
		user := f.serve(http.MethodGet, "/api/v2/users/auth0%7Calice", "")
		assert.Contains(t, user.Body.String(), `"email_verified":true`)
	})

	for name, tc := range map[string]struct {
		body     string
		lifetime time.Duration
	}{
		"ttl_sec absent": {`{"user_id":"auth0|alice"}`, 5 * 24 * time.Hour},
		"ttl_sec 0":      {`{"user_id":"auth0|alice","ttl_sec":0}`, 5 * 24 * time.Hour},
		"ttl_sec 60":     {`{"user_id":"auth0|alice","ttl_sec":60}`, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTicketFixture(t)
			link := f.link(t, tc.body)
			f.clk.Advance(tc.lifetime - time.Second)
			assert.Equal(t, http.StatusOK, getPage(f.r, link).Code)
			f.clk.Advance(2 * time.Second)
			assertLinkExpired(t, getPage(f.r, link))
		})
	}

	t.Run("a newer ticket cancels the older", func(t *testing.T) {
		f := newTicketFixture(t)
		older := f.link(t, `{"user_id":"auth0|alice"}`)
		newer := f.link(t, `{"user_id":"auth0|alice"}`)
		assertInvalidLink(t, getPage(f.r, older))
		assert.Equal(t, http.StatusOK, getPage(f.r, newer).Code)
	})
}

func TestPasswordTicket_Errors(t *testing.T) {
	const (
		combined    = "Payload validation error: 'user_id' cannot be combined with 'connection_id' or 'email'."
		required    = "Payload validation error: 'user_id', or 'connection_id' and 'email', is required."
		unsupported = "The user's main connection does not support this operation."
		missing     = "User not found."
	)
	f := newTicketFixture(t)
	db := f.database(t)
	social := f.stored(t, "/api/v2/connections", `{"name":"google-oauth2","strategy":"google-oauth2"}`, "id")
	other := f.stored(t, "/api/v2/users", `{"connection":"google-oauth2","user_id":"google-oauth2|1","email":"g@example.com"}`, "user_id")
	require.False(t, strings.HasPrefix(other, "auth0|"), other)
	noEmail := f.stored(t, "/api/v2/users", `{"connection":"`+storeConn+`","username":"bob@example.com","password":"Sup3r-secret!"}`, "user_id")

	for name, tc := range map[string]struct {
		body          string
		status        int
		message, code string
	}{
		"user_id and connection_id": {`{"user_id":"auth0|alice","connection_id":"` + db + `"}`, 400, combined, "invalid_body"},
		"user_id and email":         {`{"user_id":"auth0|nobody","email":"alice@example.com"}`, 400, combined, "invalid_body"},
		"nothing":                   {`{}`, 400, required, "invalid_body"},
		"no email":                  {`{"connection_id":"` + db + `"}`, 400, required, "invalid_body"},
		"no connection_id":          {`{"email":"alice@example.com"}`, 400, required, "invalid_body"},
		"unknown connection":        {`{"connection_id":"con_0000000000000000","email":"a@example.com"}`, 400, "The connection with id con_0000000000000000 does not exist.", "invalid_body"},
		"social connection":         {`{"connection_id":"` + social + `","email":"g@example.com"}`, 400, unsupported, "invalid_body"},
		"social user":               {`{"user_id":"` + other + `"}`, 400, unsupported, "invalid_body"},
		"unknown user_id":           {`{"user_id":"auth0|nobody"}`, 404, missing, "inexistent_user"},
		"unknown social user_id":    {`{"user_id":"google-oauth2|nobody"}`, 404, missing, "inexistent_user"},
		"unknown email":             {`{"connection_id":"` + db + `","email":"nobody@example.com"}`, 404, missing, "inexistent_user"},
		"username, not the email":   {`{"connection_id":"` + db + `","email":"bob@example.com"}`, 404, missing, "inexistent_user"},
		"user without email":        {`{"user_id":"` + noEmail + `"}`, 400, "The user does not have an email address.", "invalid_body"},
		"not JSON":                  {`{`, 400, "Payload validation error: the body cannot be read.", "invalid_body"},
	} {
		t.Run(name, func(t *testing.T) {
			w := f.ask("application/json", tc.body)
			assert.Equal(t, tc.status, w.Code)
			var out struct{ Message, ErrorCode string }
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
			assert.Equal(t, tc.message, out.Message)
			assert.Equal(t, tc.code, out.ErrorCode)
		})
	}
}
