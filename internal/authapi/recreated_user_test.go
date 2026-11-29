package authapi

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user deleted and created again under the same id is a different user: the
// credentials issued to the old one are refused at the merged code paths, in
// strict and lenient modes. The fixture does not wire OnUserDelete, so only
// the generation guard stands between the old credentials and the new user.
func TestRecreatedUserOldCredentialsAreRefused(t *testing.T) {
	recreate := func(f *storeFixture) {
		w := f.serve(http.MethodDelete, "/api/v2/users/auth0%7Calice", "")
		require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
		f.create(storedAlice)
	}
	for name, strict := range map[string]bool{"lenient": false, "strict": true} {
		t.Run(name, func(t *testing.T) {
			t.Run("code", func(t *testing.T) {
				f := newStoreFixtureStrict(t, strict)
				f.create(storedAlice)
				w, _ := f.pageLogin(t)
				loc, err := url.Parse(w.Header().Get("Location"))
				require.NoError(t, err)
				recreate(f)
				got := postTokenForm(f.r, url.Values{
					"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {loc.Query().Get("code")}, "redirect_uri": {"https://app/cb"},
				})
				assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
				assert.Contains(t, got.Body.String(), "invalid_grant")
			})
			t.Run("device code", func(t *testing.T) {
				f := newStoreFixtureStrict(t, strict)
				f.create(storedAlice)
				dc, uc := startDevice(t, f.r, url.Values{"client_id": {"app"}})
				w := postActivate(f.r, nil, url.Values{"code": {uc}, "action": {"default"}})
				require.Equal(t, http.StatusOK, w.Code)
				w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "username": {"alice@example.com"}, "password": {"Sup3r-secret!"}, "action": {"default"}})
				w = postActivate(f.r, nil, url.Values{"state": {stateOf(t, w)}, "action": {"confirm"}})
				require.Contains(t, w.Body.String(), "all set")
				recreate(f)
				got := pollDevice(f.r, dc, "app")
				assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
				assert.Contains(t, got.Body.String(), "invalid_grant")
			})
			t.Run("refresh token", func(t *testing.T) {
				f := newStoreFixtureStrict(t, strict)
				f.create(storedAlice)
				tok := decodeToken(t, f.grant("password", "alice@example.com", "Sup3r-secret!", ""))
				require.NotEmpty(t, tok.RefreshToken)
				recreate(f)
				got := refreshWith(f.r, tok.RefreshToken, nil)
				assert.Equal(t, http.StatusForbidden, got.Code, got.Body.String())
				assert.Contains(t, got.Body.String(), "invalid_grant")
			})
		})
	}
}
