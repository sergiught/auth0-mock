package authapi

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *storeFixture) seedAcme(t *testing.T) {
	t.Helper()
	f.post(t, "/api/v2/organizations", `{"id":"org_abc","name":"acme"}`)
}

func TestStoredOrgResolves(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedAcme(t)
	f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
	for _, org := range []string{"acme", "ACME", "org_abc"} {
		id := f.authorizePage(t, url.Values{"organization": {org}})
		resp := f.exchange(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!"))
		c := jwtClaims(t, resp.IDToken)
		assert.Equal(t, "org_abc", c["org_id"], org)
		assert.Equal(t, "acme", c["org_name"], org)
	}
}

func TestStoredOrgNonMember(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	f.seedAcme(t)

	// Login page POST.
	id := f.authorizePage(t, url.Values{"organization": {"acme"}})
	w := f.pagePost(id, "alice@example.com", "Sup3r-secret!")
	require.Equal(t, 302, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "https://app/cb", loc.Scheme+"://"+loc.Host+loc.Path)
	assert.Equal(t, "access_denied", loc.Query().Get("error"))
	assert.Equal(t, notMemberText, loc.Query().Get("error_description"))
	assert.Equal(t, "s1", loc.Query().Get("state"))
	assert.Empty(t, loc.Query().Get("code"))
	assert.Empty(t, w.Result().Cookies(), "a refused login starts no session")

	// A live session reused, with and without prompt=none.
	w = f.pagePost(f.authorizePage(t, nil), "alice@example.com", "Sup3r-secret!")
	cookie := loginCookieOf(t, w)
	for _, extra := range []url.Values{{"organization": {"acme"}}, {"organization": {"acme"}, "prompt": {"none"}}} {
		w = loginPageAuthorize(f.r, cookie, extra)
		require.Equal(t, 302, w.Code, w.Body.String())
		loc, err = url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", loc.Query().Get("error"), extra)
		assert.Equal(t, notMemberText, loc.Query().Get("error_description"))
	}

	// Once a member, the same login works.
	f.post(t, "/api/v2/organizations/org_abc/members", `{"members":["auth0|alice"]}`)
	f.exchange(t, f.pagePost(f.authorizePage(t, url.Values{"organization": {"acme"}}), "alice@example.com", "Sup3r-secret!"))
}

func TestUnstoredOrgUnchanged(t *testing.T) {
	f := newStoreFixture(t)
	f.create(storedAlice)
	id := f.authorizePage(t, url.Values{"organization": {"Acme"}})
	c := jwtClaims(t, f.exchange(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!")).IDToken)
	assert.Equal(t, acmeOrgID, c["org_id"])
	assert.Equal(t, "acme", c["org_name"])
	id = f.authorizePage(t, url.Values{"organization": {"org_zzz"}})
	c = jwtClaims(t, f.exchange(t, f.pagePost(id, "alice@example.com", "Sup3r-secret!")).IDToken)
	assert.Equal(t, "org_zzz", c["org_id"])
	assert.NotContains(t, c, "org_name")
}

func TestUnstoredUserInStoredOrg(t *testing.T) {
	f := newStoreFixture(t)
	f.seedAcme(t)
	id := f.authorizePage(t, url.Values{"organization": {"acme"}})
	c := jwtClaims(t, f.exchange(t, f.pagePost(id, "bob@example.com", "anything")).IDToken)
	assert.Equal(t, "org_abc", c["org_id"])
	assert.Equal(t, "acme", c["org_name"])
}
