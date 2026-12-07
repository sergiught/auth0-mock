package example

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	client "github.com/auth0/go-auth0/v3/management/client"
	"github.com/auth0/go-auth0/v3/management/core"
	"github.com/auth0/go-auth0/v3/management/option"
)

// TestSDKStoreRoundTrip drives users, roles and organizations through the SDK against a
// mock started with MGMT_STORE=true. It registers no stubs.
func TestSDKStoreRoundTrip(t *testing.T) {
	storeURL := os.Getenv("AUTH0_MOCK_STORE_URL")
	if storeURL == "" {
		t.Skip("AUTH0_MOCK_STORE_URL is not set; start a mock with MGMT_STORE=true to run this test")
	}
	mock, err := url.Parse(storeURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mgmt, err := client.New(mock.Host, option.WithClientCredentials(ctx, "demo", "x"))
	if err != nil {
		t.Fatal(err)
	}

	email := "store-roundtrip@example.com"
	user, err := mgmt.Users.Create(ctx, &management.CreateUserRequestContent{
		Connection: "Username-Password-Authentication",
		Email:      &email,
		Password:   ptr("S3cret-passw0rd!"),
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	userID := *user.UserID

	role, err := mgmt.Roles.Create(ctx, &management.CreateRoleRequestContent{
		Name:        "store-roundtrip-role",
		Description: ptr("before"),
	})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	roleID := *role.ID

	org, err := mgmt.Organizations.Create(ctx, &management.CreateOrganizationRequestContent{
		Name: "store-roundtrip-org",
	})
	if err != nil {
		t.Fatalf("create organization: %v", err)
	}
	orgID := *org.ID

	if err := mgmt.Users.Roles.Assign(ctx, userID, &management.AssignUserRolesRequestContent{Roles: []string{roleID}}); err != nil {
		t.Fatalf("assign role: %v", err)
	}
	if err := mgmt.Organizations.Members.Create(ctx, orgID, &management.CreateOrganizationMemberRequestContent{Members: []string{userID}}); err != nil {
		t.Fatalf("add member: %v", err)
	}

	got, err := mgmt.Users.Get(ctx, userID, nil)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if got.Email == nil || *got.Email != email {
		t.Fatalf("user email = %v, want %q", got.Email, email)
	}
	gotRole, err := mgmt.Roles.Get(ctx, roleID)
	if err != nil {
		t.Fatalf("get role: %v", err)
	}
	if gotRole.Name == nil || *gotRole.Name != "store-roundtrip-role" {
		t.Fatalf("role name = %v", gotRole.Name)
	}
	gotOrg, err := mgmt.Organizations.Get(ctx, orgID)
	if err != nil {
		t.Fatalf("get organization: %v", err)
	}
	if gotOrg.Name == nil || *gotOrg.Name != "store-roundtrip-org" {
		t.Fatalf("organization name = %v", gotOrg.Name)
	}

	userRoles, err := mgmt.Users.Roles.List(ctx, userID, nil)
	if err != nil {
		t.Fatalf("list user roles: %v", err)
	}
	if len(userRoles.Results) != 1 || *userRoles.Results[0].ID != roleID {
		t.Fatalf("user roles = %+v, want just %s", userRoles.Results, roleID)
	}
	members, err := mgmt.Organizations.Members.List(ctx, orgID, &management.ListOrganizationMembersRequestParameters{})
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	if len(members.Results) != 1 || *members.Results[0].UserID != userID {
		t.Fatalf("members = %+v, want just %s", members.Results, userID)
	}
	users, err := mgmt.Users.List(ctx, nil)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	if !hasUser(users.Results, userID) {
		t.Fatalf("list users did not include %s", userID)
	}
	roles, err := mgmt.Roles.List(ctx, nil)
	if err != nil {
		t.Fatalf("list roles: %v", err)
	}
	if !hasRole(roles.Results, roleID) {
		t.Fatalf("list roles did not include %s", roleID)
	}

	if _, err := mgmt.Users.Update(ctx, userID, &management.UpdateUserRequestContent{
		UserMetadata: &management.UserMetadata{"plan": "gold"},
	}); err != nil {
		t.Fatalf("update user: %v", err)
	}
	if _, err := mgmt.Roles.Update(ctx, roleID, &management.UpdateRoleRequestContent{Description: ptr("after")}); err != nil {
		t.Fatalf("update role: %v", err)
	}
	got, err = mgmt.Users.Get(ctx, userID, nil)
	if err != nil {
		t.Fatalf("get user after update: %v", err)
	}
	if got.UserMetadata == nil || (*got.UserMetadata)["plan"] != "gold" {
		t.Fatalf("user_metadata = %v, want plan=gold", got.UserMetadata)
	}
	gotRole, err = mgmt.Roles.Get(ctx, roleID)
	if err != nil {
		t.Fatalf("get role after update: %v", err)
	}
	if gotRole.Description == nil || *gotRole.Description != "after" {
		t.Fatalf("role description = %v, want after", gotRole.Description)
	}

	if err := mgmt.Users.Delete(ctx, userID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	if err := mgmt.Roles.Delete(ctx, roleID); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	if err := mgmt.Organizations.Delete(ctx, orgID); err != nil {
		t.Fatalf("delete organization: %v", err)
	}

	_, err = mgmt.Users.Get(ctx, userID, nil)
	assertNotFound(t, "user", err)
	_, err = mgmt.Roles.Get(ctx, roleID)
	assertNotFound(t, "role", err)
	_, err = mgmt.Organizations.Get(ctx, orgID)
	assertNotFound(t, "organization", err)
}

// TestSDKStoreSearch drives the q search, the users-by-email lookup and the
// organization-by-name lookup through the SDK against a mock started with
// MGMT_STORE=true. It registers no stubs.
// It needs a fresh mock: it creates users without cleanup.
func TestSDKStoreSearch(t *testing.T) {
	storeURL := os.Getenv("AUTH0_MOCK_STORE_URL")
	if storeURL == "" {
		t.Skip("AUTH0_MOCK_STORE_URL is not set; start a mock with MGMT_STORE=true to run this test")
	}
	mock, err := url.Parse(storeURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mgmt, err := client.New(mock.Host, option.WithClientCredentials(ctx, "demo", "x"))
	if err != nil {
		t.Fatal(err)
	}

	for _, email := range []string{"search-ann@acme.com", "search-bob@acme.com", "search-cy@other.org"} {
		if _, err := mgmt.Users.Create(ctx, &management.CreateUserRequestContent{
			Connection: "Username-Password-Authentication",
			Email:      ptr(email),
			Password:   ptr("S3cret-passw0rd!"),
		}); err != nil {
			t.Fatalf("create user %s: %v", email, err)
		}
	}
	if _, err := mgmt.Organizations.Create(ctx, &management.CreateOrganizationRequestContent{Name: "search-acme"}); err != nil {
		t.Fatalf("create organization: %v", err)
	}

	page, err := mgmt.Users.List(ctx, &management.ListUsersRequestParameters{Q: ptr("email:*@acme.com")})
	if err != nil {
		t.Fatalf("search users: %v", err)
	}
	if len(page.Results) != 2 {
		t.Fatalf("search returned %d users, want 2", len(page.Results))
	}
	for _, u := range page.Results {
		if u.Email == nil || !strings.HasSuffix(*u.Email, "@acme.com") {
			t.Fatalf("search returned %v, want only @acme.com users", u.Email)
		}
	}

	byEmail, err := mgmt.Users.ListUsersByEmail(ctx, &management.ListUsersByEmailRequestParameters{Email: "search-cy@other.org"})
	if err != nil {
		t.Fatalf("users by email: %v", err)
	}
	if len(byEmail) != 1 || byEmail[0].Email == nil || *byEmail[0].Email != "search-cy@other.org" {
		t.Fatalf("users by email = %+v, want just search-cy@other.org", byEmail)
	}
	none, err := mgmt.Users.ListUsersByEmail(ctx, &management.ListUsersByEmailRequestParameters{Email: "nobody@acme.com"})
	if err != nil || len(none) != 0 {
		t.Fatalf("users by email miss = %+v, %v, want an empty list", none, err)
	}

	org, err := mgmt.Organizations.GetByName(ctx, "SEARCH-ACME")
	if err != nil {
		t.Fatalf("organization by name: %v", err)
	}
	if org.Name == nil || *org.Name != "search-acme" {
		t.Fatalf("organization name = %v, want search-acme", org.Name)
	}
	_, err = mgmt.Organizations.GetByName(ctx, "search-missing")
	assertNotFound(t, "organization by name", err)
}

// TestSDKStoreLogin creates a user with a password and a role through the
// Management API, then logs in with the password-realm grant and reads the
// stored user_id and the role's permission from the access token. It needs a
// mock started with MGMT_STORE=true and registers no stubs. The login is a
// plain HTTP call: go-auth0's authentication package needs a module this
// example's go.sum does not have.
func TestSDKStoreLogin(t *testing.T) {
	storeURL := os.Getenv("AUTH0_MOCK_STORE_URL")
	if storeURL == "" {
		t.Skip("AUTH0_MOCK_STORE_URL is not set; start a mock with MGMT_STORE=true to run this test")
	}
	mock, err := url.Parse(storeURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mgmt, err := client.New(mock.Host, option.WithClientCredentials(ctx, "demo", "x"))
	if err != nil {
		t.Fatal(err)
	}

	email := "store-login@example.com"
	password := "S3cret-passw0rd!"
	audience := "https://store-login.example.com/api"
	user, err := mgmt.Users.Create(ctx, &management.CreateUserRequestContent{
		Connection: "Username-Password-Authentication",
		Email:      &email,
		Password:   &password,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	role, err := mgmt.Roles.Create(ctx, &management.CreateRoleRequestContent{Name: "store-login-role"})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := mgmt.Roles.Permissions.Add(ctx, *role.ID, &management.AddRolePermissionsRequestContent{
		Permissions: []*management.PermissionRequestPayload{{ResourceServerIdentifier: audience, PermissionName: "read:reports"}},
	}); err != nil {
		t.Fatalf("add role permission: %v", err)
	}
	if err := mgmt.Users.Roles.Assign(ctx, *user.UserID, &management.AssignUserRolesRequestContent{Roles: []string{*role.ID}}); err != nil {
		t.Fatalf("assign role: %v", err)
	}

	login := func(password string) (int, []byte) {
		t.Helper()
		res, err := http.PostForm(mock.JoinPath("oauth/token").String(), url.Values{
			"grant_type": {"http://auth0.com/oauth/grant-type/password-realm"},
			"client_id":  {"demo"},
			"username":   {email},
			"password":   {password},
			"realm":      {"Username-Password-Authentication"},
			"audience":   {audience},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, body
	}

	status, body := login(password)
	if status != http.StatusOK {
		t.Fatalf("login status = %d, body %s", status, body)
	}
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokens); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tokens.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Sub         string   `json:"sub"`
		Permissions []string `json:"permissions"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Sub != *user.UserID {
		t.Fatalf("sub = %q, want %q", claims.Sub, *user.UserID)
	}
	if len(claims.Permissions) != 1 || claims.Permissions[0] != "read:reports" {
		t.Fatalf("permissions = %v, want [read:reports]", claims.Permissions)
	}

	if status, body := login("wrong"); status != http.StatusForbidden {
		t.Fatalf("wrong password status = %d, want 403, body %s", status, body)
	}
}

// TestSDKStoreClientSecret creates a client and rotates its secret through the
// SDK, then checks /oauth/token honours the stored secret. It needs a mock
// started with MGMT_STORE=true.
func TestSDKStoreClientSecret(t *testing.T) {
	storeURL := os.Getenv("AUTH0_MOCK_STORE_URL")
	if storeURL == "" {
		t.Skip("AUTH0_MOCK_STORE_URL is not set; start a mock with MGMT_STORE=true to run this test")
	}
	mock, err := url.Parse(storeURL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mgmt, err := client.New(mock.Host, option.WithClientCredentials(ctx, "demo", "x"))
	if err != nil {
		t.Fatal(err)
	}

	created, err := mgmt.Clients.Create(ctx, &management.CreateClientRequestContent{Name: "store-secret-client"})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	id, oldSecret := *created.ClientID, *created.ClientSecret
	t.Cleanup(func() {
		if err := mgmt.Clients.Delete(ctx, id); err != nil {
			t.Errorf("delete client: %v", err)
		}
	})
	rotated, err := mgmt.Clients.RotateSecret(ctx, id)
	if err != nil {
		t.Fatalf("rotate secret: %v", err)
	}
	newSecret := *rotated.ClientSecret
	if newSecret == oldSecret || len(newSecret) != 64 {
		t.Fatalf("rotated secret = %q, want a new 64-character secret different from %q", newSecret, oldSecret)
	}

	token := func(secret string) int {
		t.Helper()
		res, err := http.PostForm(mock.JoinPath("oauth/token").String(), url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {id},
			"client_secret": {secret},
			"audience":      {"https://store-secret.example.com/api"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	if got := token(oldSecret); got != http.StatusUnauthorized {
		t.Fatalf("old secret status = %d, want 401", got)
	}
	if got := token(newSecret); got != http.StatusOK {
		t.Fatalf("new secret status = %d, want 200", got)
	}
}

func ptr[T any](v T) *T { return &v }

func assertNotFound(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *core.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted %s: err = %v, want a 404", what, err)
	}
}

func hasUser(list []*management.UserResponseSchema, id string) bool {
	for _, u := range list {
		if u.UserID != nil && *u.UserID == id {
			return true
		}
	}
	return false
}

func hasRole(list []*management.Role, id string) bool {
	for _, r := range list {
		if r.ID != nil && *r.ID == id {
			return true
		}
	}
	return false
}
